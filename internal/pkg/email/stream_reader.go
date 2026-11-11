package email

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"math"
	"strings"
	"sync"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/logger"
)

// safeMailReader buffers one direction. Consumption is counted before line
// normalization; bufio read-ahead remains owned by the capture reader.
// Closing joins the cancellation watcher and the production source's pump.
type safeMailReader struct {
	ctx           context.Context
	cancel        context.CancelFunc
	bufReader     *bufio.Reader
	source        io.Reader
	ownership     *capture.TCPStreamReader
	consumed      int64
	done          chan struct{}
	closeOnce     sync.Once
	smtpRetention *smtpParserRetention // Native SMTP-only line allocation owner.
	interruptOnce sync.Once
}

func newSafeMailReader(source io.Reader, parent context.Context) *safeMailReader {
	ctx, cancel := context.WithCancel(parent)
	if source == nil {
		source = strings.NewReader("")
	}
	r := &safeMailReader{ctx: ctx, cancel: cancel, source: source, bufReader: bufio.NewReader(source), done: make(chan struct{})}
	r.ownership, _ = source.(*capture.TCPStreamReader)
	go func() { defer close(r.done); <-ctx.Done(); r.interrupt() }()
	return r
}
func (r *safeMailReader) interrupt() {
	r.interruptOnce.Do(func() {
		if c, ok := r.source.(io.Closer); ok {
			if err := c.Close(); err != nil {
				logger.Error("Failed to close email stream source", "operation", "close_reader", "error", err)
			}
		}
	})
}
func (r *safeMailReader) close() { r.closeOnce.Do(func() { r.cancel(); r.interrupt(); <-r.done }) }
func (r *safeMailReader) count(n int) error {
	if int64(n) > math.MaxInt64-r.consumed {
		return fmt.Errorf("email consumed offset exceeds representable range")
	}
	r.consumed += int64(n)
	return nil
}
func (r *safeMailReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := r.bufReader.Read(p)
	if e := r.count(n); e != nil {
		return n, e
	}
	return n, err
}
func (r *safeMailReader) ReadLine() (string, error) {
	return r.readLineLimit(DefaultMaxEmailPendingBytes)
}
func (r *safeMailReader) readLineLimit(limit int) (string, error) {
	if r.smtpRetention != nil {
		return r.smtpRetention.readLine(r, limit)
	}
	if err := r.ctx.Err(); err != nil {
		return "", err
	}
	if limit <= 0 {
		return "", fmt.Errorf("email pending byte limit exceeded")
	}
	var b strings.Builder
	for {
		part, err := r.bufReader.ReadSlice('\n')
		if e := r.count(len(part)); e != nil {
			return "", e
		}
		if len(part) > limit-b.Len() {
			return "", fmt.Errorf("email pending byte limit exceeded")
		}
		b.Write(part)
		if err == bufio.ErrBufferFull {
			continue
		}
		return b.String(), err
	}
}
func (r *safeMailReader) ReadBytes(n int) ([]byte, error) {
	if n < 0 || n > DefaultMaxEmailPendingBytes {
		return nil, fmt.Errorf("email literal byte limit exceeded")
	}
	b := make([]byte, n)
	_, err := io.ReadFull(r, b)
	return b, err
}
func (r *safeMailReader) handoff(end int64, release bool, handler func()) bool {
	if r.ctx.Err() != nil {
		return false
	}
	checkpoint := int64(0)
	if release {
		checkpoint = end
	}
	if r.ownership != nil && !r.ownership.BeginHandoff(checkpoint) {
		return false
	}
	if r.ownership != nil {
		defer r.ownership.EndHandoff()
	}
	handler()
	return true
}
func (r *safeMailReader) discardThrough(end int64) {
	if r.ownership != nil {
		r.ownership.CommitThrough(end)
	}
}
func (r *safeMailReader) releaseRange(begin, end int64) {
	if r.ownership != nil {
		r.ownership.ReleaseRange(begin, end)
	}
}
