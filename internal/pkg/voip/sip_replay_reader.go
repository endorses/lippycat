package voip

import (
	"bufio"
	"io"

	"github.com/endorses/lippycat/internal/pkg/sipretention"
)

// sipReplayReader flattens framing recovery into one bounded prefix. Wrapping
// previous buffered readers would retain every previous buffer on long flows.
// Its scratch capacity is included in the stream's fixed reservation.
type sipReplayReader struct {
	base    io.Reader
	pending []byte
}

func (r *sipReplayReader) Read(dst []byte) (int, error) {
	if len(r.pending) != 0 {
		n := copy(dst, r.pending)
		r.pending = r.pending[n:]
		if len(r.pending) == 0 {
			r.pending = nil
		}
		return n, nil
	}
	return r.base.Read(dst)
}

func (r *sipReplayReader) prepend(buffer *bufio.Reader, replay []byte) error {
	// A recovered line is bounded by the header policy; base prefetch is bounded
	// by this single bufio buffer. Remaining replay bytes precede any base read.
	limit := maxSIPHeaderLineLength + buffer.Size()
	buffered, err := buffer.Peek(buffer.Buffered())
	if err != nil {
		return err
	}
	if len(replay) > limit || len(buffered) > limit-len(replay) || len(r.pending) > limit-len(replay)-len(buffered) {
		return sipretention.ErrTooLarge
	}
	prefix := make([]byte, len(replay)+len(buffered)+len(r.pending))
	n := copy(prefix, replay)
	n += copy(prefix[n:], buffered)
	copy(prefix[n:], r.pending)
	r.pending = prefix
	buffer.Reset(r)
	return nil
}
