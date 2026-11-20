package email

import (
	"context"
	"sync"
	"sync/atomic"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/google/gopacket"
)

// DefaultMaxEmailPendingBytes bounds one pending parser frame/transaction.
// Streamed/discarded content is released incrementally; it is not a total
// connection byte limit or retransmission history allowance.
const DefaultMaxEmailPendingBytes = 1 << 20

// emailWorkerLifecycle serializes directional worker admission with shutdown.
// Counters include admitted parser workers, and capacity is reserved before a
// pipe pump is created. Reader completion releases only its own direction.
type emailWorkerLifecycle struct {
	mu      sync.Mutex
	ctx     context.Context
	max     int
	active  *int64
	closed  bool
	readers map[*capture.TCPStreamReader]struct{}
	workers sync.WaitGroup
	once    sync.Once
	done    chan struct{}
}

func newEmailWorkerLifecycle(ctx context.Context, maximum int, active *int64) *emailWorkerLifecycle {
	return &emailWorkerLifecycle{ctx: ctx, max: maximum, active: active, readers: make(map[*capture.TCPStreamReader]struct{}), done: make(chan struct{})}
}

func (l *emailWorkerLifecycle) connection(makeRun func(*capture.TCPStreamReader, reassembly.TCPFlowDirection) func()) reassembly.Stream {
	return l.connectionWithRetention(makeRun, nil, nil)
}

func (l *emailWorkerLifecycle) connectionWithRetention(makeRun func(*capture.TCPStreamReader, reassembly.TCPFlowDirection) func(), retention func(reassembly.TCPFlowDirection) capture.TCPReaderRetention, readerFailure func(string), workerRefused ...func()) reassembly.Stream {
	c := capture.NewTCPStreamConnectionWithRetention(func(c *capture.TCPStreamConnection, d reassembly.TCPFlowDirection) bool {
		l.mu.Lock()
		defer l.mu.Unlock()
		if l.closed || l.ctx.Err() != nil || atomic.LoadInt64(l.active) >= int64(l.max) {
			for _, refused := range workerRefused {
				refused()
			}
			return false
		}
		reader := c.NewHalf(d)
		if reader == nil {
			return false
		}
		run := makeRun(reader, d)
		if run == nil {
			if err := reader.Close(); err != nil {
				logger.Error("Failed to close refused email parser reader", "operation", "parser_admission", "error", err)
			}
			return false
		}
		l.readers[reader] = struct{}{}
		atomic.AddInt64(l.active, 1)
		l.workers.Add(1)
		go func() {
			defer l.workers.Done()
			defer func() {
				if err := reader.Close(); err != nil {
					logger.Error("Failed to close email stream reader", "operation", "worker_exit", "error", err)
				}
				atomic.AddInt64(l.active, -1)
				l.mu.Lock()
				delete(l.readers, reader)
				l.mu.Unlock()
			}()
			run()
		}()
		return true
	}, retention, readerFailure)
	if c == nil {
		return nil
	}
	return c
}

func (l *emailWorkerLifecycle) closeAdmission() { l.mu.Lock(); l.closed = true; l.mu.Unlock() }

// launch admits a session publication worker under the same configured worker
// budget as reader-backed parsers. It creates no additional transport reader.
func (l *emailWorkerLifecycle) launch(run func()) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed || l.ctx.Err() != nil || atomic.LoadInt64(l.active) >= int64(l.max) {
		return false
	}
	atomic.AddInt64(l.active, 1)
	l.workers.Add(1)
	go func() {
		defer l.workers.Done()
		defer atomic.AddInt64(l.active, -1)
		run()
	}()
	return true
}

// drain is called only after the assembler has delivered EOF to every stream.
// Closing admission prevents Add racing the wait while buffered messages drain.
func (l *emailWorkerLifecycle) drain() { l.closeAdmission(); l.workers.Wait() }

func (l *emailWorkerLifecycle) shutdown(stop func()) {
	l.once.Do(func() {
		l.closeAdmission()
		stop()
		l.mu.Lock()
		readers := make([]*capture.TCPStreamReader, 0, len(l.readers))
		for reader := range l.readers {
			readers = append(readers, reader)
		}
		l.mu.Unlock()
		for _, reader := range readers {
			if err := reader.Close(); err != nil {
				logger.Error("Failed to close email stream reader", "operation", "shutdown", "error", err)
			}
		}
		l.workers.Wait()
		close(l.done)
	})
	<-l.done
}

func emailDirectionalFlows(network, transport gopacket.Flow, dir reassembly.TCPFlowDirection) (gopacket.Flow, gopacket.Flow) {
	if dir == reassembly.TCPDirServerToClient {
		return network.Reverse(), transport.Reverse()
	}
	return network, transport
}
func emailSourcePort(transport gopacket.Flow) uint16 {
	raw := transport.Src().Raw()
	if len(raw) != 2 {
		return 0
	}
	return uint16(raw[0])<<8 | uint16(raw[1])
}
