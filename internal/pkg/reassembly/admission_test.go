package reassembly

import (
	"sync"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

type admissionFactory struct {
	mu     sync.Mutex
	refuse bool
	calls  int
	onNew  func()
}

func (f *admissionFactory) New(gopacket.Flow, gopacket.Flow, *layers.TCP, AssemblerContext) Stream {
	f.mu.Lock()
	f.calls++
	refuse, callback := f.refuse, f.onNew
	f.mu.Unlock()
	if callback != nil {
		callback()
	}
	if refuse {
		return nil
	}
	return &retentionStream{}
}

func TestStreamPoolRefusalDoesNotRetainConnection(t *testing.T) {
	f := &admissionFactory{refuse: true}
	p := NewStreamPool(f)
	a := NewAssembler(p)
	syn := retentionPacket(50567, 5060, true, false)
	for range 3 {
		a.Assemble(netFlow, &syn)
	}
	p.mu.Lock()
	if len(p.conns) != 0 || len(p.creating) != 0 || len(p.all) != 0 || len(p.free) != 0 || p.nextAlloc != initialAllocSize {
		t.Fatalf("refusal retained state: connections=%d pending=%d slabs=%d free=%d next=%d", len(p.conns), len(p.creating), len(p.all), len(p.free), p.nextAlloc)
	}
	p.mu.Unlock()
	if closed := a.FlushAll(); closed != 0 {
		t.Fatalf("flush closed %d refused connections", closed)
	}
	// No tombstone prevents the same tuple from retrying later.
	f.mu.Lock()
	f.refuse = false
	f.mu.Unlock()
	a.Assemble(netFlow, &syn)
	reverse := retentionPacket(5060, 50567, true, false)
	a.Assemble(netFlow.Reverse(), &reverse)
	p.mu.RLock()
	connections := len(p.conns)
	p.mu.RUnlock()
	if connections != 1 {
		t.Fatalf("admitted bidirectional tuple occupies %d connections, want 1", connections)
	}
	f.mu.Lock()
	calls := f.calls
	f.mu.Unlock()
	if calls != 4 {
		t.Fatalf("factory calls = %d, want 3 refusals and one admission", calls)
	}
	a.FlushAll()
	assertRetiredStreamsReleased(t, p)
}

func TestStreamPoolRefusalClosesPendingCreationForReverseWaiter(t *testing.T) {
	entered := make(chan struct{})
	unblock := make(chan struct{})
	var unblockOnce sync.Once
	t.Cleanup(func() { unblockOnce.Do(func() { close(unblock) }) })
	f := &admissionFactory{refuse: true, onNew: func() { close(entered); <-unblock }}
	p := NewStreamPool(f)
	syn := retentionPacket(50568, 5060, true, false)
	k := key{network: netFlow, transport: syn.TransportFlow()}
	created := make(chan *connection, 1)
	go func() {
		conn, _, _ := p.getConnection(k, false, time.Now(), &syn, nil)
		created <- conn
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("factory did not reach admission barrier")
	}
	p.mu.RLock()
	pending := p.creating[k]
	p.mu.RUnlock()
	if pending == nil {
		t.Fatal("missing in-progress creation marker")
	}
	reverse := retentionPacket(5060, 50568, false, true)
	lookedUp := make(chan *connection, 1)
	started := make(chan struct{})
	go func() {
		close(started)
		conn, _, _ := p.getConnection(k.Reverse(), true, time.Now(), &reverse, nil)
		lookedUp <- conn
	}()
	<-started
	unblockOnce.Do(func() { close(unblock) })
	for _, result := range []<-chan *connection{created, lookedUp} {
		select {
		case conn := <-result:
			if conn != nil {
				p.release(conn)
				t.Fatal("refused or orphan lookup retained a connection")
			}
		case <-time.After(5 * time.Second):
			t.Fatal("pending creation waiter remained blocked after refusal")
		}
	}
	select {
	case <-pending:
	default:
		t.Fatal("refusal did not close the pending creation channel")
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	if len(p.creating) != 0 || len(p.conns) != 0 || len(p.all) != 0 || len(p.free) != 0 || p.nextAlloc != initialAllocSize {
		t.Fatal("refused creation retained pending, connection, or slab state")
	}
}

func TestStreamPoolConcurrentRefusalsReleaseEveryPendingKey(t *testing.T) {
	f := &admissionFactory{refuse: true}
	p := NewStreamPool(f)
	const workers = 24
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range workers {
		wg.Add(1)
		go func(reverse bool) {
			defer wg.Done()
			<-start
			syn := retentionPacket(50569, 5060, true, false)
			flow := netFlow
			if reverse {
				syn = retentionPacket(5060, 50569, true, false)
				flow = flow.Reverse()
			}
			NewAssembler(p).Assemble(flow, &syn)
		}(i%2 == 0)
	}
	close(start)
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("concurrent refusals left a blocked creation waiter")
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	if len(p.conns) != 0 || len(p.creating) != 0 || len(p.all) != 0 || len(p.free) != 0 || p.nextAlloc != initialAllocSize {
		t.Fatal("concurrent refusals retained pool state")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.calls != workers {
		t.Fatalf("factory calls = %d, want one refusal per incoming attempt (%d)", f.calls, workers)
	}
}
