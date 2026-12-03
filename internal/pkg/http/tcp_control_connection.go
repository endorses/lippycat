//go:build cli || hunter || tap || all

package http

import (
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"sync"
)

// nativeHTTPConnection observes framing in capture order before directional
// reader workers can consume it. Its control owner survives transport worker
// scheduling and retains bounded request evidence used by response decisions.
type nativeHTTPConnection struct {
	*capture.TCPStreamConnection
	control            *Control
	factory            *httpStreamFactory
	lifecycle          sync.Mutex
	workers            int
	completed, retired bool
	observer           HTTPStreamObserver
	firstIsServer      bool
	observerEnd        sync.Once
}

func (c *nativeHTTPConnection) ReassembledSG(sg reassembly.ScatterGather, ac reassembly.AssemblerContext) {
	if c.observer != nil {
		if err := c.observer.ObserveHTTPStream(sg, ac); err != nil {
			c.ReassemblyDiscontinuity(reassembly.Discontinuity{Reason: reassembly.QueueOverflow})
			return
		}
	}
	if err := c.control.Observe(sg); err != nil {
		c.control.Fail()
		reason := reassembly.QueueOverflow
		if _, _, _, skip := sg.Info(); skip > 0 {
			reason = reassembly.SequenceGap
		}
		c.ReassemblyDiscontinuity(reassembly.Discontinuity{Reason: reason})
		return
	}
	if c.observer != nil {
		for _, direction := range []reassembly.TCPFlowDirection{reassembly.TCPDirClientToServer, reassembly.TCPDirServerToClient} {
			server := c.firstIsServer != (direction == reassembly.TCPDirServerToClient)
			if begin, stopped := c.control.StoppedOffset(server); stopped {
				c.observer.StopHTTPDirection(direction, begin)
			}
		}
	}
	c.TCPStreamConnection.ReassembledSG(sg, ac)
}
func (c *nativeHTTPConnection) CompareRetainedOverlap(direction reassembly.TCPFlowDirection, sequence reassembly.Sequence, incoming []byte) int {
	differing := c.control.CompareRetainedOverlap(direction, sequence, incoming)
	if observer, ok := c.observer.(HTTPRetainedOverlapObserver); ok {
		differing = max(differing, observer.CompareHTTPRetainedOverlap(direction, sequence, incoming))
	}
	if differing != 0 {
		c.control.Fail()
		if c.observer != nil {
			c.observer.FailHTTPStream()
		}
		c.TCPStreamConnection.FenceRetainedInterpretation()
		return differing
	}
	return c.TCPStreamConnection.CompareRetainedOverlap(direction, sequence, incoming)
}
func (c *nativeHTTPConnection) ReassemblyDiscontinuity(fault reassembly.Discontinuity) {
	c.control.Fail()
	if c.observer != nil {
		c.observer.FailHTTPStream()
	}
	c.TCPStreamConnection.ReassemblyDiscontinuity(fault)
}
func (c *nativeHTTPConnection) ReassemblyComplete(ac reassembly.AssemblerContext) bool {
	c.control.End()
	result := c.TCPStreamConnection.ReassemblyComplete(ac)
	c.lifecycle.Lock()
	c.completed = true
	c.lifecycle.Unlock()
	c.retire()
	return result
}

func (c *nativeHTTPConnection) workerDone() {
	c.lifecycle.Lock()
	c.workers--
	c.lifecycle.Unlock()
	c.retire()
}

func (c *nativeHTTPConnection) retire() {
	c.lifecycle.Lock()
	retire := c.completed && c.workers == 0 && !c.retired
	if retire {
		c.retired = true
	}
	c.lifecycle.Unlock()
	if !retire {
		return
	}
	// No worker can publish after this join; discard terminal authority even
	// when a capture ended before an associated final reply was observed.
	c.control.Fail()
	c.endObserver()
	c.factory.admissionMu.Lock()
	delete(c.factory.controls, c)
	if c.factory.retirementChanged != nil {
		close(c.factory.retirementChanged)
		c.factory.retirementChanged = nil
	}
	c.factory.admissionMu.Unlock()
}

func (c *nativeHTTPConnection) endObserver() {
	c.observerEnd.Do(func() {
		if c.observer != nil {
			c.observer.EndHTTPStream()
		}
	})
}

func (c *nativeHTTPConnection) abort() {
	c.control.Fail()
	if c.observer != nil {
		c.observer.FailHTTPStream()
	}
	c.lifecycle.Lock()
	base := c.TCPStreamConnection
	c.lifecycle.Unlock()
	if base != nil {
		base.ReassemblyDiscontinuity(reassembly.Discontinuity{})
	}
}
