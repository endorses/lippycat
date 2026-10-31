//go:build cli || all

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
}

func (c *nativeHTTPConnection) ReassembledSG(sg reassembly.ScatterGather, ac reassembly.AssemblerContext) {
	if err := c.control.Observe(sg); err != nil {
		c.control.Fail()
		reason := reassembly.QueueOverflow
		if _, _, _, skip := sg.Info(); skip > 0 {
			reason = reassembly.SequenceGap
		}
		c.TCPStreamConnection.ReassemblyDiscontinuity(reassembly.Discontinuity{Reason: reason})
		return
	}
	c.TCPStreamConnection.ReassembledSG(sg, ac)
}
func (c *nativeHTTPConnection) CompareRetainedOverlap(direction reassembly.TCPFlowDirection, sequence reassembly.Sequence, incoming []byte) int {
	if differing := c.control.CompareRetainedOverlap(direction, sequence, incoming); differing != 0 {
		c.TCPStreamConnection.FenceRetainedInterpretation()
		return differing
	}
	return c.TCPStreamConnection.CompareRetainedOverlap(direction, sequence, incoming)
}
func (c *nativeHTTPConnection) ReassemblyDiscontinuity(fault reassembly.Discontinuity) {
	c.control.Fail()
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
	c.factory.admissionMu.Lock()
	delete(c.factory.controls, c)
	c.factory.admissionMu.Unlock()
}

func (c *nativeHTTPConnection) abort() {
	c.control.Fail()
	c.lifecycle.Lock()
	base := c.TCPStreamConnection
	c.lifecycle.Unlock()
	if base != nil {
		base.ReassemblyDiscontinuity(reassembly.Discontinuity{})
	}
}
