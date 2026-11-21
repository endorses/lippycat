package eventanalysis

import (
	"bytes"

	"github.com/endorses/lippycat/internal/pkg/events"
	httpparser "github.com/endorses/lippycat/internal/pkg/http"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
)

func (s *applicationStream) httpOwner() *applicationStream {
	if s.owner != nil {
		return s.owner
	}
	return s
}

func (s *applicationStream) httpFromServer() bool {
	owner := s.httpOwner()
	return (s != owner) != owner.httpFirstIsServer
}

// observeHTTPControl runs in serialized assembler order before message emission.
// Its budget includes application framing plus the control owner's retained
// request authority; separate directions do not multiply the existing envelope.
func (s *applicationStream) observeHTTPControl(sg reassembly.ScatterGather, ctx reassemblyContext, chunk []byte, retained int, prior bool) bool {
	if s.httpControl == nil {
		half := s
		direction, _, _, _ := sg.Info()
		if direction == reassembly.TCPDirServerToClient {
			half = s.reverse
		}
		src, dst := flowPort(s.tcpFlow.Src()), flowPort(s.tcpFlow.Dst())
		configured := s.runtime.configuredHTTPFlow(s.tcpFlow)
		hint := ctx.protocolHint
		if hint == "" && half != nil {
			hint = half.protocolHint
		}
		if !configured && (s.runtime.configuredTLSFlow(s.tcpFlow) || (half != nil && half.isDNSStream(hint)) || hint == "tls" || isTLSPort(src) || isTLSPort(dst)) {
			return true
		}
		if !configured && hint != "http" && (half == nil || half.framedProtocol != "http") && !isHTTPPort(src) && !isHTTPPort(dst) {
			return true
		}
		// Earlier generic input cannot be replayed in cross-direction capture
		// order. A late hint cannot manufacture request/response authority.
		if prior {
			return false
		}
		sourceServer, destinationServer := isHTTPPort(src), isHTTPPort(dst)
		if configured {
			sourceServer, destinationServer = s.runtime.configuredHTTPPort(src), s.runtime.configuredHTTPPort(dst)
		}
		firstIsServer := sourceServer && !destinationServer
		if !configured && httpparser.NewParser().RecognizesPayload(chunk) {
			currentIsServer := bytes.HasPrefix(chunk, []byte("HTTP/"))
			firstIsServer = currentIsServer
			if direction == reassembly.TCPDirServerToClient {
				firstIsServer = !firstIsServer
			}
		} else if sourceServer == destinationServer {
			return false
		}
		if !s.reserveHTTPWorkspace() {
			return false
		}
		s.httpFirstIsServer = firstIsServer
		s.httpControl = httpparser.NewControlWithHeaderLimit(maxReassembledApplicationBytes, s.runtime.httpHeaderLimit(), firstIsServer)
	}
	return s.httpControl.ObserveWithBudget(sg, maxReassembledApplicationBytes-retained-len(chunk)) == nil
}

// HTTPControlFlags supplies conservative captured header provenance without
// coupling the shared framer to event schemas or output encodings.
func (c reassemblyContext) HTTPControlFlags() (partial, filtered bool) {
	return c.partial || c.source.Partial, c.scope == events.CaptureScopeFiltered
}

func mergeHTTPRequestAuthority(mark reassemblyMark, decision httpparser.ControlDecision) reassemblyMark {
	if decision.Associated {
		mark.ctx.partial = mark.ctx.partial || decision.Request.Partial
		if decision.Request.Filtered {
			mark.ctx.scope = events.CaptureScopeFiltered
		}
	}
	return mark
}
