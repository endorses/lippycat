//go:build tui || all

package tui

import (
	"bytes"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	sharedsip "github.com/endorses/lippycat/internal/pkg/sip"
	"github.com/endorses/lippycat/internal/pkg/voip"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// Offline SIP framing is synchronous: media endpoints discovered in one packet
// are registered before the next ordered packet is analyzed. No worker may
// mutate a packet after its immutable detail has been written to storage.
type offlineSIPFactory struct {
	handler                            *TUISIPHandler
	streams                            int
	buffered                           int
	err                                error
	LastEvent                          *sharedsip.Event
	CurrentID                          offline.PacketID
	Flushing                           bool
	OnEvent                            func(offline.PacketID, sharedsip.Event) error
	maxMessage, maxStreams, maxContent int
	integrityFaults                    uint64 // affected native generations, not packets or bytes
}

const offlineSIPBufferLimit = 16 << 20
const offlineSIPStreamLimit = 4096

func newOfflineSIPFactory(h *TUISIPHandler, configs ...voip.Config) *offlineSIPFactory {
	f := &offlineSIPFactory{handler: h, maxMessage: sharedsip.MaxMessageSize, maxContent: sharedsip.MaxMessageSize, maxStreams: offlineSIPStreamLimit}
	if len(configs) > 0 {
		cfg := configs[0]
		if cfg.MaxStreams > 0 {
			f.maxStreams = min(f.maxStreams, cfg.MaxStreams)
		}
		if cfg.Security.MaxMessageSize > 0 {
			f.maxMessage = min(f.maxMessage, cfg.Security.MaxMessageSize)
		}
		if cfg.Security.MaxContentLength > 0 {
			f.maxContent = min(f.maxContent, cfg.Security.MaxContentLength)
		}
	}
	return f
}

// IntegrityFaults counts native generations fenced by conflicting retained bytes.
func (f *offlineSIPFactory) IntegrityFaults() uint64 { return f.integrityFaults }

func (f *offlineSIPFactory) Err() error      { return f.err }
func (f *offlineSIPFactory) Shutdown() error { return f.err }
func (f *offlineSIPFactory) New(n, t gopacket.Flow, _ *layers.TCP, _ reassembly.AssemblerContext) reassembly.Stream {
	f.streams++
	if f.streams > f.maxStreams && f.err == nil {
		f.err = fmt.Errorf("offline SIP reassembly exceeds %d streams", f.maxStreams)
	}
	return &offlineSIPStream{factory: f, network: n, transport: t}
}

type offlineSIPStream struct {
	factory            *offlineSIPFactory
	network, transport gopacket.Flow
	data               [2][]byte
	ranges             [2][]offlineSIPSequenceRange
	closed             bool
	failed             bool
	packetID           [2]offline.PacketID
	timestamp          [2]time.Time
	source             [2]pipeline.SourceProvenance
}

func (s *offlineSIPStream) Accept(tcp *layers.TCP, ci gopacket.CaptureInfo, dir reassembly.TCPFlowDirection, _ reassembly.Sequence, start *bool, _ reassembly.AssemblerContext) bool {
	if s.closed || s.failed {
		return false
	}
	i := 0
	if dir == reassembly.TCPDirServerToClient {
		i = 1
	}
	if len(tcp.Payload) > 0 {
		s.packetID[i] = s.factory.CurrentID
		s.timestamp[i] = ci.Timestamp
		s.source[i] = offlineSIPSource(ci)
	}
	*start = true
	return s.factory.err == nil
}

type offlineSIPSequenceRange struct {
	begin, end int
	sequence   reassembly.Sequence
}

func (s *offlineSIPStream) clear(i int) {
	s.factory.buffered -= len(s.data[i])
	s.data[i], s.ranges[i] = nil, nil
}
func (s *offlineSIPStream) consume(i, n int) {
	s.factory.buffered -= n
	kept := s.ranges[i][:0]
	for _, span := range s.ranges[i] {
		if span.end <= n {
			continue
		}
		if span.begin < n {
			span.sequence = span.sequence.Add(n - span.begin)
			span.begin = n
		}
		span.begin -= n
		span.end -= n
		kept = append(kept, span)
	}
	s.ranges[i] = kept
	if len(kept) == 0 {
		s.ranges[i] = nil
	}
	s.data[i] = bytes.Clone(s.data[i][n:])
	if len(s.data[i]) == 0 {
		s.data[i] = nil
	}
}
func (s *offlineSIPStream) ReassemblyComplete(_ reassembly.AssemblerContext) bool {
	if !s.closed {
		s.closed = true
		s.clear(0)
		s.clear(1)
		s.factory.streams--
	}
	return true
}
func (s *offlineSIPStream) ReassemblyDiscontinuity(d reassembly.Discontinuity) {
	if d.Reason != reassembly.ConflictingOverlap {
		return
	}
	if s.closed || s.failed {
		return
	}
	s.failed = true
	s.factory.integrityFaults++
	s.clear(0)
	s.clear(1)
	s.packetID = [2]offline.PacketID{}
	s.timestamp = [2]time.Time{}
	s.source = [2]pipeline.SourceProvenance{}
}

func (s *offlineSIPStream) ReassembledSG(sg reassembly.ScatterGather, ac reassembly.AssemblerContext) {
	if s.closed || s.failed || s.factory.err != nil {
		return
	}
	dir, _, _, skip := sg.Info()
	i := 0
	if dir == reassembly.TCPDirServerToClient {
		i = 1
	}
	if skip != 0 {
		s.clear(i)
	}
	n, _ := sg.Lengths()
	if n == 0 {
		return
	}
	data := sg.Fetch(n)
	consumedSG := 0
	// Feed bounded chunks so a large scatter/gather never becomes a large copy.
	for len(data) > 0 {
		room := s.factory.maxMessage - len(s.data[i])
		if room == 0 {
			s.factory.err = fmt.Errorf("offline SIP frame exceeds %d bytes", sharedsip.MaxMessageSize)
			return
		}
		take := min(room, len(data))
		if s.factory.buffered+take > offlineSIPBufferLimit {
			s.factory.err = fmt.Errorf("offline SIP framing exceeds %d buffered bytes", offlineSIPBufferLimit)
			return
		}
		previous := len(s.data[i])
		next := make([]byte, len(s.data[i])+take)
		copy(next, s.data[i])
		copy(next[len(s.data[i]):], data[:take])
		// Positions describe only the owned bytes appended from this SG.
		reassembly.ForEachSequenceRange(sg, func(begin, end int, sequence reassembly.Sequence) {
			lo, hi := max(begin, consumedSG), min(end, consumedSG+take)
			if lo >= hi {
				return
			}
			span := offlineSIPSequenceRange{begin: previous + lo - consumedSG, end: previous + hi - consumedSG, sequence: sequence.Add(lo - begin)}
			ranges := s.ranges[i]
			if last := len(ranges) - 1; last >= 0 && ranges[last].end == span.begin && ranges[last].sequence.Add(ranges[last].end-ranges[last].begin) == span.sequence {
				ranges[last].end = span.end
			} else {
				ranges = append(ranges, span)
			}
			s.ranges[i] = ranges
		})
		s.data[i] = next
		s.factory.buffered += take
		data = data[take:]
		origin := func(end int) (offline.PacketID, time.Time, pipeline.SourceProvenance) {
			if ac != nil && !s.factory.Flushing {
				ci := ac.GetCaptureInfo()
				if id, ok := offlineSIPOrigin(ci); ok && id == s.factory.CurrentID {
					return id, ci.Timestamp, offlineSIPSource(ci)
				}
			}
			ci := sg.CaptureInfo(consumedSG + end - previous - 1)
			if id, ok := offlineSIPOrigin(ci); ok {
				return id, ci.Timestamp, offlineSIPSource(ci)
			}
			return s.packetID[i], s.timestamp[i], s.source[i]
		}
		s.parse(i, origin)
		consumedSG += take
		if s.factory.err != nil {
			return
		}
	}
}
func (s *offlineSIPStream) parse(i int, origin func(int) (offline.PacketID, time.Time, pipeline.SourceProvenance)) {
	consumed := 0
	for len(s.data[i]) > 0 {
		b := s.data[i]
		lineEnd := bytes.IndexByte(b, '\n')
		if lineEnd < 0 {
			if len(b) == s.factory.maxMessage {
				s.clear(i)
			}
			return
		}
		if !sharedsip.IsStartLine(string(bytes.TrimSpace(b[:lineEnd]))) {
			s.consume(i, lineEnd+1)
			consumed += lineEnd + 1
			continue
		}
		end, sep := bytes.Index(b, []byte("\r\n\r\n")), 4
		if end < 0 {
			end, sep = bytes.Index(b, []byte("\n\n")), 2
		}
		if end < 0 {
			return
		}
		length := 0
		seen := false
		for _, line := range bytes.Split(b[:end], []byte("\n"))[1:] {
			key, val, ok := strings.Cut(string(line), ":")
			if !ok {
				continue
			}
			key = strings.ToLower(strings.TrimSpace(key))
			if key != "content-length" && key != "l" {
				continue
			}
			value, err := strconv.Atoi(strings.TrimSpace(val))
			if err != nil || value < 0 || (seen && value != length) {
				s.factory.err = fmt.Errorf("offline SIP frame has invalid Content-Length")
				return
			}
			length = value
			seen = true
		}
		if length > s.factory.maxMessage-end-sep || length > s.factory.maxContent {
			s.factory.err = fmt.Errorf("offline SIP frame exceeds %d bytes", sharedsip.MaxMessageSize)
			return
		}
		total := end + sep + length
		if len(b) < total {
			return
		}
		nf, tf := s.network, s.transport
		if i == 1 {
			nf = nf.Reverse()
			tf = tf.Reverse()
		}
		src, dst := net.JoinHostPort(nf.Src().String(), tf.Src().String()), net.JoinHostPort(nf.Dst().String(), tf.Dst().String())
		packetID, ts, source := origin(consumed + total)
		event, err := sharedsip.Parse(b[:total], sharedsip.OptionsForEndpoints(ts, src, dst))
		if err == nil && s.factory.handler.HandleParsedSIPMessageFromSource(b[:total], event, src, dst, nf, tf, source) {
			s.factory.LastEvent = &event
			if s.factory.OnEvent != nil {
				s.factory.err = s.factory.OnEvent(packetID, event)
				if s.factory.err != nil {
					return
				}
			}
		}
		s.consume(i, total)
		consumed += total
	}
}

// Packet identity travels with reassembly pages, including repeated timestamps
// and delayed EOF delivery. It does not require a capture-sized lookup table.
type offlineSIPAssemblerContext struct{ info gopacket.CaptureInfo }

func (c offlineSIPAssemblerContext) GetCaptureInfo() gopacket.CaptureInfo { return c.info }
func offlineSIPContext(info gopacket.CaptureInfo, id offline.PacketID, source ...pipeline.SourceProvenance) offlineSIPAssemblerContext {
	info.AncillaryData = []any{id}
	if len(source) > 0 {
		info.AncillaryData = append(info.AncillaryData, source[0])
	}
	return offlineSIPAssemblerContext{info}
}
func offlineSIPOrigin(info gopacket.CaptureInfo) (offline.PacketID, bool) {
	for _, v := range info.AncillaryData {
		if id, ok := v.(offline.PacketID); ok {
			return id, true
		}
	}
	return 0, false
}

func offlineSIPSource(info gopacket.CaptureInfo) pipeline.SourceProvenance {
	for _, value := range info.AncillaryData {
		if source, ok := value.(pipeline.SourceProvenance); ok {
			return source
		}
	}
	return pipeline.SourceProvenance{}
}

// CompareRetainedOverlap borrows only the current synchronous framing owner.
// Emitted messages and discarded resynchronization prefixes are not history.
// Native pages are checked separately before this optional consumer callback.
func (s *offlineSIPStream) CompareRetainedOverlap(direction reassembly.TCPFlowDirection, sequence reassembly.Sequence, incoming []byte) int {
	if s.closed || s.failed {
		return 0
	}
	i := 0
	if direction == reassembly.TCPDirServerToClient {
		i = 1
	}
	differing := 0
	for _, span := range s.ranges[i] {
		// Widen before negating: the antipodal sequence difference may be MinInt32.
		offset := int64(sequence.Difference(span.sequence))
		length := span.end - span.begin
		if offset >= int64(len(incoming)) || offset <= -int64(length) {
			continue
		}
		inputOffset, retainedOffset := 0, 0
		if offset < 0 {
			retainedOffset = int(-offset)
		} else {
			inputOffset = int(offset)
		}
		n := min(len(incoming)-inputOffset, length-retainedOffset)
		retained := s.data[i][span.begin+retainedOffset : span.begin+retainedOffset+n]
		for j, b := range retained {
			if b != incoming[inputOffset+j] {
				differing++
			}
		}
	}
	return differing
}
