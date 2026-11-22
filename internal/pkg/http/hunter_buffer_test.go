//go:build hunter || tap || all

package http

import (
	"fmt"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"testing"
	"time"
	"unsafe"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

type retentionSnapshot struct {
	mask      uint64
	intersect func()
}

func (v *retentionSnapshot) Bytes() int { return 16 }
func (v *retentionSnapshot) Intersect(other HTTPSelectionSnapshot, limit int) (HTTPSelectionSnapshot, error) {
	if v.intersect != nil {
		v.intersect()
	}
	if limit < 16 {
		return nil, fmt.Errorf("snapshot quota")
	}
	return &retentionSnapshot{mask: v.mask & other.(*retentionSnapshot).mask, intersect: v.intersect}, nil
}
func (v *retentionSnapshot) IndependentSnapshotSize() int { return 16 }
func (v *retentionSnapshot) IndependentSnapshot(limit int) (HTTPSelectionSnapshot, error) {
	if limit < 16 {
		return nil, fmt.Errorf("snapshot quota")
	}
	return &retentionSnapshot{mask: v.mask & 1}, nil
}

type retentionProvider struct {
	mask                                uint64
	budgetHook, snapshotHook, proofHook func()
	calls                               int
	proofBudget                         int
	intersect                           func()
}

func (p *retentionProvider) HTTPSnapshotSelectionBudget(capture.PacketInfo, int) (int, error) {
	if p.budgetHook != nil {
		p.budgetHook()
	}
	return 16, nil
}
func (p *retentionProvider) SnapshotHTTPSelection(capture.PacketInfo, int) (HTTPSelectionSnapshot, error) {
	p.calls++
	if p.snapshotHook != nil {
		p.snapshotHook()
	}
	return &retentionSnapshot{mask: p.mask, intersect: p.intersect}, nil
}
func (p *retentionProvider) HTTPOriginalOwnersBudget(HTTPSelectionSnapshot, int) (int, error) {
	if p.proofBudget > 0 {
		return p.proofBudget, nil
	}
	return 16, nil
}
func (p *retentionProvider) SelectHTTPContribution(a, b HTTPSelectionSnapshot, m *types.HTTPMetadata) (HTTPSelectedContribution, error) {
	return p.SelectHTTPOriginalOwners(a, []HTTPOwnerSelection{{Common: b, Metadata: m}}, 16)
}
func (p *retentionProvider) SelectHTTPOriginalOwners(v HTTPSelectionSnapshot, owners []HTTPOwnerSelection, _ int) (HTTPSelectedContribution, error) {
	if p.proofHook != nil {
		p.proofHook()
	}
	matched := v.(*retentionSnapshot).mask&1 != 0
	if len(owners) > 0 {
		matched = true
		for _, o := range owners {
			if o.Common.(*retentionSnapshot).mask&2 == 0 || o.Metadata.Path != "match" {
				matched = false
			}
		}
	}
	if !matched {
		return HTTPSelectedContribution{}, nil
	}
	return HTTPSelectedContribution{Bytes: 16, Forward: func(capture.PacketInfo, *data.PacketMetadata, func() bool) error { return nil }}, nil
}
func retentionPacket(t *testing.T, payload string) capture.PacketInfo {
	t.Helper()
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, SrcIP: []byte{10, 0, 0, 1}, DstIP: []byte{10, 0, 0, 2}, Protocol: layers.IPProtocolTCP}
	tcp := &layers.TCP{SrcPort: 1234, DstPort: 80, Seq: 1, ACK: true, Window: 1000}
	require.NoError(t, tcp.SetNetworkLayerForChecksum(ip))
	b := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(b, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ip, tcp, gopacket.Payload(payload)))
	packet := gopacket.NewPacket(b.Bytes(), layers.LayerTypeIPv4, gopacket.DecodeOptions{NoCopy: true, Lazy: true})
	return capture.PacketInfo{Packet: packet, LinkType: layers.LinkTypeRaw, Interface: "test"}
}
func retentionStore(t *testing.T, p *retentionProvider) (*HunterBufferStore, *HunterBufferSession) {
	t.Helper()
	s, e := NewHunterBufferStore(HunterBufferConfig{MaxBytes: 8 << 20, MaxPackets: 128, MaxSessions: 8, MaxContentBytes: 1 << 20, MaxBodySize: 4096}, p)
	require.NoError(t, e)
	session := s.Open(HunterSessionKey{Flow: "fixture"})
	require.NotNil(t, session)
	t.Cleanup(func() { s.Close(); require.Zero(t, s.Stats().RetainedBytes); require.Zero(t, s.Stats().ActiveSessions) })
	return s, session
}
func retentionAdd(t *testing.T, s *HunterBufferStore, h *HunterBufferSession, payload string, begin int64) HTTPOriginalID {
	t.Helper()
	id, e := s.Buffer(h, retentionPacket(t, payload))
	require.NoError(t, e)
	require.NoError(t, s.Register(h, id, HTTPOriginalRange{Begin: begin, End: begin + int64(len(payload))}))
	return id
}
func retentionComplete(t *testing.T, s *HunterBufferStore, h *HunterBufferSession, begin, end int64, accepted bool) {
	t.Helper()
	owner := HTTPOwnerID{HeaderBegin: begin}
	require.NoError(t, s.Cover(h, HTTPOriginalRange{Begin: begin, End: end}, owner))
	require.NoError(t, s.Resolve(h, owner, &types.HTTPMetadata{Path: "match", Headers: map[string]string{"Host": "test"}}, accepted))
}

func TestHTTPRetentionCoalescedEveryOwnerRequired(t *testing.T) {
	for _, accepted := range []bool{true, false} {
		t.Run(fmt.Sprint(accepted), func(t *testing.T) {
			s, h := retentionStore(t, &retentionProvider{mask: 2})
			retentionAdd(t, s, h, "abcdefgh", 0)
			retentionComplete(t, s, h, 0, 4, true)
			lease, e := s.AcquireReady(h)
			require.NoError(t, e)
			require.Nil(t, lease)
			retentionComplete(t, s, h, 4, 8, accepted)
			lease, e = s.AcquireReady(h)
			require.NoError(t, e)
			if !accepted {
				require.Nil(t, lease)
				return
			}
			require.NotNil(t, lease)
			require.Len(t, lease.Owners(), 2)
			before := s.Stats().RetainedBytes
			s.End(h)
			require.True(t, lease.Valid())
			require.Greater(t, s.Stats().RetainedBytes, uint64(0))
			require.LessOrEqual(t, s.Stats().RetainedBytes, before)
			lease.Release()
			lease.Release()
			require.Zero(t, s.Stats().RetainedBytes)
		})
	}
}
func TestHTTPRetentionIndependentNonmatchPreservesSemanticCandidate(t *testing.T) {
	s, h := retentionStore(t, &retentionProvider{mask: 2})
	retentionAdd(t, s, h, "payload", 0)
	before := s.Stats()
	lease, e := s.AcquireIndependent(h)
	require.NoError(t, e)
	require.Nil(t, lease)
	require.Equal(t, before, s.Stats())
	retentionComplete(t, s, h, 0, 7, true)
	lease, e = s.AcquireReady(h)
	require.NoError(t, e)
	require.NotNil(t, lease)
	lease.Release()
}

func TestHTTPRetentionIndependentNonmatchPreservesOnlyReadyFinalizedCandidate(t *testing.T) {
	for _, outcome := range []string{"accepted", "rejected", "incomplete"} {
		t.Run(outcome, func(t *testing.T) {
			s, h := retentionStore(t, &retentionProvider{mask: 2})
			retentionAdd(t, s, h, "payload", 0)
			if outcome != "incomplete" {
				retentionComplete(t, s, h, 0, 7, outcome == "accepted")
			}
			s.End(h)
			before := s.Stats()
			lease, err := s.AcquireIndependent(h)
			require.NoError(t, err)
			require.Nil(t, lease, "no independent packet-local proof exists")
			require.Equal(t, before, s.Stats(), "an unsuccessful probe cannot consume ready completed HTTP evidence")
			lease, err = s.AcquireReady(h)
			require.NoError(t, err)
			if outcome == "accepted" {
				require.NotNil(t, lease)
				require.NotNil(t, lease.Selected().Forward)
				lease.Release()
			} else {
				require.Nil(t, lease, "EOF never manufactures authority for rejected or incomplete originals")
			}
			require.Zero(t, s.Stats().RetainedPackets)
		})
	}
}
func TestHTTPRetentionIndependentContributionSurvivesEarlyRelease(t *testing.T) {
	p := &retentionProvider{mask: 1}
	s, h := retentionStore(t, p)
	id, e := s.Buffer(h, retentionPacket(t, "ab"))
	require.NoError(t, e)
	lease, e := s.AcquireIndependent(h)
	require.NoError(t, e)
	require.NotNil(t, lease)
	lease.Release()
	require.Zero(t, s.Stats().RetainedPackets)
	require.NoError(t, s.Register(h, id, HTTPOriginalRange{End: 2}))
	p.mask = 2
	retentionAdd(t, s, h, "cd", 2)
	retentionComplete(t, s, h, 0, 4, true)
	lease, e = s.AcquireReady(h)
	require.NoError(t, e)
	require.Nil(t, lease, "later policy cannot authorize earlier fragment's HTTP contribution")
	s.Abort(h)
	require.Zero(t, s.Stats().RetainedBytes)
}
func TestHTTPRetentionIndependentCannotBypassLocalRejection(t *testing.T) {
	s, h := retentionStore(t, &retentionProvider{mask: 3})
	retentionAdd(t, s, h, "abc", 0)
	retentionComplete(t, s, h, 0, 3, false)
	lease, e := s.AcquireIndependent(h)
	require.NoError(t, e)
	require.Nil(t, lease)
	require.Zero(t, s.Stats().RetainedPackets)
}
func TestHTTPRetentionStopPreservesIndependentAndFencesSemantic(t *testing.T) {
	for _, independent := range []bool{true, false} {
		t.Run(fmt.Sprint(independent), func(t *testing.T) {
			s, h := retentionStore(t, &retentionProvider{mask: 3})
			id, e := s.Buffer(h, retentionPacket(t, "bad"))
			require.NoError(t, e)
			s.StopDirection(h, 0, 0)
			require.ErrorIs(t, s.Register(h, id, HTTPOriginalRange{End: 3}), ErrHTTPOriginalUnavailable)
			var lease *HunterOriginalLease
			if independent {
				lease, e = s.AcquireIndependent(h)
				require.NotNil(t, lease)
				lease.Release()
			} else {
				lease, e = s.AcquireReady(h)
				require.Nil(t, lease)
			}
			require.NoError(t, e)
			require.Zero(t, s.Stats().RetainedPackets)
		})
	}
}
func TestHTTPRetentionOverlapCountsUniqueBytesAndFencesLeases(t *testing.T) {
	s, h := retentionStore(t, &retentionProvider{mask: 2})
	retentionAdd(t, s, h, "abc", 0)
	retentionAdd(t, s, h, "abc", 0)
	retentionComplete(t, s, h, 0, 3, true)
	lease, e := s.AcquireReady(h)
	require.NoError(t, e)
	require.NotNil(t, lease)
	require.Equal(t, 1, s.CompareRetainedOverlap(h, 0, 0, []byte("axc")))
	require.False(t, lease.Valid())
	require.Positive(t, s.Stats().RetainedBytes)
	lease.Release()
	require.Zero(t, s.Stats().RetainedBytes)
}
func TestHTTPRetentionHistoryWaitsForCoalescedAndProducerRelease(t *testing.T) {
	s, h := retentionStore(t, &retentionProvider{mask: 2})
	retentionAdd(t, s, h, "abcdefgh", 0)
	retentionComplete(t, s, h, 0, 4, true)
	require.NoError(t, s.RetireReleasedThrough(h, 0, 4))
	require.NotNil(t, h.spans[0])
	retentionComplete(t, s, h, 4, 8, true)
	lease, e := s.AcquireReady(h)
	require.NoError(t, e)
	require.NotNil(t, lease)
	require.NoError(t, s.RetireReleasedThrough(h, 0, 8))
	require.NotNil(t, h.spans[0])
	lease.Release()
	require.Nil(t, h.spans[0])
	require.Nil(t, h.owners)
}
func TestHTTPRetentionReservationAndCallbacksOutsideLock(t *testing.T) {
	p := &retentionProvider{mask: 2}
	s, h := retentionStore(t, p)
	p.budgetHook = func() {
		stats := s.Stats()
		require.Positive(t, stats.RetainedRawBytes)
		require.Equal(t, 1, stats.Admissions)
	}
	p.snapshotHook = func() { require.Positive(t, s.Stats().RetainedMetadataBytes) }
	p.proofHook = func() { require.Equal(t, 1, s.Stats().LeasedPackets) }
	retentionAdd(t, s, h, "abc", 0)
	retentionComplete(t, s, h, 0, 3, true)
	lease, e := s.AcquireReady(h)
	require.NoError(t, e)
	require.NotNil(t, lease)
	lease.Release()
}
func TestHTTPRetentionAbortDuringSnapshotKeepsReservation(t *testing.T) {
	p := &retentionProvider{mask: 2}
	s, h := retentionStore(t, p)
	entered, proceed := make(chan struct{}), make(chan struct{})
	p.snapshotHook = func() { close(entered); <-proceed }
	done := make(chan error, 1)
	packet := retentionPacket(t, "abc")
	go func() { _, e := s.Buffer(h, packet); done <- e }()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("snapshot not called")
	}
	s.Abort(h)
	require.Positive(t, s.Stats().RetainedBytes)
	close(proceed)
	require.Error(t, <-done)
	require.Zero(t, s.Stats().RetainedBytes)
}
func TestHTTPRetentionUnknownAncillaryRefusedBeforeProvider(t *testing.T) {
	p := &retentionProvider{mask: 2}
	s, h := retentionStore(t, p)
	packet := retentionPacket(t, "abc")
	packet.Packet.Metadata().AncillaryData = []any{map[string]string{"mutable": "bad"}}
	before := s.Stats()
	_, e := s.Buffer(h, packet)
	require.Error(t, e)
	require.Zero(t, p.calls)
	require.Equal(t, before, s.Stats())
}
func TestHTTPRetentionRawAndMetadataDetached(t *testing.T) {
	s, h := retentionStore(t, &retentionProvider{mask: 2})
	packet := retentionPacket(t, "abc")
	packet.Packet.Metadata().AncillaryData = []any{"immutable", 42}
	id, e := s.Buffer(h, packet)
	require.NoError(t, e)
	packet.Packet.Data()[len(packet.Packet.Data())-1] = 'X'
	packet.Packet.Metadata().AncillaryData[0] = "changed"
	require.NoError(t, s.Register(h, id, HTTPOriginalRange{End: 3}))
	metadata := &types.HTTPMetadata{Path: "match", Headers: map[string]string{"Host": "original"}}
	owner := HTTPOwnerID{}
	require.NoError(t, s.Cover(h, HTTPOriginalRange{End: 3}, owner))
	require.NoError(t, s.Resolve(h, owner, metadata, true))
	metadata.Path = "different"
	metadata.Headers["Host"] = "changed"
	lease, e := s.AcquireReady(h)
	require.NoError(t, e)
	require.NotNil(t, lease)
	require.Equal(t, byte('c'), lease.Info().Packet.Data()[len(lease.Info().Packet.Data())-1])
	require.Equal(t, "immutable", lease.Info().Packet.Metadata().AncillaryData[0])
	require.Equal(t, "original", lease.Owners()[0].Metadata.Headers["Host"])
	lease.Release()
}

func TestHTTPRetentionQuotasRefuseBeforeProvidersAndDoNotEvict(t *testing.T) {
	p := &retentionProvider{mask: 2}
	s, h := retentionStore(t, p)
	packet := retentionPacket(t, "abc")
	metadata, ok := httpOriginalMetadataSize(packet)
	require.True(t, ok)
	// The original descriptor and snapshot descriptor are reserved before even
	// asking the external provider for its immutable snapshot bound.
	base := uint64(len(packet.Packet.Data())) + metadata + uint64(unsafe.Sizeof(hunterOriginal{})) + uint64(unsafe.Sizeof(hunterSnapshot{}))
	s.cfg.MaxBytes = s.Stats().RetainedBytes + base - 1
	_, e := s.Buffer(h, packet)
	require.Error(t, e)
	require.Zero(t, p.calls)
	require.Zero(t, s.Stats().RetainedPackets)
	s.cfg.MaxBytes = 8 << 20
	s.cfg.MaxPackets = 1
	id, e := s.Buffer(h, packet)
	require.NoError(t, e)
	before := s.Stats()
	_, e = s.Buffer(h, packet)
	require.Error(t, e)
	require.Equal(t, before, s.Stats())
	require.Equal(t, 1, p.calls)
	require.True(t, s.DropOriginal(h, id))
}
func TestHTTPRetentionProofReservationPrecedesSelection(t *testing.T) {
	p := &retentionProvider{mask: 2}
	s, h := retentionStore(t, p)
	retentionAdd(t, s, h, "abc", 0)
	retentionComplete(t, s, h, 0, 3, true)
	called := false
	p.proofHook = func() { called = true }
	p.proofBudget = s.cfg.MaxContentBytes
	lease, e := s.AcquireReady(h)
	require.Error(t, e)
	require.Nil(t, lease)
	require.False(t, called)
	require.Zero(t, s.Stats().RetainedBytes)
}
func TestHTTPRetentionEOFWaitsForWorkersAndLeaseRelease(t *testing.T) {
	s, h := retentionStore(t, &retentionProvider{mask: 2})
	require.True(t, s.WorkerStart(h))
	retentionAdd(t, s, h, "abc", 0)
	s.End(h)
	require.Equal(t, 1, s.Stats().ActiveSessions)
	retentionComplete(t, s, h, 0, 3, true)
	s.WorkerDone(h)
	lease, e := s.AcquireReady(h)
	require.NoError(t, e)
	require.NotNil(t, lease)
	require.True(t, lease.Valid())
	lease.Release()
	require.Zero(t, s.Stats().RetainedBytes)
}
func TestHTTPRetentionMetadataReservationPinsGeneration(t *testing.T) {
	s, h := retentionStore(t, &retentionProvider{mask: 2})
	q, e := s.ReserveMetadata(h, 256)
	require.NoError(t, e)
	require.True(t, q.Grow(128))
	require.True(t, q.Shrink(128))
	s.Abort(h)
	require.Equal(t, 1, s.Stats().ActiveSessions)
	replacement := s.Open(h.Key())
	require.NotNil(t, replacement)
	require.NotEqual(t, h.ID(), replacement.ID())
	require.False(t, q.Grow(1))
	q.Release()
	q.Release()
	require.Equal(t, 1, s.Stats().ActiveSessions)
	s.End(replacement)
	require.Zero(t, s.Stats().RetainedBytes)
}
func TestHTTPRetentionAbortCountIsSessionLocalAndExactOnce(t *testing.T) {
	s, h := retentionStore(t, &retentionProvider{mask: 3})
	other := s.Open(HunterSessionKey{Flow: "other"})
	require.NotNil(t, other)
	retentionAdd(t, s, other, "other", 0)
	retentionAdd(t, s, h, "abc", 0)
	retentionComplete(t, s, h, 0, 3, true)
	lease, e := s.AcquireReady(h)
	require.NoError(t, e)
	require.NotNil(t, lease)
	require.Equal(t, uint64(1), s.AbortCount(h))
	require.Zero(t, s.AbortCount(h))
	require.False(t, lease.Valid())
	require.Equal(t, 2, s.Stats().RetainedPackets)
	lease.Release()
	require.Equal(t, 1, s.Stats().RetainedPackets)
}
func TestHTTPRetentionAbortDuringIntersectionRetainsInputs(t *testing.T) {
	p := &retentionProvider{mask: 2}
	s, h := retentionStore(t, p)
	entered, proceed := make(chan struct{}), make(chan struct{})
	p.intersect = func() { close(entered); <-proceed }
	retentionAdd(t, s, h, "abc", 0)
	done := make(chan error, 1)
	go func() { done <- s.Cover(h, HTTPOriginalRange{End: 3}, HTTPOwnerID{}) }()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("intersection not entered")
	}
	before := s.Stats().RetainedBytes
	require.Equal(t, uint64(1), s.AbortCount(h))
	require.Equal(t, before, s.Stats().RetainedBytes, "active provider inputs remain charged")
	close(proceed)
	require.Error(t, <-done)
	require.Zero(t, s.Stats().RetainedBytes)
}
func TestHTTPRetentionStopDuringIntersectionKeepsIndependentAuthority(t *testing.T) {
	p := &retentionProvider{mask: 3}
	s, h := retentionStore(t, p)
	entered, proceed := make(chan struct{}), make(chan struct{})
	p.intersect = func() { close(entered); <-proceed }
	retentionAdd(t, s, h, "abc", 0)
	done := make(chan error, 1)
	go func() { done <- s.Cover(h, HTTPOriginalRange{End: 3}, HTTPOwnerID{}) }()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("intersection not entered")
	}
	s.StopDirection(h, 0, 0)
	close(proceed)
	require.NoError(t, <-done)
	require.NoError(t, s.Resolve(h, HTTPOwnerID{}, &types.HTTPMetadata{Path: "match"}, true))
	lease, e := s.AcquireIndependent(h)
	require.NoError(t, e)
	require.NotNil(t, lease)
	lease.Release()
	require.Zero(t, s.Stats().RetainedPackets)
}
func TestHTTPRetentionProvenanceArraysDetachedAndCharged(t *testing.T) {
	s, h := retentionStore(t, &retentionProvider{mask: 2})
	packet := retentionPacket(t, "abc")
	packet.SourcePath = "file.pcap"
	packet.Provenance = &offline.PacketProvenance{SourcePath: "original.pcap", OriginalCapture: gopacket.CaptureInfo{AncillaryData: []any{"original", uint64(42)}}, EffectiveCapture: gopacket.CaptureInfo{AncillaryData: []any{"effective"}}}
	empty := packet
	empty.Provenance = nil
	size, ok := httpOriginalMetadataSize(packet)
	require.True(t, ok)
	base, ok := httpOriginalMetadataSize(empty)
	require.True(t, ok)
	require.Greater(t, size, base+uint64(unsafe.Sizeof(offline.PacketProvenance{})))
	id, e := s.Buffer(h, packet)
	require.NoError(t, e)
	packet.Provenance.OriginalCapture.AncillaryData[0] = "changed"
	packet.Provenance.SourcePath = "changed"
	require.NoError(t, s.Register(h, id, HTTPOriginalRange{End: 3}))
	retentionComplete(t, s, h, 0, 3, true)
	lease, e := s.AcquireReady(h)
	require.NoError(t, e)
	require.NotNil(t, lease)
	require.Equal(t, "original", lease.Info().Provenance.OriginalCapture.AncillaryData[0])
	require.Equal(t, "original.pcap", lease.Info().Provenance.SourcePath)
	lease.Release()
}

func TestHTTPRetentionTargetedIndependentBypassesUnselectedHead(t *testing.T) {
	p := &retentionProvider{mask: 2}
	s, h := retentionStore(t, p)
	first := retentionAdd(t, s, h, "http", 0)
	p.mask = 1
	second, e := s.Buffer(h, retentionPacket(t, "ip"))
	require.NoError(t, e)
	lease, e := s.AcquireIndependentID(h, second)
	require.NoError(t, e)
	require.NotNil(t, lease)
	require.Empty(t, lease.Owners())
	lease.Release()
	require.NoError(t, s.Register(h, second, HTTPOriginalRange{Begin: 4, End: 6}))
	require.Equal(t, first, h.head.id)
	s.StopDirection(h, 0, 4)
	retentionComplete(t, s, h, 0, 4, true)
	lease, e = s.AcquireReady(h)
	require.NoError(t, e)
	require.NotNil(t, lease)
	lease.Release()
	s.End(h)
	require.Zero(t, s.Stats().RetainedBytes)
}
func TestHTTPRetentionIndependentNonmatchConcurrentEndDoesNotRestore(t *testing.T) {
	p := &retentionProvider{mask: 2}
	s, h := retentionStore(t, p)
	id := retentionAdd(t, s, h, "abc", 0)
	entered, proceed := make(chan struct{}), make(chan struct{})
	p.proofHook = func() { close(entered); <-proceed }
	done := make(chan error, 1)
	go func() {
		lease, e := s.AcquireIndependentID(h, id)
		if lease != nil {
			lease.Release()
		}
		done <- e
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("proof not entered")
	}
	s.End(h)
	close(proceed)
	require.NoError(t, <-done)
	require.Zero(t, s.Stats().RetainedBytes)
}

func TestHTTPRetentionTargetedNonmatchPreservesCaptureOrder(t *testing.T) {
	s, h := retentionStore(t, &retentionProvider{mask: 2})
	first := retentionAdd(t, s, h, "ab", 0)
	second := retentionAdd(t, s, h, "cd", 2)
	lease, e := s.AcquireIndependentID(h, second)
	require.NoError(t, e)
	require.Nil(t, lease)
	require.Equal(t, first, h.head.id)
	require.Equal(t, second, h.head.next.id)
	retentionComplete(t, s, h, 0, 4, true)
	lease, e = s.AcquireReady(h)
	require.NoError(t, e)
	require.NotNil(t, lease)
	require.Equal(t, "ab", string(lease.Info().Packet.TransportLayer().LayerPayload()))
	lease.Release()
	lease, e = s.AcquireReady(h)
	require.NoError(t, e)
	require.NotNil(t, lease)
	require.Equal(t, "cd", string(lease.Info().Packet.TransportLayer().LayerPayload()))
	lease.Release()
}
