package voip

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func exactAggregatorPacket(t *testing.T, packet *data.CapturedPacket, physical, effective time.Time, high *time.Time, missing bool) *data.CapturedPacket {
	t.Helper()
	packet = proto.Clone(packet).(*data.CapturedPacket)
	ci := func(at time.Time) *data.OfflineCaptureInfo {
		return &data.OfflineCaptureInfo{Timestamp: &data.OfflineCaptureTime{Seconds: at.Unix(), Nanoseconds: uint32(at.Nanosecond())}, CaptureLength: 20, OriginalLength: 20}
	}
	packet.Data = []byte{0x45, 0, 0, 20, 0, 0, 0, 0, 64, 1, 0, 0, 127, 0, 0, 1, 127, 0, 0, 2}
	packet.LinkType = 101
	packet.CaptureLength = 20
	packet.OriginalLength = 20
	p := &data.OfflinePacketProvenance{Version: 1, InputFile: "input.pcapng", CaptureEpoch: "file-epoch", Representation: 1, OriginalLinkType: 101, EffectiveLinkType: 101, Context: &data.OfflineCaptureContext{Format: 2, ByteOrder: 1, LinkType: 101, Snaplen: 65535, TimestampResolutionBase: 10, TimestampResolutionExponent: 9, TimestampMissing: missing}, OriginalCapture: ci(physical), EffectiveCapture: ci(effective)}
	packet.TimestampNs = packetwire.OfflineLegacyTimestamp(physical)
	if missing {
		p.OriginalCapture.Timestamp = nil
		packet.TimestampNs = 0
	} else if !physical.Equal(effective) {
		p.Derived = true
		p.Representation = 2
		packet.TimestampNs = packetwire.OfflineLegacyTimestamp(effective)
	}
	if high != nil {
		p.ObservationTime = &data.OfflineCaptureTime{Seconds: high.Unix(), Nanoseconds: uint32(high.Nanosecond())}
	}
	packet.OfflineProvenance = p
	_, err := packetwire.ValidateOfflinePacketProvenance(packet)
	require.NoError(t, err)
	return packet
}

func TestCallAggregatorExactFileAnalysisTimesAndScopedHighwater(t *testing.T) {
	for name, at := range map[string]time.Time{"wide": time.Date(2500, 1, 1, 0, 0, 0, 3, time.UTC), "go-zero": {}, "epoch": time.Unix(0, 0), "year-zero": time.Date(0, 1, 1, 0, 0, 0, 4, time.UTC), "missing": time.Unix(20, 0)} {
		t.Run(name, func(t *testing.T) {
			a := NewCallAggregator()
			a.SetClock(func() time.Time { panic("file scope sampled wall time") })
			a.AdvanceCaptureAnalysis("owned", at)
			physical := at.Add(-time.Second)
			if name == "missing" {
				physical = time.Time{}
			}
			invite := exactAggregatorPacket(t, transactionPacket("call", "INVITE", "INVITE", 0, 1, "first", time.Unix(1, 0)), physical, at, &at, name == "missing")
			before := proto.Clone(invite)
			a.ProcessPacketScopedAnalysis(invite, "source", "owned")
			call, ok := a.GetCall("call")
			require.True(t, ok)
			require.True(t, call.StartTime.Equal(at))
			require.True(t, call.LastPacketTime.Equal(at))
			require.True(t, proto.Equal(before, invite))
			backward := at.Add(-time.Hour)
			high := at.Add(time.Minute)
			bye := exactAggregatorPacket(t, transactionPacket("call", "BYE", "BYE", 0, 2, "bye", time.Unix(1, 0)), backward, backward, &high, false)
			a.ProcessPacketScopedAnalysis(bye, "source", "owned")
			call, ok = a.GetCall("call")
			require.True(t, ok)
			require.True(t, call.LastPacketTime.Equal(backward))
			require.True(t, call.TimewaitStart.Equal(backward))
			require.True(t, a.DecisionTime("call").Equal(high))
			require.False(t, a.IsTimewaitExpired("call"))
			a.AdvanceCaptureAnalysis("owned", high.Add(DefaultBYETimewait))
			require.True(t, a.IsTimewaitExpired("call"))
		})
	}
}

func TestCallAggregatorExactZeroRetryDeadlineAndRTPArrivalAvailability(t *testing.T) {
	a := NewCallAggregator()
	a.SetClock(func() time.Time { panic("file scope sampled wall time") })
	at := time.Time{}.Add(-a.retryWindow)
	a.AdvanceCaptureAnalysis("owned", at)
	invite := exactAggregatorPacket(t, transactionPacket("retry", "INVITE", "INVITE", 0, 1, "first", at), at, at, &at, false)
	a.ProcessPacketScopedAnalysis(invite, "source", "owned")
	failed := exactAggregatorPacket(t, transactionPacket("retry", "RESPONSE", "INVITE", 503, 1, "first", at), at, at, &at, false)
	a.ProcessPacketScopedAnalysis(failed, "source", "owned")
	require.True(t, a.calls["retry"].RetryDeadline.IsZero())
	require.True(t, a.calls["retry"].retryDeadlineKnown)
	candidate := &data.SIPMetadata{CallId: "retry", Method: "INVITE", CseqNumber: 2, ViaBranch: "second"}
	require.True(t, a.AcceptSIP(candidate))
	a.AdvanceCaptureAnalysis("owned", time.Time{})
	require.False(t, a.AcceptSIP(candidate), "known zero deadline expires inclusively")
	first := &data.CapturedPacket{Metadata: &data.PacketMetadata{Sip: &data.SIPMetadata{CallId: "rtp-zero"}, Rtp: &data.RTPMetadata{Sequence: 1, Timestamp: 0, PayloadType: 0}}}
	zero := time.Time{}
	a.ProcessPacketScopedAnalysis(exactAggregatorPacket(t, first, zero, zero, &zero, false), "source", "owned")
	second := proto.Clone(first).(*data.CapturedPacket)
	second.Metadata.Rtp.Sequence = 2
	second.Metadata.Rtp.Timestamp = 160
	next := zero.Add(40 * time.Millisecond)
	a.ProcessPacketScopedAnalysis(exactAggregatorPacket(t, second, next, next, &next, false), "source", "owned")
	call, ok := a.GetCall("rtp-zero")
	require.True(t, ok)
	require.Equal(t, 2, call.RTPStats.TotalPackets)
	require.InDelta(t, 1.25, call.RTPStats.Jitter, 0.000001)
}

func TestCallAggregatorMalformedExactTimeDoesNotMutate(t *testing.T) {
	a := NewCallAggregator()
	at := time.Unix(1, 0)
	a.AdvanceCaptureAnalysis("owned", at)
	packet := exactAggregatorPacket(t, transactionPacket("call", "INVITE", "INVITE", 0, 1, "first", at), at, at, &at, false)
	packet.TimestampNs++
	a.ProcessPacketScopedAnalysis(packet, "source", "owned")
	require.Zero(t, a.GetCallCount())
	require.True(t, a.analysisClocks["owned"].Now().Equal(at))
	packet.TimestampNs--
	packet.ProtoReflect().SetUnknown([]byte{0x9a, 1, 0})
	a.ProcessPacketScopedAnalysis(packet, "source", "owned")
	require.Zero(t, a.GetCallCount())
	require.True(t, a.analysisClocks["owned"].Now().Equal(at))
	legacy := transactionPacket("legacy", "INVITE", "INVITE", 0, 1, "first", at)
	legacy.TimestampNs = 0
	a.ProcessPacket(legacy, "source")
	call, ok := a.GetCall("legacy")
	require.True(t, ok)
	require.True(t, call.StartTime.Equal(time.Unix(0, 0)), "legacy zero keeps its previous epoch meaning")
}

func TestCallAggregatorFileRequiresExistingAnalysisOwner(t *testing.T) {
	a := NewCallAggregator()
	a.SetClock(func() time.Time { panic("unowned file sampled live expiry clock") })
	at := time.Unix(1, 0)
	packet := exactAggregatorPacket(t, transactionPacket("file", "INVITE", "INVITE", 0, 1, "first", at), at, at, &at, false)
	for _, scope := range []string{"", "not-owned"} {
		a.ProcessPacketScopedAnalysis(packet, "source", scope)
		require.Zero(t, a.GetCallCount())
		require.Empty(t, a.analysisClocks)
	}
}

func TestCallAggregatorFileMutationRejectsRetiredOrReplacedOwner(t *testing.T) {
	a := NewCallAggregator()
	a.SetClock(func() time.Time { panic("retired file sampled wall time") })
	at := time.Unix(1, 0)
	a.AdvanceCaptureAnalysis("owned", at)
	old := a.analysisClocks["owned"]
	packet := exactAggregatorPacket(t, transactionPacket("late", "INVITE", "INVITE", 0, 1, "first", at), at, at, &at, false)
	packet.Metadata.Rtp = &data.RTPMetadata{Sequence: 1, PayloadType: 0}
	a.FinishCaptureAnalysis("owned")
	a.processSIPPacketFromDomain(packet, "source", at, "source", "owned", old)
	a.processRTPPacketFromDomain(packet, "source", at, "owned", old)
	require.Zero(t, a.GetCallCount())
	require.Empty(t, a.analysisClocks)
	a.AdvanceCaptureAnalysis("owned", at.Add(time.Second))
	replacement := a.analysisClocks["owned"]
	require.NotSame(t, old, replacement)
	a.processSIPPacketFromDomain(packet, "source", at, "source", "owned", old)
	a.processRTPPacketFromDomain(packet, "source", at, "owned", old)
	require.Zero(t, a.GetCallCount())
	require.Same(t, replacement, a.analysisClocks["owned"])
	a.ProcessPacketScopedAnalysis(packet, "source", "owned")
	require.Equal(t, 1, a.GetCallCount())
	require.Same(t, replacement, a.calls["late"].analysisClock)
}

func TestCallAggregatorFileUnknownHighwaterKeepsOwnedClock(t *testing.T) {
	a := NewCallAggregator()
	at := time.Unix(1, 0)
	a.AdvanceCaptureAnalysis("owned", at)
	a.SetClock(func() time.Time { panic("file sampled live time") })
	future := at.Add(time.Hour)
	packet := exactAggregatorPacket(t, transactionPacket("call", "BYE", "BYE", 0, 1, "first", future), future, future, nil, false)
	a.ProcessPacketScopedAnalysis(packet, "source", "owned")
	call, ok := a.GetCall("call")
	require.True(t, ok)
	require.True(t, call.TimewaitStart.Equal(future))
	require.True(t, a.DecisionTime("call").Equal(at))
	require.False(t, a.IsTimewaitExpired("call"))
}
