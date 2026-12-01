package voip

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/callregistry"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestHunterScopedCallsPreserveRawIdentityAndExactEviction(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MaxCalls = 2
	cfg.ObservationClock = observationclock.NewReplay()
	cfg.ObservationClock.Advance(time.Unix(100, 0))
	owner := sipretention.New(0, 0)
	cfg.SIPRetention = owner
	ct := NewCallTrackerWithConfig(cfg)
	defer ct.Shutdown()
	raw := "rtp-\x1fprivate-looking-call"
	left := ct.GetOrCreateCallScopedAt(raw, "file-left", layers.LinkTypeEthernet, time.Unix(100, 0))
	right := ct.GetOrCreateCallScopedAt(raw, "file-right", layers.LinkTypeEthernet, time.Unix(101, 0))
	require.NotNil(t, left)
	require.NotNil(t, right)
	require.NotEqual(t, left.PrivateCallKey, right.PrivateCallKey)
	require.Equal(t, raw, left.CallID)
	require.Equal(t, raw, right.CallID)
	body := "v=0\r\nc=IN IP4 192.0.2.2\r\nm=audio 20000 RTP/AVP 0\r\n"
	ct.ExtractPortFromSDP(body, left.PrivateCallKey)
	ct.ExtractPortFromSDP(body, right.PrivateCallKey)
	packet := clockTestRTPPacket(t)
	l := ct.ResolveMediaPacketScoped(packet, "file-left")
	r := ct.ResolveMediaPacketScoped(packet, "file-right")
	require.Equal(t, callregistry.MediaResolved, l.Status)
	require.Equal(t, callregistry.MediaResolved, r.Status)
	require.Equal(t, raw, l.CallID)
	require.Equal(t, left.PrivateCallKey, l.PrivateCallKey)
	require.NotEqual(t, l.Lifetime, r.Lifetime)
	require.NotEqual(t, callregistry.MediaResolved, ct.ResolveMediaPacketScoped(packet, "unrelated").Status)
	// Force a deterministic capacity eviction, preserving the other immutable generation.
	ct.registry.Touch(right.PrivateCallKey, time.Unix(102, 0))
	require.NotNil(t, ct.GetOrCreateCallScopedAt("third", "file-third", layers.LinkTypeEthernet, time.Unix(102, 0)))
	require.NotEqual(t, callregistry.MediaResolved, ct.ResolveMediaPacketScoped(packet, "file-left").Status)
	require.Equal(t, r.Lifetime, ct.ResolveMediaPacketScoped(packet, "file-right").Lifetime)
	left.SetCallInfoStateAt("BYE", time.Unix(103, 0))
	require.True(t, ct.IsCallActiveScoped(raw, "file-right"))
	ct.Shutdown()
	require.Zero(t, owner.Snapshot().MetadataBytes)
}

func TestHunterScopedKeyQuotaRefusesBeforeAdmission(t *testing.T) {
	owner := sipretention.New(0, 1024)
	ct := retainedCallTracker(t, owner)
	call, err := ct.GetOrCreateCallScopedCheckedAt("raw", strings.Repeat("physical-file", 200), layers.LinkTypeEthernet, time.Unix(1, 0))
	require.Nil(t, call)
	require.ErrorIs(t, err, sipretention.ErrMetadataFull)
	require.Empty(t, ct.callMap)
	require.Empty(t, ct.registry.ActiveCalls())
	require.Zero(t, owner.Snapshot().MetadataBytes)
}

func TestHunterCorrelationRejectsContradictoryPhysicalFacts(t *testing.T) {
	for _, field := range []string{"path", "argument", "section", "interface"} {
		t.Run(field, func(t *testing.T) {
			facts := observationscope.Facts{InputFile: "file", FileArgumentIndexKnown: true, FileSectionIDKnown: true, FileInterfaceIDKnown: true}
			scope, err := observationscope.New(facts)
			require.NoError(t, err)
			origin := &offline.PacketProvenance{SourcePath: "file", Context: offline.CaptureContext{Format: offline.CaptureFormatPCAPNG}}
			switch field {
			case "path":
				origin.SourcePath = "other"
			case "argument":
				origin.SourceIndex = 1
			case "section":
				origin.Context.SectionID = 1
			case "interface":
				origin.Context.InterfaceID = 1
			}
			_, err = HunterCorrelationKey(pipeline.SourceProvenance{Kind: pipeline.SourcePCAPReplay, ObservationScope: scope, PacketProvenance: origin})
			require.Error(t, err)
		})
	}
}

func TestHunterReplayCorrelationKeyIncludesCheckedPathAndAllowsMixedIP(t *testing.T) {
	physical, err := observationscope.New(observationscope.Facts{
		InputFile: "same.pcap", CaptureEpoch: "pass", FileArgumentIndexKnown: true,
		IPVersion: observationscope.IPv4, EncapsulationKnown: true,
	})
	require.NoError(t, err)
	source := pipeline.SourceProvenance{Kind: pipeline.SourcePCAPReplay, ObservationScope: physical}
	legacy, err := HunterCorrelationKey(source)
	require.NoError(t, err)
	fileKey, err := observationscope.FileCorrelationKey(physical)
	require.NoError(t, err)
	require.Equal(t, fileKey, legacy)

	vlan10, err := observationscope.NewVLANLayer(0x8100, 10)
	require.NoError(t, err)
	vlan20, err := observationscope.NewVLANLayer(0x8100, 20)
	require.NoError(t, err)
	from, to := netip.MustParseAddrPort("198.51.100.1:19000"), netip.MustParseAddrPort("198.51.100.2:4789")
	tunnel10, err := observationscope.NewVXLANLayer(from, to, 10)
	require.NoError(t, err)
	tunnel20, err := observationscope.NewVXLANLayer(from, to, 20)
	require.NoError(t, err)
	seen := map[string]bool{legacy: true}
	for _, path := range [][]observationscope.Layer{
		nil, {vlan10}, {vlan20}, {vlan10, vlan20}, {vlan20, vlan10}, {tunnel10}, {tunnel20},
	} {
		source.NativeEncapsulationScope, err = observationscope.New(observationscope.Facts{EncapsulationKnown: true, Layers: path})
		require.NoError(t, err)
		source.ObservationScope = physical
		key, err := HunterCorrelationKey(source)
		require.NoError(t, err)
		require.False(t, seen[key])
		seen[key] = true
		source.ObservationScope = physical.WithOriginalIPv6()
		otherFamily, err := HunterCorrelationKey(source)
		require.NoError(t, err)
		require.Equal(t, key, otherFamily, "one path can carry SIP and negotiated media of different IP families")
	}

	source.NativeEncapsulationScope = physical
	_, err = HunterCorrelationKey(source)
	require.ErrorIs(t, err, observationscope.ErrInvalidScope)
}
