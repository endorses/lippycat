package processor

import (
	"net/netip"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/callregistry"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
)

func TestNativeFileAssociationKeyQualifiesOnlyPrivateCheckedOwnership(t *testing.T) {
	physical, err := observationscope.New(observationscope.Facts{
		InputFile: "same.pcap", FileArgumentIndexKnown: true, IPVersion: observationscope.IPv4,
	})
	require.NoError(t, err)
	envelope := &pipeline.PacketEnvelope{Source: pipeline.SourceProvenance{
		Kind: pipeline.SourcePCAPReplay, ObservationScope: physical,
	}}
	raw, err := observationscope.FileCorrelationKey(physical)
	require.NoError(t, err)
	legacy, err := observationscope.FileCorrelationDomainKey(raw, 0)
	require.NoError(t, err)
	wantLegacy, err := NativeFileAssociationKey(envelope, 0, true, false)
	require.NoError(t, err)
	require.Equal(t, legacy, wantLegacy)

	vlan, err := observationscope.NewVLANLayer(0x8100, 7)
	require.NoError(t, err)
	from, to := netip.MustParseAddrPort("198.51.100.1:19000"), netip.MustParseAddrPort("198.51.100.2:4789")
	vxlan, err := observationscope.NewVXLANLayer(from, to, 7)
	require.NoError(t, err)
	plain, err := observationscope.New(observationscope.Facts{EncapsulationKnown: true})
	require.NoError(t, err)
	tagged, err := observationscope.New(observationscope.Facts{EncapsulationKnown: true, Layers: []observationscope.Layer{vlan}})
	require.NoError(t, err)
	tunnel, err := observationscope.New(observationscope.Facts{EncapsulationKnown: true, Layers: []observationscope.Layer{vxlan}})
	require.NoError(t, err)
	seen := map[string]bool{legacy: true}
	for _, prefix := range []observationscope.Scope{{}, plain, tagged, tunnel} {
		envelope.Source.ObservationScope = physical
		envelope.Source.NativeEncapsulationScope = prefix
		key, err := NativeFileAssociationKey(envelope, 0, true, true)
		require.NoError(t, err)
		require.False(t, seen[key])
		seen[key] = true
		require.False(t, observationscope.ValidFileCorrelationKey(key))
		envelope.Source.ObservationScope = physical.WithOriginalIPv6()
		mixed, err := NativeFileAssociationKey(envelope, 0, true, true)
		require.NoError(t, err)
		require.Equal(t, key, mixed)
		unchanged, err := NativeFileAssociationKey(envelope, 0, true, false)
		require.NoError(t, err)
		require.Equal(t, legacy, unchanged)
	}
	envelope.Source.NativeEncapsulationScope = physical
	_, err = NativeFileAssociationKey(envelope, 0, true, true)
	require.ErrorIs(t, err, observationscope.ErrInvalidScope)
}

func TestNativeCheckedFileCallCompletesWithoutClosingAnotherPath(t *testing.T) {
	const callID = "same-raw-call"
	at := time.Unix(100, 0)
	grace := 2 * time.Second
	p := New(Config{
		FileCorrelationIsolation: true, CheckedFileCorrelationIsolation: true,
		ObservationClock: observationclock.NewReplay(), CallTimeout: time.Minute,
	})
	t.Cleanup(p.Close)
	a := NewSourceAdapter(p)
	a.SetCheckedFileCompletion(grace)
	require.True(t, a.CheckedFileCorrelationEnabled())
	a.AdvanceObservation(at)
	body := "v=0\r\nc=IN IP4 192.168.1.1\r\nm=audio 20000 RTP/AVP 0\r\n"
	sip := nativeScopedSIP(t, callID, "INVITE", body)
	leftInfo := nativeFileInfo(t, nativeLiveVLAN(t, sip, 10), 0, 0, 0)
	rightInfo := nativeFileInfo(t, nativeLiveVLAN(t, sip, 20), 0, 0, 0)
	left := a.ProcessPacketInfo(leftInfo)
	right := a.ProcessPacketInfo(rightInfo)
	require.NotNil(t, left)
	require.NotNil(t, right)
	defer left.Release()
	defer right.Release()
	require.Equal(t, callID, left.GetCallID())
	require.Equal(t, callID, right.GetCallID())
	require.NotEqual(t, left.GetCorrelationKey(), right.GetCorrelationKey())
	require.NotEqual(t, left.GetCallLifetime(), right.GetCallLifetime())
	require.Equal(t, 4, p.EndpointAssociationCount())

	legacy, err := observationscope.FileCorrelationKey(leftInfo.ObservationScope)
	require.NoError(t, err)
	a.CleanupCallPortsScope(callID, legacy)
	require.Equal(t, 4, p.EndpointAssociationCount(), "grouped output cleanup cannot address a native path")
	p.CompleteCallScopeLifetime(callID, left.GetCorrelationKey(), left.GetCallLifetime())
	a.AdvanceObservation(at.Add(grace - time.Nanosecond))
	_, tracked := p.CallScope(callID, left.GetCorrelationKey())
	require.True(t, tracked)
	a.AdvanceObservation(at.Add(grace))
	_, tracked = p.CallScope(callID, left.GetCorrelationKey())
	require.False(t, tracked)
	require.Equal(t, 2, p.EndpointAssociationCount())

	rtp := createUDPPacket(t, createRTPPayload(2, 0, 1, 10, 20), 20000, 30000)
	foreign := a.ProcessPacketInfo(nativeFileInfo(t, nativeLiveVLAN(t, rtp, 10), 0, 0, 0))
	require.NotNil(t, foreign)
	defer foreign.Release()
	require.Equal(t, callregistry.MediaUnresolved, foreign.GetMediaResolution().Status)
	own := a.ProcessPacketInfo(nativeFileInfo(t, nativeLiveVLAN(t, rtp, 20), 0, 0, 0))
	require.NotNil(t, own)
	defer own.Release()
	require.Equal(t, callregistry.MediaResolved, own.GetMediaResolution().Status)
	require.Equal(t, right.GetCallLifetime(), own.GetCallLifetime())
}
