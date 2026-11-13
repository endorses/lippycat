package processor

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/callregistry"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/google/gopacket"
	"github.com/stretchr/testify/require"
)

func nativeFileInfo(t *testing.T, packet gopacket.Packet, argument, section, iface uint32) capture.PacketInfo {
	t.Helper()
	scope, err := observationscope.New(observationscope.Facts{NodeID: "native", CaptureEpoch: "pass", InputFile: "same.pcapng", FileArgumentIndex: argument, FileArgumentIndexKnown: true, FileSectionID: section, FileSectionIDKnown: true, FileInterfaceID: iface, FileInterfaceIDKnown: true})
	require.NoError(t, err)
	return capture.PacketInfo{Packet: packet, SourcePath: "same.pcapng", SourceIndex: argument, SourceInterfaceID: iface, ObservationScope: scope}
}
func nativeScopedSIP(t *testing.T, callID, method, body string) gopacket.Packet {
	t.Helper()
	return createUDPPacket(t, []byte(fmt.Sprintf("%s sip:b@example.test SIP/2.0\r\nFrom: <sip:a@example.test>;tag=a\r\nTo: <sip:b@example.test>\r\nCall-ID: %s\r\nCSeq: 1 %s\r\nContent-Type: application/sdp\r\nContent-Length: %d\r\n\r\n%s", method, callID, method, len(body), body)), 5060, 5060)
}
func TestNativeFileCallsShareLimitsAndClockWithoutSharingSelectionOrMedia(t *testing.T) {
	clock := observationclock.NewReplay()
	filter := &countingFilter{matched: true}
	p := New(Config{FileCorrelationIsolation: true, ObservationClock: clock, ApplicationFilter: filter, MaxCalls: 3, MaxEndpointAssociations: 3, MaxEndpointsPerCall: 1, CallTimeout: time.Minute})
	t.Cleanup(p.Close)
	a := NewSourceAdapter(p)
	at := time.Unix(100, 0)
	a.AdvanceObservation(at)
	body := "v=0\r\nc=IN IP4 192.168.1.1\r\nm=audio 20000 RTP/AVP 0\r\n"
	var scopes []string
	var lifetimes []callregistry.Lifetime
	for i := uint32(0); i < 3; i++ {
		a.AdvanceObservation(at.Add(time.Duration(i) * time.Second))
		info := nativeFileInfo(t, nativeScopedSIP(t, "same-id", "INVITE", body), i, 0, 0)
		before := append([]byte(nil), info.Packet.Data()...)
		result := a.ProcessPacketInfo(info)
		require.NotNil(t, result)
		require.True(t, result.IsVoIPPacket())
		scopes = append(scopes, result.GetCorrelationKey())
		lifetimes = append(lifetimes, result.GetCallLifetime())
		require.Equal(t, "same-id", result.GetCallID())
		require.Equal(t, "same-id", result.GetMetadata().Sip.CallId)
		require.Equal(t, before, info.Packet.Data())
		result.Release()
	}
	require.Len(t, p.ActiveCalls(), 3)
	require.Equal(t, 3, p.EndpointAssociationCount())
	require.NotEqual(t, scopes[0], scopes[1])
	require.NotEqual(t, lifetimes[0], lifetimes[1])
	filter.matched = false
	rejected := a.ProcessPacketInfo(nativeFileInfo(t, nativeScopedSIP(t, "same-id", "BYE", ""), 9, 0, 0))
	require.NotNil(t, rejected)
	require.False(t, rejected.IsVoIPPacket())
	rejected.Release()
	// A fourth physical call consumes the existing aggregate cap and evicts one
	// old call; it does not create a fresh per-file allowance.
	filter.matched = true
	a.AdvanceObservation(at.Add(3 * time.Second))
	fourth := a.ProcessPacketInfo(nativeFileInfo(t, nativeScopedSIP(t, "other-id", "INVITE", body), 9, 0, 0))
	require.NotNil(t, fourth)
	fourth.Release()
	require.Len(t, p.ActiveCalls(), 3)
	require.Equal(t, 3, p.EndpointAssociationCount())
	_, oldExists := p.CallScope("same-id", scopes[0])
	require.False(t, oldExists)
	sibling, ok := p.CallScope("same-id", scopes[1])
	require.True(t, ok)
	require.Equal(t, scopes[1], sibling.CorrelationKey)
	a.CleanupCallPortsScope("same-id", scopes[0])
	_, ok = p.CallScope("same-id", scopes[1])
	require.True(t, ok)
	require.NotEmpty(t, a.FilterCacheKeyForScopeLifetime("same-id", "", scopes[1], lifetimes[1]))
	require.Empty(t, a.FilterCacheKeyForScopeLifetime("same-id", "", scopes[1], lifetimes[0]))
	a.AdvanceObservation(at.Add(2 * time.Minute))
	require.Empty(t, p.ActiveCalls())
	require.Zero(t, p.EndpointAssociationCount())
}

func TestNativeFileMediaCannotInheritSiblingAndCleanupKeepsSibling(t *testing.T) {
	p := New(Config{FileCorrelationIsolation: true, ObservationClock: observationclock.NewReplay()})
	t.Cleanup(p.Close)
	a := NewSourceAdapter(p)
	body := "v=0\r\nc=IN IP4 192.168.1.1\r\nm=audio 20000 RTP/AVP 0\r\n"
	info := nativeFileInfo(t, nativeScopedSIP(t, "same-id", "INVITE", body), 0, 0, 0)
	result := a.ProcessPacketInfo(info)
	require.NotNil(t, result)
	scope := result.GetCorrelationKey()
	lifetime := result.GetCallLifetime()
	result.Release()
	rtp := createUDPPacket(t, createRTPPayload(2, 0, 1, 10, 20), 20000, 30000)
	own := a.ProcessPacketInfo(nativeFileInfo(t, rtp, 0, 0, 0))
	require.Equal(t, callregistry.MediaResolved, own.GetMediaResolution().Status)
	require.Equal(t, "same-id", own.GetCallID())
	require.Equal(t, scope, own.GetCorrelationKey())
	require.Equal(t, lifetime, own.GetCallLifetime())
	own.Release()
	sibling := a.ProcessPacketInfo(nativeFileInfo(t, rtp, 1, 0, 0))
	require.Equal(t, callregistry.MediaUnresolved, sibling.GetMediaResolution().Status)
	require.Empty(t, sibling.GetCallID())
	sibling.Release()
	second := a.ProcessPacketInfo(nativeFileInfo(t, nativeScopedSIP(t, "same-id", "INVITE", body), 1, 0, 0))
	require.NotNil(t, second)
	secondScope := second.GetCorrelationKey()
	second.Release()
	a.CleanupCallPortsScope("same-id", scope)
	sibling = a.ProcessPacketInfo(nativeFileInfo(t, rtp, 1, 0, 0))
	require.Equal(t, callregistry.MediaResolved, sibling.GetMediaResolution().Status)
	require.Equal(t, secondScope, sibling.GetCorrelationKey())
	sibling.Release()
}

func TestNativeFileKeyRetentionReservesEndpointNamespacesUntilRetirement(t *testing.T) {
	owner := sipretention.New(0, 0)
	p := New(Config{FileCorrelationIsolation: true, SIPRetention: owner, MaxEndpointsPerCall: 3})
	t.Cleanup(p.Close)
	scope := strings.Repeat("physical-file/", 200)
	key := p.callKey("raw", scope)
	cost, err := p.callKeyRetentionBytes("raw", scope, key)
	require.NoError(t, err)
	require.Equal(t, uint64(len("raw")+len(scope)+len(key)+3*(len(p.endpointKey("x", scope))-1)), cost)
	_, err = p.getOrCreateScopedCallChecked("raw", scope)
	require.NoError(t, err)
	require.GreaterOrEqual(t, owner.Snapshot().MetadataBytes, cost)
	p.FinalizeCallScopeLifetime("raw", scope, p.ActiveCalls()[0].Lifetime)
	require.Zero(t, owner.Snapshot().MetadataBytes)

	limited := sipretention.New(0, cost-1)
	q := New(Config{FileCorrelationIsolation: true, SIPRetention: limited, MaxEndpointsPerCall: 3})
	t.Cleanup(q.Close)
	_, err = q.getOrCreateScopedCallChecked("raw", scope)
	require.Error(t, err)
	require.Empty(t, q.ActiveCalls())
	require.Zero(t, q.EndpointAssociationCount())
	require.Zero(t, limited.Snapshot().MetadataBytes)
}

func TestNativeFileUnknownArgumentAndLiveRawKeyCannotAliasKnownZero(t *testing.T) {
	p := New(Config{FileCorrelationIsolation: true, ObservationClock: observationclock.NewReplay()})
	t.Cleanup(p.Close)
	a := NewSourceAdapter(p)
	unknown, err := observationscope.New(observationscope.Facts{InputFile: "same.pcapng"})
	require.NoError(t, err)
	packet := nativeScopedSIP(t, "same", "INVITE", "")
	unknownInfo := capture.PacketInfo{Packet: packet, SourcePath: "same.pcapng", ObservationScope: unknown}
	unknownResult := a.ProcessPacketInfo(unknownInfo)
	require.NotNil(t, unknownResult)
	unknownKey := unknownResult.GetCorrelationKey()
	unknownResult.Release()
	known := a.ProcessPacketInfo(nativeFileInfo(t, nativeScopedSIP(t, "same", "INVITE", ""), 0, 0, 0))
	require.NotNil(t, known)
	knownKey := known.GetCorrelationKey()
	knownLife := known.GetCallLifetime()
	known.Release()
	require.NotEqual(t, unknownKey, knownKey)
	forgedRaw := p.callKey("same", knownKey)
	require.NotNil(t, p.getOrCreateCall(forgedRaw))
	p.AssociateEndpoint(forgedRaw, "192.0.2.1:10000")
	require.Equal(t, []string{forgedRaw}, p.CallIDsForEndpoint("192.0.2.1:10000"))
	p.CleanupCallPorts(forgedRaw)
	require.Empty(t, p.CallIDsForEndpoint("192.0.2.1:10000"))
	p.FinalizeCallCleanup(forgedRaw)
	call, exists := p.CallScope("same", knownKey)
	require.True(t, exists)
	require.Equal(t, knownLife, call.Lifetime)
	p.FinalizeCallScopeLifetime("same", unknownKey, knownLife)
	_, exists = p.CallScope("same", knownKey)
	require.True(t, exists, "delayed cleanup cannot target a sibling namespace")
}

func TestNativeFileConfiguredDomainsRetireOnlyTheirOwnPhysicalCall(t *testing.T) {
	clock := observationclock.NewReplay()
	left := New(Config{FileCorrelationIsolation: true, ObservationClock: clock})
	right := New(Config{FileCorrelationIsolation: true, ObservationClock: clock})
	config := mediaadmission.DefaultConfig()
	config.InterfaceDomains = map[string]mediaadmission.DomainID{"left": 0, "right": 1}
	adapter, err := NewScopedSourceAdapter(config, map[mediaadmission.DomainID]*SourceAdapter{0: NewSourceAdapter(left), 1: NewSourceAdapter(right)}, time.Second)
	require.NoError(t, err)
	t.Cleanup(adapter.Close)
	leftObserver, rightObserver := &recordingMetadataObserver{}, &recordingMetadataObserver{}
	require.NoError(t, left.SetMetadataObserver(leftObserver))
	require.NoError(t, right.SetMetadataObserver(rightObserver))
	info := nativeFileInfo(t, nativeScopedSIP(t, "same", "INVITE", ""), 0, 0, 0)
	originalScope := info.ObservationScope
	info.Interface = "left"
	first := adapter.ProcessPacketInfo(info)
	require.NotNil(t, first)
	leftScope := first.GetCorrelationKey()
	leftLife := first.GetCallLifetime()
	first.Release()
	info.Interface = "right"
	second := adapter.ProcessPacketInfo(info)
	require.NotNil(t, second)
	rightScope := second.GetCorrelationKey()
	rightLife := second.GetCallLifetime()
	second.Release()
	require.NotEqual(t, leftScope, rightScope)
	for domain, observer := range []*recordingMetadataObserver{leftObserver, rightObserver} {
		require.Len(t, observer.observed, 1)
		require.True(t, observer.observed[0].Packet.Source.NativeCallDomainKnown)
		require.Equal(t, uint32(domain), observer.observed[0].Packet.Source.NativeCallDomain)
		require.Equal(t, originalScope, observer.observed[0].Packet.Source.ObservationScope)
	}
	require.Equal(t, originalScope, info.ObservationScope, "configured domain must not overwrite physical facts")
	derived, err := adapter.CorrelationKeyForPacketInfo(info)
	require.NoError(t, err)
	require.Equal(t, rightScope, derived)
	domain, known := adapter.FileCorrelationDomainForInterface("right")
	require.True(t, known)
	require.Equal(t, uint32(1), domain)
	adapter.CleanupCallPortsScope("same", leftScope)
	_, exists := left.CallScope("same", leftScope)
	require.False(t, exists)
	retained, exists := right.CallScope("same", rightScope)
	require.True(t, exists)
	require.Equal(t, rightLife, retained.Lifetime)
	require.Empty(t, adapter.FilterCacheKeyForScopeLifetime("same", "right", leftScope, leftLife))
	require.NotEmpty(t, adapter.FilterCacheKeyForScopeLifetime("same", "right", rightScope, rightLife))
}
