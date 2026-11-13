package source

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	voipprocessor "github.com/endorses/lippycat/internal/pkg/voip/processor"
	"github.com/stretchr/testify/require"
)

func fileSelectionInfo(t *testing.T, argument, section, iface uint32) capture.PacketInfo {
	t.Helper()
	info := sourcePolicyPacket(t, sourcePolicyMessage(), 5060)
	scope, err := observationscope.New(observationscope.Facts{NodeID: "tap", ProducerSessionID: "session", CaptureEpoch: "pass", InputFile: "same.pcapng", FileArgumentIndex: argument, FileArgumentIndexKnown: true, FileSectionID: section, FileSectionIDKnown: true, FileInterfaceID: iface, FileInterfaceIDKnown: true, ObservationDomain: 7, ObservationDomainKnown: true})
	require.NoError(t, err)
	info.SourcePath, info.SourceIndex, info.SourceInterfaceID = "same.pcapng", argument, iface
	info.ObservationScope = scope
	return info
}

func TestLocalFileNormalizationCarriesConfiguredOwnerWithoutChangingPhysicalFacts(t *testing.T) {
	s := NewLocalSource(DefaultLocalSourceConfig())
	config := mediaadmission.DefaultConfig()
	config.InterfaceDomains = map[string]mediaadmission.DomainID{"left": 0, "right": 1}
	children := make(map[mediaadmission.DomainID]*voipprocessor.SourceAdapter)
	for _, domain := range []mediaadmission.DomainID{0, 1} {
		nativeConfig := voipprocessor.DefaultConfig()
		nativeConfig.FileCorrelationIsolation = true
		children[domain] = voipprocessor.NewSourceAdapter(voipprocessor.New(nativeConfig))
	}
	adapter, err := voipprocessor.NewScopedSourceAdapter(config, children, time.Second)
	require.NoError(t, err)
	t.Cleanup(adapter.Close)
	s.SetVoIPProcessor(adapter)
	info := fileSelectionInfo(t, 0, 0, 0)
	physical := info.ObservationScope
	var keys []string
	for domain, iface := range []string{"left", "right"} {
		info.Interface = iface
		result := adapter.ProcessPacketInfo(info)
		require.NotNil(t, result)
		wire, err := convertPacketInfoChecked(info)
		require.NoError(t, err)
		envelope, err := s.normalizeOfflinePacket(wire, info)
		require.NoError(t, err)
		require.Equal(t, physical, envelope.Source.ObservationScope)
		require.True(t, envelope.Source.NativeCallDomainKnown)
		require.Equal(t, uint32(domain), envelope.Source.NativeCallDomain)
		key, err := observationscope.FileCorrelationKey(envelope.Source.ObservationScope)
		require.NoError(t, err)
		key, err = observationscope.FileCorrelationDomainKey(key, envelope.Source.NativeCallDomain)
		require.NoError(t, err)
		require.Equal(t, result.GetCorrelationKey(), key)
		keys = append(keys, key)
		result.Release()
	}
	require.NotEqual(t, keys[0], keys[1])
}

func TestLocalFileCallSelectionUsesPhysicalScopeAndExactLifetime(t *testing.T) {
	config := DefaultLocalSourceConfig()
	config.CallFilterCacheSize = 2
	s := NewLocalSource(config)
	filter := &sourcePolicyFilter{direct: true}
	s.SetApplicationFilter(filter)
	voipConfig := voipprocessor.DefaultConfig()
	voipConfig.FileCorrelationIsolation = true
	voipConfig.ApplicationFilter, voipConfig.NeedFilterIDs = filter, true
	adapter := voipprocessor.NewSourceAdapter(voipprocessor.New(voipConfig))
	t.Cleanup(adapter.Close)
	s.SetVoIPProcessor(adapter)
	firstInfo, secondInfo := fileSelectionInfo(t, 0, 0, 0), fileSelectionInfo(t, 0, 1, 0)
	first := adapter.ProcessPacketInfo(firstInfo)
	require.NotNil(t, first)
	defer first.Release()
	second := adapter.ProcessPacketInfo(secondInfo)
	require.NotNil(t, second)
	defer second.Release()
	require.Equal(t, first.GetCallID(), second.GetCallID(), "public Call-ID remains raw")
	firstKey := s.filterCacheKeyForScope(first.GetCallID(), firstInfo.Interface, first.GetCorrelationKey(), first.GetCallLifetime())
	secondKey := s.filterCacheKeyForScope(second.GetCallID(), secondInfo.Interface, second.GetCorrelationKey(), second.GetCallLifetime())
	require.NotEmpty(t, firstKey)
	require.NotEmpty(t, secondKey)
	require.NotEqual(t, firstKey, secondKey)
	s.callFilterCache.Store(firstKey, cachedFilterIDs{filterIDs: []string{"first"}, storedAt: time.Now()})
	s.callFilterCache.Store(secondKey, cachedFilterIDs{filterIDs: []string{"second"}, storedAt: time.Now()})
	// TCP injection and queued SMS reach the identical immutable cache namespace.
	require.Equal(t, firstKey, s.filterCacheKeyForPacket(first.GetCallID(), firstInfo, first.GetCallLifetime()))
	require.Equal(t, secondKey, s.filterCacheKeyForPacket(second.GetCallID(), secondInfo, second.GetCallLifetime()))
	require.Empty(t, s.filterCacheKeyForPacket(first.GetCallID(), secondInfo, first.GetCallLifetime()), "a foreign incarnation cannot inherit selection")
	require.Empty(t, s.filterCacheKeyForPacket(first.GetCallID(), fileSelectionInfo(t, 1, 0, 0), first.GetCallLifetime()))
	require.Equal(t, []string{"first"}, s.cachedFilterIDsForCall(firstKey))
	require.Equal(t, []string{"second"}, s.cachedFilterIDsForCall(secondKey))
	adapter.CleanupCallPortsScope(first.GetCallID(), first.GetCorrelationKey())
	require.Empty(t, s.cachedFilterIDsForCall(firstKey))
	require.Equal(t, []string{"second"}, s.cachedFilterIDsForCall(secondKey), "one file's EOF preserves sibling attribution")
	require.Equal(t, 1, s.callFilterCache.Len())
	newFirst := adapter.ProcessPacketInfo(firstInfo)
	require.NotNil(t, newFirst)
	defer newFirst.Release()
	require.NotEqual(t, first.GetCallLifetime(), newFirst.GetCallLifetime())
	newKey := s.filterCacheKeyForPacket(newFirst.GetCallID(), firstInfo, newFirst.GetCallLifetime())
	require.NotEmpty(t, newKey)
	require.Empty(t, s.cachedFilterIDsForCall(newKey), "recreated file calls need a fresh selection")
}
