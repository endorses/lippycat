package detector

import (
	"strings"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/detector/signatures"
	"github.com/stretchr/testify/require"
)

func TestIndependentDefaultDetectorDoesNotShareFlowClassification(t *testing.T) {
	first, second := NewWithDefaultSignatures(), NewWithDefaultSignatures()
	t.Cleanup(first.Shutdown)
	t.Cleanup(second.Shutdown)
	packet := createTestPacket([]byte("unrecognized application payload"))
	flowID := first.BuildContext(packet).FlowID
	first.cache.Set(flowID, &signatures.DetectionResult{Protocol: "SESSION-ONE", CacheStrategy: signatures.CacheFlow})
	require.Equal(t, "SESSION-ONE", first.Detect(packet).Protocol)
	require.NotEqual(t, "SESSION-ONE", second.Detect(packet).Protocol)
	require.Positive(t, first.cache.maxEntries)
	require.Positive(t, first.flows.maxEntries)
	// Closing one replacement must leave the other session usable.
	first.Shutdown()
	require.NotNil(t, second.Detect(packet))
}

func TestOwnedDefaultDetectorIgnoresGlobalLimits(t *testing.T) {
	for _, key := range []string{"max_flows", "max_cache_entries", "max_sip_ip_pairs"} {
		t.Setenv("LIPPYCAT_DETECTOR_"+strings.ToUpper(key), "0")
	}
	d := NewWithDefaultSignatures()
	defer d.Shutdown()
	require.Equal(t, DefaultLimits(), d.Limits())
	require.Equal(t, uint64(DefaultLimits().MaxSIPIPPairs), d.Telemetry().SIPIPPairMaxEntries)
	_, err := InitDefaultChecked()
	require.Error(t, err, "checked global creation must reject explicit unlimited even if a global detector already exists")
}
