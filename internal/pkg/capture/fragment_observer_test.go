package capture

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestFragmentObserverDoesNotChangeFullTelemetryOrAdvanceOwners(t *testing.T) {
	fullCalls := 0
	c := newTelemetryCollector(func(snapshot Telemetry) { fullCalls++; require.EqualValues(t, 7, snapshot.PacketsReceived) })
	c.ipv4 = NewIPv4Defragmenter()
	c.ipv6 = NewIPv6Defragmenter()
	defer c.ipv6.Close()
	_, err := c.ipv4.DefragIPv4WithTimestamp(createIPv4Fragment("192.0.2.1", "192.0.2.2", 1, 0, true, []byte("abcdefgh")), time.Time{})
	require.NoError(t, err)
	var samples []FragmentDiagnostics
	c.fragmentObserver = func(value FragmentDiagnostics) {
		samples = append(samples, value)
		value.IPv4.Rejections.Malformed = 999
	}
	c.reportFragments()
	c.reportFragments()
	require.Zero(t, fullCalls, "fragment sampling must not invent a full kernel-statistics report")
	require.Len(t, samples, 2)
	require.Equal(t, samples[0], samples[1])
	require.EqualValues(t, 1, samples[0].IPv4.InFlightDatagrams, "sampling cannot expire capture-time state")
	require.Zero(t, samples[0].IPv4.ExpiredDatagrams)
	require.Zero(t, c.ipv4.Snapshot().Rejections.Malformed)
	c.report("eth0", 7, 0, 0, nil)
	require.Equal(t, 1, fullCalls)
}
