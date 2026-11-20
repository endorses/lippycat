//go:build hunter || all

package stats

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/fragmenttelemetry"
	"github.com/stretchr/testify/require"
)

func TestFragmentProviderKeepsPhysicalEpochAvailabilityAndDetachedSnapshots(t *testing.T) {
	c := New()
	require.Nil(t, c.ToProto(0).Fragments)
	value := fragmenttelemetry.ToProto("physical-pass", fragmenttelemetry.ModeOfflineFinal, capture.OfflineFragmentDiagnostics{})
	c.SetFragmentProvider(func() *management.FragmentTelemetry { return value })
	first := c.ToProto(0)
	require.NotNil(t, first.Fragments)
	require.Equal(t, "physical-pass", first.Fragments.CaptureEpoch)
	require.NotEqual(t, first.CounterEpoch, first.Fragments.CaptureEpoch)
	first.Fragments.Ipv4.ObservedFragments = 999
	require.Zero(t, c.ToProto(0).Fragments.Ipv4.ObservedFragments)
	require.Zero(t, c.ToProto(0).PacketsDropped)
	value.Mode = "unknown"
	require.Nil(t, c.ToProto(0).Fragments)
	c.SetFragmentProvider(nil)
	require.Nil(t, c.ToProto(0).Fragments)
}
