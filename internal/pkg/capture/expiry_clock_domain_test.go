package capture

import (
	"testing"

	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/stretchr/testify/require"
)

func TestExpiryClockDomainUsesFileProvenanceRatherThanTimeAvailability(t *testing.T) {
	require.Equal(t, clockdomain.Live, ExpiryClockDomain(PacketInfo{ObservationTimeKnown: true}))
	require.Equal(t, clockdomain.Replay, ExpiryClockDomain(PacketInfo{SourcePath: "replay.pcapng"}))
	require.Equal(t, clockdomain.Replay, ExpiryClockDomain(PacketInfo{Provenance: &offline.PacketProvenance{}}))
}
