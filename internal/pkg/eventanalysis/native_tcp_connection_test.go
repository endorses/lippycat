package eventanalysis

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket"
	"github.com/stretchr/testify/require"
)

func TestSelectedLiveTCPConnectionExpiresOnNativeClock(t *testing.T) {
	r, dispatcher, sink := observationExpiryRuntime(t)
	now := time.Unix(1, 0)
	r.cfg.LiveExpiry, r.cfg.NativeLiveTCPRetention = true, true
	r.cfg.LiveExpiryNow = func() time.Time { return now }

	const iface = "mirror"
	scope, err := observationscope.New(observationscope.Facts{NodeID: "edge", CaptureEpoch: "pass", InterfaceName: iface})
	require.NoError(t, err)
	source := Source{NodeID: "edge", CaptureSource: "edge", InterfaceName: iface, ObservationScope: scope}
	payload := eventfixture.DialogMessage("caller", "live-tcp-fragments", "INVITE sip:peer@example.invalid SIP/2.0", "peer", "branch", "1 INVITE", "", "")
	frames := eventfixture.TCPFragmentFrames(t, true, 1, 100, payload)
	first, last := time.Unix(1_700_000_000, 0), time.Unix(1_700_086_400, 0)
	members := make([]packetview.TCPOriginalRecord, 0, len(frames))
	for i, frame := range [][]byte{frames[1], frames[0]} {
		at := last
		if i == 1 {
			at = first
		}
		members = append(members, packetview.TCPOriginalRecord{
			Data: frame, PhysicalOrdinal: uint64(i), FragmentCompletion: packetview.TCPFragmentCompletion{Ordinal: 1, Known: true},
			Capture: gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(frame), Length: len(frame)},
		})
	}
	logical := eventfixture.TCPFragmentFixtureWholeFrame(t, true, 1, 100, payload)
	group, err := capture.VerifyLiveFragmentedTCPSIPConnection(members, logical, first, 1)
	require.NoError(t, err)
	require.NoError(t, r.ObserveSelectedTCPConnection(source, group, last.Add(time.Hour), true))
	require.EqualValues(t, 2, r.Stats().Observed)

	deadline := now.Add(r.cfg.Connections.IdleTimeout)
	r.expireIdle(deadline.Add(-time.Nanosecond))
	require.Empty(t, observationExpiryConnections(t, dispatcher, sink, 5060))
	r.expireIdle(deadline)
	summaries := observationExpiryConnections(t, dispatcher, sink, 5060)
	require.Len(t, summaries, 1)
	require.Equal(t, first, summaries[0].Envelope().Timestamp)
	require.Equal(t, last.Sub(first), summaries[0].Duration)
	require.EqualValues(t, 2, summaries[0].OriginPackets)
	require.EqualValues(t, len(payload), summaries[0].OriginBytes)
}
