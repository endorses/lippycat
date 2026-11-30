//go:build hunter || all

package hunter

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/voip"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/stretchr/testify/require"
)

type voipEventSelectionProbe func(capture.PacketInfo) bool

func (probe voipEventSelectionProbe) ProcessPacket(info capture.PacketInfo) bool { return probe(info) }

func TestVoIPEventFinalUseRechecksPolicyAndDestination(t *testing.T) {
	for _, change := range []string{"unchanged", "remove and recreate", "block destination", "retire source", "cancel callback"} {
		t.Run(change, func(t *testing.T) {
			h, _ := eventCaptureAdmissionHunter(t)
			h.config.VoIPMode, h.config.ForwardMode, h.config.VoIPEventUDPOnly = true, "events", true
			app, err := NewApplicationFilter(nil)
			require.NoError(t, err)
			t.Cleanup(app.Close)
			h.applicationFilter = app
			rules := []*management.Filter{{Id: "direct", Type: management.FilterType_FILTER_IP_ADDRESS, Enabled: true, Pattern: "192.0.2.1"}}
			app.UpdateFilters(rules)
			spool, _, _, _ := destinationProductionFixture(t, 0)
			require.NoError(t, h.initializeEventDestinationAccess(spool))
			info, err := eventfixture.NetworkDatagram("192.0.2.1", "192.0.2.2", 14000, 23000, []byte{0x80, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 7}, time.Unix(1700000000, 0))
			require.NoError(t, err)
			info = eventFixtureInActiveCapture(t, h, info)
			info.Original, err = capture.NewOriginalRecord(info.Packet.Data(), info.LinkType, info.Packet.Metadata().CaptureInfo, packetview.Recipe{Version: packetview.Version})
			require.NoError(t, err)
			matched, ids, tokens := app.MatchPacketLevelWithSelectionProof(info.Packet)
			require.True(t, matched)
			proof := &pipeline.LocalSelectionProof{Direct: pipeline.SelectionTokenSet(tokens)}
			entered, proceed := make(chan struct{}), make(chan struct{})
			result := make(chan error, 1)
			done := make(chan struct{})
			callbackCtx, cancelCallback := context.WithCancel(t.Context())
			defer cancelCallback()
			var releases int
			h.packetProcessor = voipEventSelectionProbe(func(in capture.PacketInfo) bool {
				close(entered)
				<-proceed
				err := h.ForwardPacketInfoWithSelectionChecksContext(callbackCtx, in, nil, ids, nil, nil, nil, nil, proof, func() { releases++ })
				result <- err
				return false
			})
			go func() { defer close(done); h.analyzeEventPacket(info) }()
			select {
			case <-entered:
			case <-time.After(3 * time.Second):
				t.Fatal("native selection did not start")
			}
			// ProcessPacket may call back inline. A queued writer must be able
			// to change authority before the callback re-enters event admission.
			locked := h.eventMu.TryLock()
			if locked {
				switch change {
				case "remove and recreate":
					app.UpdateFilters(nil)
					app.UpdateFilters(rules)
				case "block destination":
					err = spool.BlockDestination(destinationaccess.ReasonOperatorBlock)
				case "retire source":
					err = h.captureManager.Restart(nil)
				case "cancel callback":
					cancelCallback()
				}
				h.eventMu.Unlock()
			}
			close(proceed)
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				t.Fatal("native callback did not join")
			}
			require.True(t, locked)
			require.NoError(t, err)
			callbackErr := <-result
			if change == "unchanged" {
				require.NoError(t, callbackErr)
				require.EqualValues(t, 1, h.eventRuntime.Stats().Observed)
				require.EqualValues(t, 1, h.statsCollector.GetMatched())
			} else {
				if change == "cancel callback" {
					require.ErrorIs(t, callbackErr, context.Canceled)
				} else {
					require.ErrorIs(t, callbackErr, voip.ErrDetachedPacketSelectionRejected)
				}
				require.Zero(t, h.eventRuntime.Stats().Observed)
				require.Zero(t, h.statsCollector.GetMatched())
			}
			require.Equal(t, 1, releases)
			require.Empty(t, h.batchQueue)
		})
	}
}

func TestVoIPEventModeRequiresOriginalUDPAndExclusiveDestination(t *testing.T) {
	cfg := Config{HunterID: "edge", ProcessorAddr: "127.0.0.1:1", ForwardMode: "events", VoIPMode: true}
	_, err := New(cfg)
	require.ErrorContains(t, err, "--udp-only")
	cfg.VoIPEventUDPOnly, cfg.EventFallbackToPackets = true, true
	_, err = New(cfg)
	require.ErrorContains(t, err, "without packet fallback")
	cfg.VoIPMode = false
	require.NoError(t, cfg.ValidateVoIPEventMode())
	cfg.VoIPMode, cfg.ForwardMode = true, "packets"
	require.NoError(t, cfg.ValidateVoIPEventMode())

	h, probe := eventCaptureAdmissionHunter(t)
	h.config.VoIPMode, h.config.ForwardMode = true, "events"
	h.applicationFilter, err = NewApplicationFilter(nil)
	require.NoError(t, err)
	t.Cleanup(h.applicationFilter.Close)
	info, err := eventfixture.NetworkDatagram("192.0.2.1", "192.0.2.2", 1, 2, nil, time.Unix(1700000000, 0))
	require.NoError(t, err)
	info = eventFixtureInActiveCapture(t, h, info)
	require.Nil(t, info.OriginalRecord())
	h.analyzeEventPacket(info)
	require.EqualValues(t, 1, h.statsCollector.ToProto(0).AnalysisLosses)
	info.Packet = nil
	h.analyzeEventPacket(info)
	require.Zero(t, probe.calls.Load())
	require.Zero(t, h.eventRuntime.Stats().Observed)
}

func TestVoIPEventProfileBindsImmutableNativeSelection(t *testing.T) {
	cfg := Config{HunterID: "edge", ProcessorAddr: "127.0.0.1:1", VoIPMode: true, VoIPEventUDPOnly: true, ForwardMode: "events", EventDeliveryProfile: "memory_only"}
	stream := voip.DefaultConfig()
	stream.SMS.Keywords = []string{"two", "one"}
	cfg.BindVoIPEventNativeSelection(*stream)
	h, err := New(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, h.Close()) })
	original := h.eventSessionPolicy("").AnalysisFingerprint
	stream.SMS.Keywords[0] = "three"
	require.Equal(t, original, h.eventSessionPolicy("").AnalysisFingerprint)
	cfg.BindVoIPEventNativeSelection(*stream)
	other, err := New(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, other.Close()) })
	require.NotEqual(t, original, other.eventSessionPolicy("").AnalysisFingerprint)
}
