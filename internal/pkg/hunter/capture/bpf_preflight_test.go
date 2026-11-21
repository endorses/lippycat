//go:build hunter || all

package capture

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	sharedcapture "github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func preflightBPF(pattern string) []*management.Filter {
	return []*management.Filter{{Id: "capture", Type: management.FilterType_FILTER_BPF, Pattern: pattern, Enabled: true}}
}

func TestCaptureExpressionPreflightPreservesActiveGeneration(t *testing.T) {
	for _, operation := range []string{"validate", "start", "restart", "initial"} {
		t.Run(operation, func(t *testing.T) {
			opened, cancelled := false, false
			m := New(Config{HunterID: "edge", BufferSize: 8, CaptureInterfaces: func() []pcaptypes.PcapInterface { opened = true; return nil }}, t.Context())
			require.NoError(t, m.PrepareBuffer())
			defer m.packetBuffer.Close()
			require.True(t, m.packetBuffer.Send(sharedcapture.PacketInfo{Interface: "queued-old"}))
			beforeBuffer := m.packetBuffer
			beforeDone := make(chan struct{})
			m.captureDone = beforeDone
			m.captureCancel = func() { cancelled = true }
			epoch := "old-epoch"
			require.NoError(t, m.publishCaptureEpoch(&epoch))
			m.confirmedLinks = []layers.LinkType{layers.LinkTypeEthernet}
			candidate := preflightBPF("udp and SECRET_BAD_SELECTOR (")
			var err error
			switch operation {
			case "validate":
				err = m.ValidateCaptureFilters(candidate)
			case "start":
				err = m.Start(candidate)
			case "restart":
				err = m.Restart(candidate)
			case "initial":
				err = m.ApplyInitialFilters(candidate)
			}
			require.Error(t, err)
			require.NotContains(t, err.Error(), "SECRET_BAD_SELECTOR")
			require.False(t, cancelled)
			require.False(t, opened)
			require.Same(t, beforeBuffer, m.packetBuffer)
			require.Equal(t, beforeDone, m.captureDone)
			require.Equal(t, epoch, m.ActiveCaptureEpoch())
			select {
			case packet := <-m.packetBuffer.Receive():
				require.Equal(t, "queued-old", packet.Interface)
			case <-time.After(time.Second):
				t.Fatal("preflight consumed the old generation's queued packet")
			}
		})
	}
}

func TestCaptureExpressionPreflightRunsBeforeFirstActivation(t *testing.T) {
	for _, operation := range []string{"validate", "start", "restart", "initial"} {
		t.Run(operation, func(t *testing.T) {
			opened := false
			m := New(Config{HunterID: "edge", BufferSize: 8, CaptureInterfaces: func() []pcaptypes.PcapInterface { opened = true; return nil }}, t.Context())
			candidate := preflightBPF("udp and (")
			var err error
			switch operation {
			case "validate":
				err = m.ValidateCaptureFilters(candidate)
			case "start":
				err = m.Start(candidate)
			case "restart":
				err = m.Restart(candidate)
			case "initial":
				err = m.ApplyInitialFilters(candidate)
			}
			require.Error(t, err)
			require.False(t, opened)
			require.Nil(t, m.packetBuffer)
			require.Nil(t, m.captureDone)
			require.Empty(t, m.ActiveCaptureEpoch())
		})
	}
}

func TestCaptureExpressionPreflightUsesWholeExpressionAndKnownLinks(t *testing.T) {
	m := New(Config{HunterID: "edge"}, t.Context())
	require.NoError(t, m.ValidateCaptureFilters(preflightBPF("wlan type mgt")), "unknown framing must allow non-Ethernet syntax")
	require.NoError(t, m.ValidateCaptureFilters(preflightBPF("ifindex 17")), "unknown framing must allow cooked v2 syntax")
	m.confirmedLinks = []layers.LinkType{layers.LinkTypeIEEE802_11}
	require.NoError(t, m.ValidateCaptureFilters(preflightBPF("wlan type mgt")))
	m.confirmedLinks = append(m.confirmedLinks, layers.LinkTypeEthernet)
	require.Error(t, m.ValidateCaptureFilters(preflightBPF("wlan type mgt")), "every confirmed DLT must compile")
	require.NoError(t, m.ValidateCaptureFilters(preflightBPF("udp")))
	m.baseFilter = "udp and ("
	require.Error(t, m.ValidateCaptureFilters(preflightBPF("tcp")), "valid remote syntax cannot hide invalid configured syntax")
	m.baseFilter = "udp"
	candidate := preflightBPF("udp and (")
	candidate[0].TargetHunters = []string{"other"}
	require.NoError(t, m.ValidateCaptureFilters(candidate), "ineligible remote BPF must not enter the effective expression")
}

func TestSuccessfulCaptureReadinessConfirmsActualLinks(t *testing.T) {
	m := New(Config{HunterID: "edge", BufferSize: 8, CaptureInterfaces: func() []pcaptypes.PcapInterface {
		return []pcaptypes.PcapInterface{&startupTestInterface{path: startupCapturePath(t, 0)}}
	}}, t.Context())
	defer m.Stop()
	require.NoError(t, m.Start(nil))
	m.resultMu.Lock()
	links := append([]layers.LinkType(nil), m.confirmedLinks...)
	m.resultMu.Unlock()
	require.Equal(t, []layers.LinkType{layers.LinkTypeEthernet}, links)
	require.Error(t, m.ValidateCaptureFilters(preflightBPF("wlan type mgt")))
}

func TestOfflineCapturePreflightRejectsWrongFileLinkBeforeActivation(t *testing.T) {
	path := startupCapturePath(t, 1)
	m := New(Config{HunterID: "edge", OfflineFiles: []string{path}, BufferSize: 8}, t.Context())
	require.Error(t, m.ValidateCaptureFilters(preflightBPF("wlan type mgt")))
	require.Error(t, m.ApplyInitialFilters(preflightBPF("wlan type mgt")))
	require.Nil(t, m.packetBuffer)
	require.Nil(t, m.captureDone)
	require.NoError(t, m.ValidateCaptureFilters(preflightBPF("udp")))
	require.NoError(t, m.ApplyInitialFilters(preflightBPF("udp")))
	require.Nil(t, m.packetBuffer)
	require.NoError(t, m.Start(preflightBPF("udp")))
	defer m.Stop()
	packet := <-m.packetBuffer.Receive()
	require.Zero(t, packet.SourceSequence)
}

func TestLiveCapturePreflightDefersRequiredSourceContext(t *testing.T) {
	m := New(Config{HunterID: "edge", BufferSize: 8}, t.Context())
	require.NoError(t, m.ValidateCaptureFilters(preflightBPF("ip broadcast")), "live installation supplies its real netmask")
	m.confirmedLinks = []layers.LinkType{layers.LinkTypeEthernet}
	require.NoError(t, m.ValidateCaptureFilters(preflightBPF("ip broadcast")), "confirmed framing does not supply a live netmask")
	require.NoError(t, m.ApplyInitialFilters(preflightBPF("ip broadcast")))
	require.Nil(t, m.packetBuffer)
	require.Nil(t, m.captureDone)
	require.Error(t, m.ValidateCaptureFilters(preflightBPF("tcp and (")), "ordinary syntax errors must still fail preflight")
	require.NoError(t, m.ValidateCaptureFilters(preflightBPF("ip broadcast and (")), "libpcap reports the unavailable netmask before parsing this tail; only the actual backend can decide it")
	offline := New(Config{HunterID: "edge", OfflineFiles: []string{startupCapturePath(t, 1)}, BufferSize: 8}, t.Context())
	require.Error(t, offline.ValidateCaptureFilters(preflightBPF("ip broadcast")), "files have no live netmask to supply later")
	require.Nil(t, offline.captureDone)
	require.Nil(t, offline.packetBuffer)
}
