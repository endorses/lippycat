//go:build hunter || all

package hunter

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/hunter/packetforwarding"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/voip"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestVerifyLiveFragmentProducerConfig(t *testing.T) {
	valid := Config{PreserveFragmentOriginals: true, VoIPMode: true, TLSEnabled: true, TLSCertFile: "client.crt", TLSKeyFile: "client.key"}
	require.NoError(t, ValidateOfflinePacketDelivery(valid))
	reliable := packetforwarding.Config{DeliveryProfile: "reliable", DestinationID: "central", TrustedCert: "authority.pem", Spool: packetforwarding.SpoolConfig{Directory: "origin", Protection: "private"}}
	validReliable := valid
	validReliable.Packets = reliable
	require.NoError(t, ValidateOfflinePacketDelivery(validReliable))
	for _, tc := range []struct {
		name   string
		change func(*Config)
		want   string
	}{
		{"plaintext", func(c *Config) { c.TLSEnabled = false }, "verified mutual TLS"},
		{"unverified", func(c *Config) { c.TLSSkipVerify = true }, "verified mutual TLS"},
		{"missing key", func(c *Config) { c.TLSKeyFile = "" }, "verified mutual TLS"},
		{"disk overflow", func(c *Config) { c.DiskBufferEnabled = true }, "memory-only forwarding"},
		{"reliable legacy disk overflow", func(c *Config) { c.Packets, c.DiskBufferEnabled = reliable, true }, "legacy destructive disk overflow"},
		{"reliable processor media", func(c *Config) { c.Packets, c.VoIPMediaPolicy = reliable, string(voip.MediaProcessor) }, "learned or LI"},
		{"reliable event fallback", func(c *Config) { c.Packets, c.EventFallbackToPackets = reliable, true }, "without event fallback"},
		{"events", func(c *Config) { c.ForwardMode = "events" }, "hunt voip packet forwarding"},
		{"generic capture", func(c *Config) { c.VoIPMode = false }, "hunt voip packet forwarding"},
		{"LI", func(c *Config) { c.FilterPolicy.Owner = "li" }, "learned or LI"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := valid
			tc.change(&config)
			require.ErrorContains(t, ValidateOfflinePacketDelivery(config), tc.want)
		})
	}
}

func TestLiveFragmentCallbackKeepsPhysicalScopeAndMissingTime(t *testing.T) {
	bytes := []byte{0x45, 0x00}
	logical := gopacket.NewPacket(bytes, layers.LinkTypeRaw, gopacket.Default)
	logical.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: time.Unix(50, 0), CaptureLength: 2, Length: 2, InterfaceIndex: 7}
	scope, err := observationscope.New(observationscope.Facts{NodeID: "edge", CaptureEpoch: "live-epoch", InterfaceName: "port"})
	require.NoError(t, err)
	capture.StampObservationScope(logical, scope)
	group, err := packetview.NewLiveFragmentOriginalsOnHandle([]packetview.FragmentRecord{{Data: bytes, Capture: gopacket.CaptureInfo{CaptureLength: 2, Length: 5, InterfaceIndex: 7}, LinkType: layers.LinkTypeRaw}}, 4, 0)
	require.NoError(t, err)
	info := capture.PacketInfo{Packet: logical, Interface: "port", LinkType: layers.LinkTypeRaw, FragmentOriginals: group}
	h := &Hunter{config: Config{HunterID: "edge", PreserveFragmentOriginals: true}}
	envelope := h.convertPacket(info)
	require.Equal(t, pipeline.SourceLiveCapture, envelope.Source.Kind)
	require.Equal(t, scope, envelope.Source.ObservationScope)
	require.Equal(t, "live-epoch", envelope.Source.CaptureEpoch)
	require.EqualValues(t, 7, envelope.Source.InterfaceIndex)
	require.Same(t, group, envelope.FragmentOriginals)
	require.True(t, envelope.CaptureTime.IsZero())
	handle, known := group.LiveCaptureHandle()
	require.True(t, known)
	require.Zero(t, handle)
	_, _, _, _, known = group.Record(0)
	require.False(t, known)
	state := 0
	err = h.ForwardPacketInfoWithSelectionChecksContext(t.Context(), info, nil, nil, nil, nil, nil, nil, nil, func() { state++ })
	require.ErrorIs(t, err, voip.ErrDetachedPacketSelectionRejected)
	require.Equal(t, 1, state)
}
