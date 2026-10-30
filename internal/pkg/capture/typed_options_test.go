package capture

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	"github.com/google/gopacket/pcapgo"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

type typedCaptureInterface struct {
	*mockPcapInterface
	configured       []bool
	configuredAtOpen []bool
	configureError   error
	opened           bool
	offline          bool
	onOpen           func()
}

func (source *typedCaptureInterface) ConfigurePromiscuous(value bool) error {
	source.configured = append(source.configured, value)
	return source.configureError
}
func (source *typedCaptureInterface) IsOffline() bool { return source.offline }
func (source *typedCaptureInterface) SetHandle() error {
	source.configuredAtOpen = append([]bool(nil), source.configured...)
	source.opened = true
	if source.onOpen != nil {
		source.onOpen()
	}
	return source.mockPcapInterface.SetHandle()
}

func TestCaptureTypedOptionsOwnScalarPointers(t *testing.T) {
	promiscuous := false
	esp := OfflineESPConfig{Enabled: true, Explicit: true, ICVSize: 12}
	original := CaptureOptions{Promiscuous: &promiscuous, ESPConfig: &esp}
	clone := original.Clone()
	promiscuous, esp.Enabled, esp.ICVSize = true, false, 0
	require.False(t, *clone.Promiscuous)
	require.Equal(t, OfflineESPConfig{Enabled: true, Explicit: true, ICVSize: 12}, *clone.ESPConfig)
	*clone.Promiscuous = false
	require.True(t, promiscuous)
	require.Nil(t, (CaptureOptions{}).Clone().Promiscuous)
	require.Nil(t, (CaptureOptions{}).Clone().ESPConfig)
}

func TestCapturePromiscuousHookBeforeOpenAndOwnership(t *testing.T) {
	for _, requested := range []bool{false, true} {
		for _, offline := range []bool{false, true} {
			value := requested
			source := &typedCaptureInterface{mockPcapInterface: &mockPcapInterface{name: "source", handle: readinessHandle(t)}, offline: offline}
			source.onOpen = func() {
				value = !requested
			}
			buffer := NewPacketBuffer(t.Context(), 8)
			var startup error
			InitWithBufferReady(t.Context(), []pcaptypes.PcapInterface{source}, "", buffer, func(_ []layers.LinkType, err error) { startup = err }, CaptureOptions{Promiscuous: &value})
			require.NoError(t, startup)
			require.True(t, source.opened)
			if offline {
				require.Empty(t, source.configured, "file sources have no live promiscuous mode")
			} else {
				require.Equal(t, []bool{requested}, source.configured)
				require.Equal(t, []bool{requested}, source.configuredAtOpen, "mode must be configured before activation")
			}
			buffer.Close()
		}
	}
}

func TestCapturePromiscuousHookRejectsUnsupportedAndFailure(t *testing.T) {
	cause := errors.New("SECRET backend rejection")
	for _, unsupported := range []bool{false, true} {
		value := false
		var source pcaptypes.PcapInterface
		var configured *typedCaptureInterface
		if unsupported {
			source = &mockPcapInterface{name: "unsupported"}
		} else {
			configured = &typedCaptureInterface{mockPcapInterface: &mockPcapInterface{name: "configured"}, configureError: cause}
			source = configured
		}
		buffer := NewPacketBuffer(t.Context(), 8)
		var startup error
		InitWithBufferReady(t.Context(), []pcaptypes.PcapInterface{source}, "", buffer, func(_ []layers.LinkType, err error) { startup = err }, CaptureOptions{Promiscuous: &value})
		require.ErrorContains(t, startup, "promiscuous")
		require.ErrorContains(t, startup, source.Name())
		require.NotContains(t, startup.Error(), "SECRET")
		if configured != nil {
			require.ErrorIs(t, startup, cause)
			require.False(t, configured.opened)
		}
		select {
		case info := <-buffer.Receive():
			t.Fatalf("packet escaped failed mode configuration: %+v", info)
		default:
		}
		buffer.Close()
	}
}

func TestCaptureTypedESPLoopOverridesAmbientAndOwnsConfig(t *testing.T) {
	previousViper := *viper.GetViper()
	t.Cleanup(func() { *viper.GetViper() = previousViper; ResetESPConfigCache() })
	for _, tc := range []struct {
		name      string
		ambient   bool
		config    *OfflineESPConfig
		wantDecap bool
	}{
		{"typed explicit", false, &OfflineESPConfig{Enabled: true, Explicit: true, ICVSize: 12}, true},
		{"typed heuristic", false, &OfflineESPConfig{Enabled: true, Explicit: false, ICVSize: 12}, true},
		{"typed disabled", true, &OfflineESPConfig{Enabled: false, ICVSize: 12}, false},
		{"legacy enabled", true, nil, true},
		{"legacy disabled", false, nil, false},
	} {
		for _, fragmented := range []bool{false, true} {
			t.Run(tc.name+map[bool]string{false: "/direct", true: "/fragment"}[fragmented], func(t *testing.T) {
				viper.Reset()
				viper.Set("esp_null", tc.ambient)
				viper.Set("esp_heuristic", false)
				viper.Set("esp_icv_size", 12)
				ResetESPConfigCache()
				require.Equal(t, tc.ambient, ESPDecapEnabled(), "warm the legacy once before this activation")
				transport := buildMinimalTCPHeader(5060, 5060, []byte("INVITE sip:a@example.com SIP/2.0\r\n\r\n"))
				raw := buildESPNullIPv6Packet(42, transport, 6, 2, 12)
				if fragmented {
					raw = append(append([]byte(nil), raw[:14]...), cookedIPv6Fragment(raw[54:], 0, false, layers.IPProtocolESP)...)
				}
				path := filepath.Join(t.TempDir(), "esp.pcap")
				file, err := os.Create(path)
				require.NoError(t, err)
				writer := pcapgo.NewWriterNanos(file)
				require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
				require.NoError(t, writer.WritePacket(gopacket.CaptureInfo{Timestamp: time.Unix(100, 567891), CaptureLength: len(raw), Length: len(raw)}, raw))
				require.NoError(t, file.Close())
				handle, err := pcap.OpenOffline(path)
				require.NoError(t, err)
				var config *OfflineESPConfig
				if tc.config != nil {
					copy := *tc.config
					config = &copy
				}
				source := &typedCaptureInterface{mockPcapInterface: &mockPcapInterface{name: path, handle: handle}, offline: true}
				source.onOpen = func() {
					if config != nil {
						config.Enabled, config.Explicit, config.ICVSize = !config.Enabled, !config.Explicit, 0
					}
				}
				before := viper.AllSettings()
				buffer := NewPacketBuffer(t.Context(), 8)
				var startup error
				InitWithBufferReady(t.Context(), []pcaptypes.PcapInterface{source}, "", buffer, func(_ []layers.LinkType, err error) { startup = err }, CaptureOptions{ESPConfig: config, ReassembleIPFragments: true})
				require.NoError(t, startup)
				buffer.CloseInputs()
				var packets []PacketInfo
				for info := range buffer.Receive() {
					packets = append(packets, info)
				}
				buffer.Close()
				require.Len(t, packets, 1)
				require.Equal(t, tc.wantDecap, packets[0].Packet.Layer(layers.LayerTypeTCP) != nil)
				require.Equal(t, before, viper.AllSettings(), "typed projection must not publish through Viper")
			})
		}
	}
}

func TestCaptureRejectsInvalidTypedICVBeforeAnySourceActivation(t *testing.T) {
	for _, icv := range []int{-2, 1, 7, 9, 17, int(^uint(0) >> 1)} {
		for _, entry := range []string{"checked", "buffer-checked", "ready"} {
			t.Run(fmt.Sprintf("%d/%s", icv, entry), func(t *testing.T) {
				source := &typedCaptureInterface{mockPcapInterface: &mockPcapInterface{name: "source"}}
				options := CaptureOptions{ESPConfig: &OfflineESPConfig{Enabled: true, Explicit: true, ICVSize: icv}}
				var err error
				sources := []pcaptypes.PcapInterface{source}
				if entry == "checked" {
					err = InitWithContextAndTelemetryChecked(t.Context(), sources, "", nil, nil, nil, nil, options)
				} else {
					buffer := NewPacketBuffer(t.Context(), 8)
					defer buffer.Close()
					if entry == "ready" {
						calls := 0
						InitWithBufferReady(t.Context(), sources, "", buffer, func(_ []layers.LinkType, failure error) { calls++; err = failure }, options)
						require.Equal(t, 1, calls)
					} else {
						err = InitWithBufferChecked(t.Context(), sources, "", buffer, nil, nil, options)
					}
				}
				require.ErrorContains(t, err, "ESP")
				require.NotContains(t, err.Error(), strconv.Itoa(icv), "startup error must not echo arbitrary configured input")
				require.False(t, source.opened)
				require.Empty(t, source.configured)
			})
		}
	}
}

func TestESPConfigValidationAndTrailerBounds(t *testing.T) {
	for _, icv := range []int{-1, 0, 8, 12, 16} {
		require.NoError(t, (OfflineESPConfig{ICVSize: icv}).Validate())
	}
	maxInt := int(^uint(0) >> 1)
	for _, icv := range []int{-maxInt - 1, -2, -1, maxInt - 2, maxInt - 1, maxInt} {
		for _, length := range []int{0, 1, 2, 3, 20} {
			require.NotPanics(t, func() {
				_, _, ok := espTrailerInnerEnd(make([]byte, length), icv)
				require.False(t, ok)
			})
		}
	}
	// The exact valid lower bound still requires one inner byte and two trailer bytes.
	payload := []byte{99, 0, byte(layers.IPProtocolUDP)}
	end, next, ok := espTrailerInnerEnd(payload, 0)
	require.True(t, ok)
	require.Equal(t, 1, end)
	require.EqualValues(t, layers.IPProtocolUDP, next)
}

func TestOrderedOfflineRejectsInvalidTypedESPBeforeOpeningPath(t *testing.T) {
	for _, icv := range []int{-2, 1, 17, int(^uint(0) >> 1)} {
		path := filepath.Join(t.TempDir(), "missing.pcap")
		ctx := WithOfflineESPConfig(t.Context(), OfflineESPConfig{Enabled: true, Explicit: true, ICVSize: icv})
		cursor, err := newOfflineCursor(ctx, &mockPcapInterface{name: path}, "", 0)
		require.Nil(t, cursor)
		require.ErrorContains(t, err, "ESP")
		require.NotErrorIs(t, err, os.ErrNotExist, "policy validation must precede path access")
	}
}
