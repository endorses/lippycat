//go:build tap || all

package tap

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/hunterconfig"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestTapVoIPFileInactiveCallAtConfiguredDeadline(t *testing.T) {
	for _, tc := range []struct {
		name, setting string
		gap           time.Duration
		media         bool
	}{
		{"just before explicit expiry", "2s", 2*time.Second - time.Nanosecond, true},
		{"at explicit expiry", "2s", 2 * time.Second, false},
		{"omitted setting still permits the short gap", "", 2 * time.Second, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(hunterconfig.CallExpirationEnvironment, tc.setting)
			if tc.setting == "" {
				require.NoError(t, os.Unsetenv(hunterconfig.CallExpirationEnvironment))
			}
			const sdp = "v=0\r\nc=IN IP4 192.0.2.1\r\nm=audio 10000 RTP/AVP 0\r\n"
			invite := tapLocalSIPUDP(t, tapLocalSIPMessage("alice", "deadline-call", "INVITE", sdp), false, 0)
			media := tapLocalSIPUDP(t, []byte{0x80, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1}, true, 1)
			media.Packet.Metadata().Timestamp = invite.Packet.Metadata().Timestamp.Add(tc.gap)
			input := tapFileIsolationPCAP(t, []capture.PacketInfo{invite, media})
			dir := t.TempDir()
			output := filepath.Join(dir, "selected.pcap")
			filters := map[string]*management.Filter{"user": {Id: "user", Enabled: true, Type: management.FilterType_FILTER_SIP_USER, Pattern: "alice"}}
			runTapVoIPFileWithCaptureArgs(t, dir, input, output, filters, "--sip-user=alice", "--udp-only", "--per-call-pcap=false")
			got := tapLocalSIPReadOutput(t, output)
			want := []capture.PacketInfo{invite}
			if tc.media {
				want = append(want, media)
			}
			require.Len(t, got, len(want))
			for i, packet := range want {
				require.Equal(t, packet.Packet.Data(), got[i].data)
				require.True(t, packet.Packet.Metadata().Timestamp.Equal(got[i].ci.Timestamp))
			}
		})
	}
}

func TestTapVoIPInactiveCallPreflight(t *testing.T) {
	for _, tc := range []struct {
		name, file, env string
		want            time.Duration
	}{
		{"omitted", "", "", 30 * time.Minute},
		{"common YAML", "voip: {call_expiration_time: 2s}", "", 2 * time.Second},
		{"hunter YAML alias", "hunter: {voip: {call_expiration_time: 3s}}", "", 3 * time.Second},
		{"environment wins", "voip: {call_expiration_time: null}", "4s", 4 * time.Second},
		{"explicit zero", "voip: {call_expiration_time: 0s}", "", 0},
		{"explicit null alias", "hunter: {voip: {call_expiration_time: null}}", "", 0},
		{"invalid environment wins", "voip: {call_expiration_time: 5s}", "PRIVATE-value", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old := *viper.GetViper()
			t.Cleanup(func() { *viper.GetViper() = old })
			*viper.GetViper() = *viper.New()
			t.Setenv(hunterconfig.CallExpirationEnvironment, tc.env)
			if tc.env == "" {
				require.NoError(t, os.Unsetenv(hunterconfig.CallExpirationEnvironment))
			}
			path := filepath.Join(t.TempDir(), "config.yaml")
			require.NoError(t, os.WriteFile(path, []byte(tc.file+"\n"), 0600))
			require.NoError(t, cmdutil.LoadConfigFile(viper.GetViper(), path))
			if tc.want == 0 {
				viper.Set("tap.debug_listen", "0.0.0.0:0")
				err := TapCmd.PersistentPreRunE(voipTapCmd, nil)
				require.ErrorContains(t, err, hunterconfig.CallExpirationKey)
				require.NotContains(t, err.Error(), "PRIVATE")
				return
			}
			cfg, err := resolveTapVoIPConfig(viper.GetViper(), voipTapCmd.Flags())
			require.NoError(t, err)
			require.Equal(t, tc.want, cfg.CallTimeout)
		})
	}
}
