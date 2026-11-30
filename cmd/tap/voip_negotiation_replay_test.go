//go:build tap || all

package tap

import (
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/processor/filtering"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func TestTapVoIPNegotiatedMediaFileReplay(t *testing.T) {
	// The subprocess gives the full command a fresh set of Cobra/Viper bindings.
	const child = "tap-voip-negotiation-child"
	if i := slices.Index(os.Args, "--"); i >= 0 && i+1 < len(os.Args) && os.Args[i+1] == child {
		TapCmd.SetArgs(os.Args[i+2:])
		require.NoError(t, TapCmd.Execute())
		return
	}
	for _, setup := range []string{"reliable provisional offer", "delayed final offer"} {
		t.Run(setup, func(t *testing.T) {
			dir := t.TempDir()
			input, output := filepath.Join(dir, "input.pcap"), filepath.Join(dir, "tap.pcap")
			expected := eventfixture.WriteNegotiatedVoIP(t, input, setup == "reliable provisional offer")
			path := filepath.Join(dir, "filters", "managed.yaml")
			store := filtering.NewYAMLPersistence()
			filters := map[string]*management.Filter{}
			for _, user := range []string{"origin", "successor"} {
				id := user + "-rule"
				filters[id] = &management.Filter{Id: id, Type: management.FilterType_FILTER_SIP_USER, Enabled: true, Pattern: user, Revision: 1}
			}
			require.NoError(t, store.Save(path, filters))
			require.NoError(t, store.Close())
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestTapVoIPNegotiatedMediaFileReplay$", "--", child, "voip", "--read-file="+input, "--write-file="+output, "--filter-file="+path, "--no-filter-policy=deny", "--sip-port=5060", "--rtp-port-range=10000-32768", "--listen=127.0.0.1:0", "--insecure")
			cmd.Env = append(cmd.Environ(), "LIPPYCAT_PRODUCTION=false")
			log, err := cmd.CombinedOutput()
			require.NoError(t, err, "%s", log)
			require.NoError(t, ctx.Err())
			file, err := os.Open(output)
			require.NoError(t, err)
			defer func() { require.NoError(t, file.Close()) }()
			rd, err := pcapgo.NewReader(file)
			require.NoError(t, err)
			require.Equal(t, layers.LinkTypeEthernet, rd.LinkType())
			for {
				b, ci, err := rd.ReadPacketData()
				if err == io.EOF {
					break
				}
				require.NoError(t, err)
				rec, ok := expected[string(b)]
				require.True(t, ok, "unexpected or duplicate record at %s", ci.Timestamp)
				require.True(t, rec.Timestamp.Equal(ci.Timestamp))
				require.Equal(t, len(b), ci.CaptureLength)
				require.Equal(t, len(b), ci.Length)
				delete(expected, string(b))
			}
			require.Empty(t, expected)
		})
	}
}
