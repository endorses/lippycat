//go:build tap || all

package tap

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestTapTLSLogsCompletedHelloOnConfiguredPort(t *testing.T) {
	const child = "tap-tls-event-child"
	if i := slices.Index(os.Args, "--"); i >= 0 && i+1 < len(os.Args) && os.Args[i+1] == child {
		TapCmd.SetArgs(os.Args[i+2:])
		require.NoError(t, TapCmd.Execute())
		return
	}

	input := filepath.Join(t.TempDir(), "split-hello.pcap")
	hello := tapNativeTLSHello("selected.test")
	frames, timestamps := tapNativeTLSInput(t, input, hello[:3], hello[3:])

	for _, selection := range []string{"selected.test", "other.test"} {
		t.Run(selection, func(t *testing.T) {
			dir := t.TempDir()
			output := filepath.Join(dir, "selected.pcap")
			filterDir := filepath.Join(dir, "filters")
			require.NoError(t, os.Mkdir(filterDir, 0700))
			ctx, stop := context.WithTimeout(t.Context(), 15*time.Second)
			defer stop()
			command := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestTapTLSLogsCompletedHelloOnConfiguredPort$", "--", child, "tls",
				"--read-file="+input, "--write-file="+output, "--auto-rotate-pcap=false", "--tls-port=18443", "--sni="+selection,
				"--log-dir="+dir, "--log-streams=ssl", "--log-format=json", "--filter-file="+filepath.Join(filterDir, "filters.yaml"),
				"--no-filter-policy=allow", "--listen=127.0.0.1:0", "--insecure")
			command.Dir = dir
			command.Env = append(command.Environ(), "LIPPYCAT_PRODUCTION=false")
			log, err := command.CombinedOutput()
			require.NoError(t, err, "%s", log)

			type tlsRecord struct {
				ServerName   string  `json:"server_name"`
				Port         int     `json:"id.resp_p"`
				Timestamp    float64 `json:"ts"`
				ClientHellos int     `json:"client_hello_count"`
			}
			var records []tlsRecord
			file, err := os.Open(filepath.Join(dir, "ssl.log"))
			if !errors.Is(err, os.ErrNotExist) {
				require.NoError(t, err)
				scanner := bufio.NewScanner(file)
				for scanner.Scan() {
					var record tlsRecord
					require.NoError(t, json.Unmarshal(scanner.Bytes(), &record))
					records = append(records, record)
				}
				require.NoError(t, scanner.Err())
				require.NoError(t, file.Close())
			}
			packets, times := tapNativeTLSOutput(t, output)
			if selection != "selected.test" {
				require.Empty(t, records)
				require.Empty(t, packets)
				return
			}
			require.Equal(t, frames[1:], packets)
			require.Len(t, times, len(timestamps)-1)
			for i, at := range times {
				require.True(t, at.Equal(timestamps[i+1]))
			}
			require.Len(t, records, 1)
			require.Equal(t, "selected.test", records[0].ServerName)
			require.Equal(t, 18443, records[0].Port)
			require.Equal(t, 1, records[0].ClientHellos)
			require.InDelta(t, float64(timestamps[2].UnixNano())/1e9, records[0].Timestamp, 1e-6)
		})
	}
}
