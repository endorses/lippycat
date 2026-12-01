//go:build tap || all

package tap

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestTapHTTPLogsSelectedRequestsIndependentlyOfPCAP(t *testing.T) {
	const child = "tap-http-request-child"
	if i := slices.Index(os.Args, "--"); i >= 0 && i+2 < len(os.Args) && os.Args[i+1] == child {
		if os.Args[i+2] == "dedup" {
			viper.SetConfigType("yaml")
			require.NoError(t, viper.ReadConfig(strings.NewReader("tap:\n  packet_dedup:\n    enabled: true\n")))
		}
		TapCmd.SetArgs(os.Args[i+3:])
		require.NoError(t, TapCmd.Execute())
		return
	}

	input := filepath.Join(t.TempDir(), "mixed.pcap")
	request := "GET /split HTTP/1.1\r\nHost: selected.test\r\nAuthorization: private-value\r\n\r\n"
	response := "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello"
	frames, timestamps := tapNativeHTTPInput(t, input, 18080, []tapHTTPTestPart{
		{payload: request[:9]}, {payload: request[9:]}, {server: true, payload: response},
		{payload: "GET /mixed HTTP/1.1\r\nHost: selected.test\r\n\r\nGET /blocked HTTP/1.1\r\nHost: blocked.test\r\n\r\n"},
	})
	for _, mode := range []string{"completion", "dedup"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			output := filepath.Join(dir, "selected.pcap")
			filterDir := filepath.Join(dir, "filters")
			require.NoError(t, os.Mkdir(filterDir, 0700))
			ctx, stop := context.WithTimeout(t.Context(), 15*time.Second)
			defer stop()
			command := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestTapHTTPLogsSelectedRequestsIndependentlyOfPCAP$", "--", child, mode, "http",
				"--read-file="+input, "--write-file="+output, "--auto-rotate-pcap=false", "--http-port=18080", "--host=selected.test",
				"--capture-body", "--log-dir="+dir, "--log-streams=http,files", "--log-format=json",
				"--filter-file="+filepath.Join(filterDir, "filters.yaml"), "--no-filter-policy=allow", "--listen=127.0.0.1:0", "--insecure")
			command.Dir = dir
			command.Env = append(command.Environ(), "LIPPYCAT_PRODUCTION=false")
			log, err := command.CombinedOutput()
			require.NoError(t, err, "%s", log)

			packets, times := tapNativeTLSOutput(t, output)
			require.Equal(t, frames[1:4], packets)
			for i, at := range times {
				require.True(t, at.Equal(timestamps[i+1]))
			}
			file, err := os.Open(filepath.Join(dir, "http.log"))
			require.NoError(t, err)
			defer func() { require.NoError(t, file.Close()) }()
			type key struct {
				URI    string
				Status int
			}
			// The structured sink joins the ordinary split request and its
			// response using their UID, retaining the request completion time.
			want := map[key]time.Time{{URI: "/split", Status: 200}: timestamps[2]}
			if mode == "completion" {
				want[key{URI: "/mixed"}] = timestamps[4]
			}
			scanner := bufio.NewScanner(file)
			for scanner.Scan() {
				var record struct {
					Method    string  `json:"method"`
					URI       string  `json:"uri"`
					Host      string  `json:"host"`
					Status    int     `json:"status_code"`
					Timestamp float64 `json:"ts"`
				}
				require.NoError(t, json.Unmarshal(scanner.Bytes(), &record))
				require.NotContains(t, scanner.Text(), "private-value")
				require.Equal(t, "GET", record.Method)
				require.Equal(t, "selected.test", record.Host)
				event := key{record.URI, record.Status}
				at, ok := want[event]
				require.True(t, ok, "unexpected or duplicate event %+v", record)
				require.InDelta(t, float64(at.UnixNano())/1e9, record.Timestamp, 1e-6, "timestamp for %+v", event)
				delete(want, event)
			}
			require.NoError(t, scanner.Err())
			require.Empty(t, want)

			fileLog, err := os.ReadFile(filepath.Join(dir, "files.log"))
			require.NoError(t, err)
			require.Len(t, strings.Split(strings.TrimSpace(string(fileLog)), "\n"), 1)
			require.NotContains(t, string(fileLog), "hello")
		})
	}
}
