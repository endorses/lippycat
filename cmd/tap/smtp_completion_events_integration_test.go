//go:build tap || all

package tap

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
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

func TestTapSMTPLogsSelectedCompletionIndependentlyOfPCAP(t *testing.T) {
	const child = "tap-smtp-completion-child"
	if i := slices.Index(os.Args, "--"); i >= 0 && i+2 < len(os.Args) && os.Args[i+1] == child {
		if os.Args[i+2] == "dedup" {
			viper.SetConfigType("yaml")
			require.NoError(t, viper.ReadConfig(strings.NewReader("tap:\n  packet_dedup:\n    enabled: true\n")))
		}
		TapCmd.SetArgs(os.Args[i+3:])
		require.NoError(t, TapCmd.Execute())
		return
	}

	message := func(subject, name string) string {
		return "From: private-header@example.test\r\nTo: private-header@example.test\r\nSubject: " + subject + "\r\n" +
			"Content-Type: multipart/mixed; boundary=piece\r\n\r\n--piece\r\nContent-Type: text/plain\r\n" +
			"Content-Disposition: attachment; filename=" + name + ".txt\r\nContent-Transfer-Encoding: base64\r\n\r\nYWJj\r\n--piece--\r\n.\r"
	}
	const normal = "selected ordinary"
	const mixed = "selected mixed"
	selected := func(name string) string {
		return "MAIL FROM:<" + name + "@example.test>\r\nRCPT TO:<" + name + "-rcpt@example.test>\r\nDATA\r\n"
	}
	const replies = "250 sender\r\n250 recipient\r\n354 continue\r\n"
	originals := tapEmailOriginals(t, 2025, 42000, []tapEmailTestPart{
		{syn: true}, {server: true, syn: true}, {server: true, text: "220 ready\r\n"},
		{text: selected("ordinary")}, {server: true, text: replies}, {text: message(normal, "ordinary")}, {text: "\n"}, {server: true, text: "250 stored\r\n"},
		{text: selected("private")}, {server: true, text: replies}, {text: message("private-previous", "private") + "\n"},
		{text: selected("mixed")}, {server: true, text: "250 private-previous\r\n" + replies},
		{text: message(mixed, "mixed")}, {text: "\n"}, {server: true, text: "250 stored\r\n"},
		{fin: true}, {server: true, fin: true},
	})
	input := filepath.Join(t.TempDir(), "smtp.pcap")
	tapEmailWriteInput(t, input, originals)
	for _, mode := range []string{"completion", "dedup", "body-disabled", "independent-body"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			output := filepath.Join(dir, "selected.pcap")
			filterDir := filepath.Join(dir, "filters")
			require.NoError(t, os.Mkdir(filterDir, 0700))
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			args := []string{"-test.run=^TestTapSMTPLogsSelectedCompletionIndependentlyOfPCAP$", "--", child, mode, "email",
				"--read-file=" + input, "--write-file=" + output, "--auto-rotate-pcap=false", "--protocol=smtp", "--smtp-port=2025", "--subject=selected*",
				"--log-dir=" + dir, "--log-streams=smtp,files", "--log-format=json",
				"--filter-file=" + filepath.Join(filterDir, "filters.yaml"), "--no-filter-policy=allow", "--listen=127.0.0.1:0", "--insecure"}
			switch mode {
			case "independent-body":
				args = append(args, "--log-include-email-body-preview")
			case "body-disabled":
				args = append(args, "--log-include-email-body-preview", "--capture-body=false")
			default:
				args = append(args, "--capture-body")
			}
			command := exec.CommandContext(ctx, os.Args[0], args...)
			command.Dir = dir
			command.Env = append(command.Environ(), "LIPPYCAT_PRODUCTION=false")
			log, err := command.CombinedOutput()
			require.NoError(t, err, "%s", log)
			assertTapEmailOutput(t, output, originals, []int{3, 4, 5, 6, 7, 11, 13, 14, 15}, 1)

			type expectedMessage struct {
				base  string
				index int
			}
			want := map[string]expectedMessage{normal: {"ordinary", 6}}
			if mode == "completion" || mode == "body-disabled" {
				want[mixed] = expectedMessage{"mixed", 14}
			}
			file, err := os.Open(filepath.Join(dir, "smtp.log"))
			require.NoError(t, err)
			defer func() { require.NoError(t, file.Close()) }()
			scanner := bufio.NewScanner(file)
			for scanner.Scan() {
				var record struct {
					Subject    string   `json:"subject"`
					Sender     string   `json:"mailfrom"`
					Recipients []string `json:"rcptto"`
					Timestamp  float64  `json:"ts"`
				}
				require.NoError(t, json.Unmarshal(scanner.Bytes(), &record))
				require.NotContains(t, scanner.Text(), "private")
				expected, ok := want[record.Subject]
				require.True(t, ok, "unexpected or duplicate SMTP event %+v", record)
				require.Equal(t, expected.base+"@example.test", record.Sender)
				require.Equal(t, []string{expected.base + "-rcpt@example.test"}, record.Recipients)
				at := originals[expected.index].Packet.Metadata().Timestamp
				require.InDelta(t, float64(at.UnixNano())/1e9, record.Timestamp, 1e-6)
				delete(want, record.Subject)
			}
			require.NoError(t, scanner.Err())
			require.Empty(t, want)

			fileLog, err := os.ReadFile(filepath.Join(dir, "files.log"))
			if mode == "body-disabled" && os.IsNotExist(err) {
				return
			}
			require.NoError(t, err)
			if mode == "body-disabled" {
				require.Empty(t, strings.TrimSpace(string(fileLog)))
				return
			}
			rows := strings.Split(strings.TrimSpace(string(fileLog)), "\n")
			wantFiles := map[string]bool{"ordinary.txt": true}
			if mode == "completion" {
				wantFiles["mixed.txt"] = true
			}
			for _, row := range rows {
				var file struct {
					Name string `json:"filename"`
					Hash string `json:"sha256"`
				}
				require.NoError(t, json.Unmarshal([]byte(row), &file))
				require.True(t, wantFiles[file.Name], "unexpected or duplicate attachment %q", file.Name)
				// The canonical multipart reader projects the attachment's base64
				// transfer representation, excluding the MIME boundary's newline.
				require.Equal(t, fmt.Sprintf("%x", sha256.Sum256([]byte("YWJj"))), file.Hash)
				delete(wantFiles, file.Name)
			}
			require.Empty(t, wantFiles)
		})
	}
}
