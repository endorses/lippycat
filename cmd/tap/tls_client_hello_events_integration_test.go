//go:build tap || all

package tap

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/tls"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func tapECHClientHello() []byte {
	hello := tapNativeTLSHello("selected.test")
	opaque := []byte("hidden.private.test")
	evidence := []byte{0, 0, 1, 0, 1, 7, 0, 0}
	evidence = binary.BigEndian.AppendUint16(evidence, uint16(len(opaque)))
	evidence = append(evidence, opaque...)
	extension := binary.BigEndian.AppendUint16(nil, tls.ExtensionEncryptedClientHello)
	extension = binary.BigEndian.AppendUint16(extension, uint16(len(evidence)))
	const extensionsLengthOffset = 5 + 4 + 2 + 32 + 1 + 4 + 2
	outerLength := binary.BigEndian.Uint16(hello[extensionsLengthOffset:])
	hello = append(append(hello, extension...), evidence...)
	binary.BigEndian.PutUint16(hello[extensionsLengthOffset:], outerLength+uint16(len(extension)+len(evidence)))
	binary.BigEndian.PutUint16(hello[3:5], uint16(len(hello)-5))
	handshakeBody := len(hello) - 9
	hello[6], hello[7], hello[8] = byte(handshakeBody>>16), byte(handshakeBody>>8), byte(handshakeBody)
	return hello
}

func TestTapTLSLogsSelectedClientHelloIndependentlyOfPCAP(t *testing.T) {
	const child = "tap-tls-client-hello-child"
	if i := slices.Index(os.Args, "--"); i >= 0 && i+2 < len(os.Args) && os.Args[i+1] == child {
		if os.Args[i+2] == "dedup" {
			viper.SetConfigType("yaml")
			require.NoError(t, viper.ReadConfig(strings.NewReader("tap:\n  packet_dedup:\n    enabled: true\n")))
		}
		TapCmd.SetArgs(os.Args[i+3:])
		require.NoError(t, TapCmd.Execute())
		return
	}
	client := tapECHClientHello()
	clientMeta := tls.NewParser().ParsePayload(client)
	require.NotNil(t, clientMeta)
	require.True(t, clientMeta.ECHOffered)
	serverBody := append([]byte{3, 3}, make([]byte, 32)...)
	serverBody = append(serverBody, 0, 0x13, 1, 0, 0, 6, 0, 43, 0, 2, 3, 4)
	server := binary.BigEndian.AppendUint16([]byte{22, 3, 3}, uint16(len(serverBody)+4))
	server = append(append(server, 2, 0, 0, byte(len(serverBody))), serverBody...)
	serverMeta := tls.NewParser().ParsePayload(server)
	require.NotNil(t, serverMeta)
	require.NotEmpty(t, serverMeta.JA3SFingerprint)

	const port = 18443
	ordinary := tapEmailOriginals(t, port, 42000, []tapEmailTestPart{{syn: true}, {server: true, syn: true},
		{text: string(client[:3])}, {text: string(client[3:])}, {server: true, text: string(server)}})
	mixed := tapEmailOriginals(t, port, 42001, []tapEmailTestPart{{syn: true},
		{text: string(client) + string(tapNativeTLSHello("blocked.test"))}})
	// Give the mixed flow distinct, later physical record times in the same file.
	for i := range mixed {
		mixed[i].Packet.Metadata().Timestamp = mixed[i].Packet.Metadata().Timestamp.Add(time.Second)
	}
	for _, mode := range []string{"completion", "dedup", "server-pair"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			input, output := filepath.Join(dir, "input.pcap"), filepath.Join(dir, "selected.pcap")
			filterDir := filepath.Join(dir, "filters")
			require.NoError(t, os.Mkdir(filterDir, 0700))
			originals := ordinary
			if mode != "server-pair" {
				originals = append(slices.Clone(ordinary), mixed...)
			}
			tapEmailWriteInput(t, input, originals)
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			args := []string{"-test.run=^TestTapTLSLogsSelectedClientHelloIndependentlyOfPCAP$", "--", child, mode, "tls",
				"--read-file=" + input, "--write-file=" + output, "--auto-rotate-pcap=false", "--tls-port=18443", "--log-dir=" + dir,
				"--log-streams=ssl", "--log-format=json", "--filter-file=" + filepath.Join(filterDir, "filters.yaml"),
				"--no-filter-policy=allow", "--listen=127.0.0.1:0", "--insecure"}
			selected := []int{2, 3}
			if mode == "server-pair" {
				selected = []int{0, 1, 2, 3, 4}
			} else {
				args = append(args, "--sni=selected.test")
			}
			command := exec.CommandContext(ctx, os.Args[0], args...)
			command.Dir = dir
			command.Env = append(command.Environ(), "LIPPYCAT_PRODUCTION=false")
			log, err := command.CombinedOutput()
			require.NoError(t, err, "%s", log)
			assertTapEmailOutput(t, output, originals, selected, 1)
			want := map[int]time.Time{42000: ordinary[3].Packet.Metadata().Timestamp}
			if mode == "completion" {
				want[42001] = mixed[1].Packet.Metadata().Timestamp
			}
			file, err := os.Open(filepath.Join(dir, "ssl.log"))
			require.NoError(t, err)
			defer func() { require.NoError(t, file.Close()) }()
			scanner := bufio.NewScanner(file)
			for scanner.Scan() {
				var record struct {
					OriginPort   int     `json:"id.orig_p"`
					ServerPort   int     `json:"id.resp_p"`
					ServerName   string  `json:"server_name"`
					Timestamp    float64 `json:"ts"`
					ClientHellos int     `json:"client_hello_count"`
					ECHOffers    int     `json:"ech_offered_count"`
					JA3          string  `json:"ja3"`
					JA3S         string  `json:"ja3s"`
					Established  bool    `json:"established"`
				}
				require.NoError(t, json.Unmarshal(scanner.Bytes(), &record))
				require.NotContains(t, scanner.Text(), "hidden.private.test")
				at, ok := want[record.OriginPort]
				require.True(t, ok, "unexpected or duplicate TLS record %+v", record)
				require.Equal(t, port, record.ServerPort)
				require.Equal(t, "selected.test", record.ServerName)
				require.InDelta(t, float64(at.UnixNano())/1e9, record.Timestamp, 1e-6)
				require.Equal(t, 1, record.ClientHellos)
				require.Equal(t, 1, record.ECHOffers)
				require.Equal(t, clientMeta.JA3Fingerprint, record.JA3)
				if mode == "server-pair" {
					require.Equal(t, serverMeta.JA3SFingerprint, record.JA3S)
					require.True(t, record.Established)
				} else {
					require.Empty(t, record.JA3S)
					require.False(t, record.Established)
				}
				delete(want, record.OriginPort)
			}
			require.NoError(t, scanner.Err())
			require.Empty(t, want)
		})
	}
}
