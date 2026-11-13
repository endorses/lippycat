//go:build tap || all

package tap

import (
	"context"
	httpcapture "github.com/endorses/lippycat/internal/pkg/http"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestTapNativeHTTPGlobalOriginalFIFO(t *testing.T) {
	for _, tc := range []struct {
		name, host              string
		incomplete, independent bool
	}{
		{name: "selected earlier", host: "selected.test"},
		{name: "unselected earlier", host: "other.test"},
		{name: "incomplete earlier at EOF", host: "selected.test", incomplete: true},
		{name: "independent originals", host: "selected.test", independent: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tapNativeTLSSettings(t, "allow")
			dir := t.TempDir()
			request := "GET /a HTTP/1.1\r\nHost: " + tc.host + "\r\n\r\n"
			a, _ := tapNativeHTTPInput(t, filepath.Join(dir, "a.pcap"), 18080, []tapHTTPTestPart{{payload: request[:20]}, {payload: request[20:]}})
			b, _ := tapNativeHTTPInput(t, filepath.Join(dir, "b.pcap"), 18080, []tapHTTPTestPart{{payload: "GET /b HTTP/1.1\r\nHost: selected.test\r\n\r\n"}})
			for i, raw := range b {
				packet := gopacket.NewPacket(raw, layers.LayerTypeEthernet, gopacket.Default)
				eth := *packet.LinkLayer().(*layers.Ethernet)
				ip := *packet.NetworkLayer().(*layers.IPv4)
				tcp := *packet.TransportLayer().(*layers.TCP)
				tcp.SrcPort = 42001
				require.NoError(t, tcp.SetNetworkLayerForChecksum(&ip))
				buffer := gopacket.NewSerializeBuffer()
				require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, &eth, &ip, &tcp, gopacket.Payload(tcp.Payload)))
				b[i] = append([]byte(nil), buffer.Bytes()...)
			}
			originals := [][]byte{a[0], a[1], b[0], b[1], a[2]}
			if tc.incomplete {
				originals = originals[:4]
			}
			input := filepath.Join(dir, "input.pcap")
			file, err := os.Create(input)
			require.NoError(t, err)
			writer := pcapgo.NewWriterNanos(file)
			require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
			for i, frame := range originals {
				require.NoError(t, writer.WritePacket(gopacket.CaptureInfo{Timestamp: time.Unix(100+int64(i), 123), CaptureLength: len(frame), Length: len(frame)}, frame))
			}
			require.NoError(t, file.Close())
			output := filepath.Join(dir, "output.pcap")
			config := processor.Config{ProcessorID: "fifo-http-tap", ListenAddr: "127.0.0.1:0", FilterFile: filepath.Join(dir, "managed", "filters.yaml"), WriteFile: output, GracefulShutdownTimeout: time.Second}
			runtime := tapHTTPTestRuntime(t, config, input, originals, 0, false)
			content := httpcapture.ContentFilterConfig{HostPatterns: []string{"selected.test"}}
			if tc.independent {
				content = httpcapture.ContentFilterConfig{}
			}
			effective := tapNativeHTTPConfig(18080, content)
			runtime.capturePass = tapHTTPProtocolPassFactory(runtime.localSource, runtime.appFilter, effective, runtime.sourceConfig.BufferSize)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			require.NoError(t, runtime.runWithContext(ctx, "HTTP FIFO review", config))
			got, _ := tapNativeTLSOutput(t, output)
			want := [][]byte{b[1]}
			if tc.host == "selected.test" && !tc.incomplete {
				want = [][]byte{a[1], b[1], a[2]}
			}
			if tc.independent {
				want = originals
			}
			require.Equal(t, want, got, "selected captured originals must retain cross-flow capture order")

		})
	}
}
