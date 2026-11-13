//go:build tap || all

package tap

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	httpcapture "github.com/endorses/lippycat/internal/pkg/http"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/stretchr/testify/require"
)

func TestTapNativeHTTPObsTextKeepsAuthorizedOriginal(t *testing.T) {
	for _, tc := range []struct {
		name    string
		content httpcapture.ContentFilterConfig
		want    bool
	}{
		{name: "valid host with opaque user agent", content: httpcapture.ContentFilterConfig{HostPatterns: []string{"selected.test"}}, want: true},
		{name: "replacement text cannot authorize", content: httpcapture.ContentFilterConfig{HostPatterns: []string{"selected.test"}, UserAgentPatterns: []string{"\ufffd"}}},
		{name: "opaque body remains bytes", content: httpcapture.ContentFilterConfig{HostPatterns: []string{"selected.test"}, CaptureBody: true}, want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tapNativeTLSSettings(t, "allow")
			dir := t.TempDir()
			input, output := filepath.Join(dir, "input.pcap"), filepath.Join(dir, "output.pcap")
			request := "POST / HTTP/1.1\r\nHost: selected.test\r\nUser-Agent: \xff\r\nContent-Length: 2\r\n\r\n\xff\xfe"
			originals, _ := tapNativeHTTPInput(t, input, 18080, []tapHTTPTestPart{{payload: request}})
			config := processor.Config{ProcessorID: "obs-text-http-tap", ListenAddr: "127.0.0.1:0", FilterFile: filepath.Join(dir, "managed", "filters.yaml"), WriteFile: output, GracefulShutdownTimeout: time.Second}
			runtime := tapHTTPTestRuntime(t, config, input, originals, 0, false)
			effective := tapNativeHTTPConfig(18080, tc.content)
			var native *httpcapture.HTTPPacketProcessor
			runtime.capturePass = tapHTTPObservedPass(runtime, effective, func(_ capture.PacketInfo) {}, &native)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			require.NoError(t, runtime.runWithContext(ctx, "native HTTP obs-text", config))
			got, _ := tapNativeTLSOutput(t, output)
			if tc.want {
				require.Equal(t, [][]byte{originals[1]}, got, "optional text projection must preserve selected original bytes")
			} else {
				require.Empty(t, got, "replacement text must not become selecting evidence")
			}
			require.NotNil(t, native)
			stats := native.GetBufferStats()
			require.Zero(t, stats.RetainedBytes)
			require.Zero(t, stats.RetainedPackets)
			require.Zero(t, stats.ActiveSessions)
		})
	}
}
