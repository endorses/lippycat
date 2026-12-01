//go:build hunter || all

package hunter

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	tlscapture "github.com/endorses/lippycat/internal/pkg/tls"
	"github.com/stretchr/testify/require"
)

func TestTLSNativeClientHelloKeepsCommonAuthorityAndPhysicalCompletion(t *testing.T) {
	for _, mode := range []string{"SNI", "JA3", "IP", "replace", "inner"} {
		t.Run(mode, func(t *testing.T) {
			const name = "selected.test"
			client := selectorECHHello(name)
			originals := nativeTLSOriginals(t, client[:9], append(append([]byte(nil), client[9:]...), selectorECHHello("blocked.test")...))
			at := originals[1].Packet.Metadata().Timestamp.Add(-time.Millisecond)
			originals[2].Packet.Metadata().Timestamp = at
			local := name
			filter := nativeTLSRule("rule", name)
			switch mode {
			case "JA3":
				filter.Type = management.FilterType_FILTER_TLS_JA3
				filter.Pattern = tlscapture.NewParser().ParsePayload(client).JA3Fingerprint
			case "IP":
				filter.Type = management.FilterType_FILTER_IP_ADDRESS
				filter.Pattern = originals[1].Packet.NetworkLayer().NetworkFlow().Src().String()
			case "inner":
				local = "hidden.private.test"
			}
			af, err := NewApplicationFilter(nil)
			require.NoError(t, err)
			t.Cleanup(af.Close)
			require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{filter}))
			var forwarded []uint64
			provider := NewTLSPacketSelectionProvider(af, tlscapture.NewContentFilter(tlscapture.ContentFilterConfig{SNIPatterns: []string{local}}),
				func(info capture.PacketInfo, _ *data.PacketMetadata, guard func(*pipeline.PacketEnvelope) bool, release func()) error {
					defer release()
					if guard(&pipeline.PacketEnvelope{}) {
						forwarded = append(forwarded, info.SourceSequence)
					}
					return nil
				}, nil)
			var completions []tlscapture.ClientHelloCompletion
			provider.SetTLSClientHelloPublisher(func(completion tlscapture.ClientHelloCompletion) {
				metadata := *completion.Metadata
				completions = append(completions, tlscapture.ClientHelloCompletion{Scope: completion.Scope,
					CheckedEncapsulation: completion.CheckedEncapsulation, Network: completion.Network, Transport: completion.Transport,
					CaptureTime: completion.CaptureTime, Replay: completion.Replay, Metadata: &metadata})
			})
			p, err := tlscapture.NewPacketProcessor(t.Context(), provider, tlscapture.PacketProcessorConfig{
				MaxBytes: 64 << 20, MaxSessions: 16, MaxApplicationBytes: 1 << 20, Ports: []uint16{18443}, MaxAge: time.Minute,
				ObservationClock: observationclock.NewReplay(),
			})
			require.NoError(t, err)
			t.Cleanup(p.Close)
			for i, original := range originals {
				if mode == "replace" && i == 2 {
					require.NoError(t, af.UpdateFiltersChecked(nil))
					require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{filter}))
				}
				p.ProcessPacket(original)
			}
			require.NoError(t, p.FinishCapture(t.Context()))
			require.Zero(t, p.Stats().RetainedBytes)
			if mode == "replace" || mode == "inner" {
				require.Empty(t, completions)
				require.Empty(t, forwarded)
				return
			}
			require.Equal(t, []uint64{1}, forwarded, "the completed hello cannot authorize the original containing a blocked sibling")
			require.Len(t, completions, 1)
			got := completions[0]
			require.Equal(t, originals[2].ObservationScope, got.Scope)
			require.True(t, got.CheckedEncapsulation.Available())
			require.True(t, got.Replay)
			require.True(t, at.Equal(got.CaptureTime))
			require.Equal(t, name, got.Metadata.SNI)
			require.True(t, got.Metadata.ClientHelloObserved)
			require.True(t, got.Metadata.ECHOffered)
		})
	}
}
