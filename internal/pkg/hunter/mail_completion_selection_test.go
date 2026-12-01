//go:build hunter || all

package hunter

import (
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/email"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
)

func TestMailNativeSMTPCompletionUsesOnlyCommonCurrentAuthority(t *testing.T) {
	for _, mode := range []string{"subject", "IP", "replace"} {
		t.Run(mode, func(t *testing.T) {
			originals, shared := nativeSharedMailOriginals(t, []string{"private", "selected"})
			// The final-byte packet has a physically earlier timestamp than
			// the high-water mark established by the shared earlier original.
			at := originals[6].Packet.Metadata().Timestamp.Add(-time.Millisecond)
			originals[7].Packet.Metadata().Timestamp = at
			originals[7].ObservationScope = originals[7].ObservationScope.WithInterfaceIndex(9)
			for i := range originals {
				// Keep the checked session namespace identical. The source mark
				// still must come from the physically completing observation.
				originals[i].ObservationScope = originals[7].ObservationScope
			}
			filter := &management.Filter{Id: "mail", Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: "selected", Enabled: true}
			if mode == "IP" {
				filter.Type, filter.Pattern = management.FilterType_FILTER_IP_ADDRESS, "192.0.2.10"
			}
			af, err := NewApplicationFilter(nil)
			require.NoError(t, err)
			t.Cleanup(af.Close)
			require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{filter}))
			var mu sync.Mutex
			var indices []uint64
			publisher := func(info capture.PacketInfo, _ *data.PacketMetadata, validate func(*pipeline.PacketEnvelope) bool, release func()) error {
				defer release()
				if validate(&pipeline.PacketEnvelope{}) {
					mu.Lock()
					indices = append(indices, info.SourceSequence)
					mu.Unlock()
				}
				return nil
			}
			provider := NewMailPacketSelectionProvider(af, publisher, nil)
			var completed []email.SMTPCompletion
			provider.SetSMTPCompletionPublisher(func(completion email.SMTPCompletion) {
				completion.Metadata = email.CloneSMTPMetadata(completion.Metadata)
				mu.Lock()
				defer mu.Unlock()
				completed = append(completed, completion)
			})
			p, err := email.NewEmailPacketProcessorChecked(t.Context(), provider, email.NewContentFilter(email.ContentFilterConfig{SubjectPatterns: []string{"selected"}}), email.SMTPStreamFactoryConfig{})
			require.NoError(t, err)
			t.Cleanup(p.Close)
			for i, original := range originals {
				if mode == "replace" && i == 7 {
					require.NoError(t, af.UpdateFiltersChecked(nil))
					require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{filter}))
				}
				p.ProcessPacket(original)
			}
			require.NoError(t, p.FinishCapture(t.Context()))
			require.Zero(t, p.GetBufferStats().RetainedMetadataBytes)
			mu.Lock()
			defer mu.Unlock()
			for index := range shared {
				require.NotContains(t, indices, index)
			}
			if mode == "replace" {
				require.Empty(t, completed)
				return
			}
			require.Len(t, completed, 1)
			got := completed[0]
			require.True(t, got.Replay)
			require.True(t, at.Equal(got.CaptureTime))
			require.Equal(t, originals[7].ObservationScope, got.Scope)
			require.Equal(t, "selected", got.Metadata.Subject)
			require.Equal(t, "sender1@example.test", got.Metadata.MailFrom)
			require.Equal(t, []string{"recipient1@example.test"}, got.Metadata.RcptTo)
		})
	}
}
