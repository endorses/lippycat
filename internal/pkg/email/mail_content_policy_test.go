//go:build hunter || all

package email

import (
	"bytes"
	"context"
	"github.com/stretchr/testify/require"
	"testing"
	"time"
)

func TestNativeSMTPContentPolicyOwnsCallerPatterns(t *testing.T) {
	for _, subject := range []string{"captured", "replacement"} {
		t.Run(subject, func(t *testing.T) {
			source := []string{"captured"}
			filter := NewContentFilter(ContentFilterConfig{SubjectPatterns: source})
			forwarder := &processorMailForwarder{results: make(chan processorMailResult, 8)}
			clock := &processorMailClock{now: time.Unix(100, 0)}
			p, err := newEmailPacketProcessor(context.Background(), forwarder, filter, SMTPStreamFactoryConfig{}, clock)
			require.NoError(t, err)
			t.Cleanup(p.Close)
			scope := mailScope(t, "immutable-content-policy")
			seq := processorMailStartData(t, p, scope, 100, "MAIL FROM:<one@example.test>\r\nDATA\r\n", clock.Now())
			// Mutating configuration after capture cannot change the installed policy.
			source[0] = "replacement"
			original := processorMailPacket(t, scope, seq, false, "Subject: "+subject+"\r\n\r\nbody\r\n.\r\n", clock.Now())
			p.ProcessPacket(original)
			if subject != "captured" {
				require.Eventually(t, func() bool { return p.GetBufferStats().DiscardedPackets == 3 }, time.Second, time.Millisecond)
				require.Empty(t, forwarder.results)
				require.Zero(t, p.GetBufferStats().LostPackets)
				return
			}
			seenOriginal := false
			for range 3 {
				result := processorMailTake(t, forwarder)
				require.Equal(t, "captured", result.metadata.Email.Subject)
				seenOriginal = seenOriginal || bytes.Equal(result.info.Packet.Data(), original.Packet.Data())
			}
			require.True(t, seenOriginal)
			require.Empty(t, forwarder.results)
		})
	}
}
