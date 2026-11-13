package email

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/stretchr/testify/require"
)

func TestSMTPFactoryTransparencyMatchesReceiverHeadersAndBody(t *testing.T) {
	h := &lifecycleEmailHandler{messages: make(chan lifecycleEmailMessage, 32)}
	factory := NewSMTPStreamFactory(context.Background(), h, SMTPStreamFactoryConfig{CaptureBody: true, MaxBodySize: 200}).(*smtpStreamFactory)
	assembler := capture.NewTCPAssembler(factory)
	defer factory.Shutdown()
	defer assembler.FlushAll()
	commands := "MAIL FROM:<sender@example.test>\r\nRCPT TO:<recipient@example.test>\r\nDATA\r\n"
	assembler.Assemble(lifecycleEmailNet, lifecycleEmailTCP(12345, 25, 100, true, commands), time.Unix(100, 0))
	assembler.Assemble(lifecycleEmailNet.Reverse(), lifecycleEmailTCP(25, 12345, 900, false, "250 sender\r\n250 recipient\r\n354 continue\r\n"), time.Unix(101, 0))
	body := ".Subject: receiver-visible\r\n\tfolded\r\n\r\n..\r\n.receiver-strips-this-dot\r\n...\r\n.\r\n"
	assembler.Assemble(lifecycleEmailNet, lifecycleEmailTCP(12345, 25, uint32(101+len(commands)), false, body), time.Unix(102, 0))
	assembler.FlushAll()
	factory.workers.drain()
	count := 0
	for len(h.messages) > 0 {
		message := <-h.messages
		if message.metadata.Command != "DATA_COMPLETE" {
			continue
		}
		count++
		require.Equal(t, "receiver-visible folded", message.metadata.Subject)
		expected := ".\nreceiver-strips-this-dot\n.."
		require.Equal(t, expected, message.metadata.BodyPreview)
		require.Equal(t, len(expected)+1, message.metadata.BodySize)
	}
	require.Equal(t, 1, count)
}
