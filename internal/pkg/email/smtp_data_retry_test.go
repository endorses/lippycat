package email

import (
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestSMTPFactoryRejectedDataRetryRetainsEnvelope(t *testing.T) {
	h := &lifecycleEmailHandler{messages: make(chan lifecycleEmailMessage, 32)}
	factory := NewSMTPStreamFactory(context.Background(), h, SMTPStreamFactoryConfig{}).(*smtpStreamFactory)
	a := capture.NewTCPAssembler(factory)
	defer factory.Shutdown()
	defer a.FlushAll()
	seq := [2]uint32{100, 900}
	feed := func(server bool, text string) {
		i, src, dst, network := 0, layers.TCPPort(12345), layers.TCPPort(25), lifecycleEmailNet
		if server {
			i, src, dst, network = 1, dst, src, network.Reverse()
		}
		a.Assemble(network, lifecycleEmailTCP(src, dst, seq[i], false, text), time.Unix(100, 0))
		seq[i] += uint32(len(text))
	}
	feed(false, "MAIL FROM:<sender@example.test>\r\nRCPT TO:<one@example.test>\r\nDATA\r\n")
	feed(true, "250 sender\r\n250 recipient\r\n450 busy\r\n")
	feed(false, "RCPT TO:<two@example.test>\r\nDATA\r\n")
	feed(true, "250 recipient\r\n354 continue\r\n")
	feed(false, "Subject: retried\r\n\r\nbody\r\n.\r\n")
	feed(true, "250 accepted\r\n")
	a.FlushAll()
	factory.workers.drain()
	completed := 0
	for len(h.messages) > 0 {
		m := <-h.messages
		if m.metadata.Command != "DATA_COMPLETE" {
			continue
		}
		completed++
		require.Equal(t, "sender@example.test", m.metadata.MailFrom)
		require.Equal(t, []string{"one@example.test", "two@example.test"}, m.metadata.RcptTo)
		require.Equal(t, "retried", m.metadata.Subject)
	}
	require.Equal(t, 1, completed)
}

func TestSMTPDataRetryCannotResetPendingLimit(t *testing.T) {
	command := "MAIL FROM:<sender@example.test>\r\nRCPT TO:<one@example.test>\r\nDATA\r\n"
	const retries = 4
	const body = "Subject: selected\r\n\r\nbody\r\n.\r\n"
	client := command + strings.Repeat("DATA\r\n", retries) + body
	for _, bounded := range []bool{false, true} {
		t.Run(map[bool]string{false: "within limit", true: "retry exhaustion"}[bounded], func(t *testing.T) {
			session := newSMTPSession(4096)
			require.True(t, session.observe(smtpStateSG{data: []byte(command)}))
			require.True(t, session.observe(smtpStateSG{data: []byte("250 sender\r\n250 recipient\r\n450 busy\r\n"), server: true}))
			for i := range retries {
				require.True(t, session.observe(smtpStateSG{data: []byte("DATA\r\n")}))
				reply := "450 busy\r\n"
				if i == retries-1 {
					reply = "354 continue\r\n"
				}
				require.True(t, session.observe(smtpStateSG{data: []byte(reply), server: true}))
			}
			require.True(t, session.observe(smtpStateSG{data: []byte(body)}))
			h := &ownedSMTPHandler{}
			limit := len(client)
			if bounded {
				limit = len(command) + len("DATA\r\n")
			}
			s := createSMTPStream(io.NopCloser(strings.NewReader(client)), context.Background(), &smtpStreamFactory{handler: h, maxPendingBytes: limit}, gopacket.Flow{}, gopacket.Flow{}, false, "retry")
			s.session = session
			s.run()
			session.end()
			if bounded {
				require.Empty(t, h.completed(), "rejected attempts retain their accumulated transaction budget")
			} else {
				require.Len(t, h.completed(), 1)
				require.Equal(t, "sender@example.test", h.completed()[0].MailFrom)
			}
		})
	}
}
