package source

import (
	"errors"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	sharedfilter "github.com/endorses/lippycat/internal/pkg/filtering"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestInitialPolicyConfigChangesOnlyWithApplicationPublication(t *testing.T) {
	for _, offline := range []bool{false, true} {
		for _, outcome := range []string{"rejected", "published_failure", "success"} {
			t.Run(map[bool]string{false: "live", true: "offline"}[offline]+"/"+outcome, func(t *testing.T) {
				config := LocalSourceConfig{BPFFilter: "tcp"}
				if offline {
					config.OfflineFiles = []string{"not-opened"}
				}
				s := NewLocalSource(config)
				defer s.radiusProcessor.Close()
				cause := errors.New("application publication failed")
				err := s.ApplyPolicyBoundary(t.Context(), "", func() error {
					s.mu.Lock()
					current, unrestricted := s.config.BPFFilter, s.learnedBaseUnrestricted
					s.mu.Unlock()
					require.Equal(t, "tcp", current, "callback must not observe unaccepted capture configuration")
					require.False(t, unrestricted)
					switch outcome {
					case "rejected":
						return cause
					case "published_failure":
						return &sharedfilter.PolicyPublicationError{Err: cause}
					default:
						return nil
					}
				})
				if outcome == "success" {
					require.NoError(t, err)
				} else {
					require.ErrorIs(t, err, cause)
				}
				if outcome == "rejected" {
					require.Equal(t, "tcp", s.config.BPFFilter)
					require.False(t, s.learnedBaseUnrestricted)
				} else {
					require.Empty(t, s.config.BPFFilter)
					if offline {
						require.True(t, s.learnedBaseUnrestricted)
					}
				}
				require.False(t, s.IsStarted())
				require.Nil(t, s.packetBuffer.Load())
			})
		}
	}
}

func TestNativeProviderStartAfterRejectedInitialPolicyKeepsPreviousFilter(t *testing.T) {
	frame := buildTCPFlowPacket(t, "192.0.2.1", "192.0.2.2", 41000, 80, 1).Packet.Data()
	path := originalRecordFile(t, layers.LinkTypeEthernet, frame)
	s := NewLocalSource(LocalSourceConfig{BPFFilter: "tcp", BatchSize: 1, BatchTimeout: time.Millisecond, BufferSize: 8, BatchBuffer: 4})
	s.config.CaptureInterfaces = func() []pcaptypes.PcapInterface {
		return []pcaptypes.PcapInterface{&terminalOfflineFixture{localCaptureFixture{path: path}}}
	}
	cause := errors.New("initial application candidate rejected")
	require.ErrorIs(t, s.ApplyPolicyBoundary(t.Context(), "udp", func() error { return cause }), cause)
	cancel, done := startOriginalRecordSource(t, s)
	defer finishOriginalRecordSource(t, cancel, done)
	batch := originalRecordBatch(t, s)
	require.Len(t, batch.Envelopes, 1, "native installation must still select the TCP frame using previous accepted configuration")
	require.Equal(t, frame, batch.Envelopes[0].Data)
	waitTerminalCapture(t, s.captureDone)
	require.Equal(t, "tcp", s.config.BPFFilter)
}
