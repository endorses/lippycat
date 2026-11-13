//go:build tap || all

package tap

import (
	"context"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/email"
	"github.com/endorses/lippycat/internal/pkg/hunter"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/stretchr/testify/require"
)

func TestTapEmailPolicyOwnerCannotCompleteAcrossRearm(t *testing.T) {
	af, err := hunter.NewApplicationFilter(nil)
	require.NoError(t, err)
	t.Cleanup(af.Close)
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{{Id: "selected", Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: "selected*", Enabled: true}}))
	var mu sync.Mutex
	var forwarded [][]byte
	provider := hunter.NewMailPacketSelectionProvider(af, func(info capture.PacketInfo, _ *data.PacketMetadata, guard func(*pipeline.PacketEnvelope) bool, release func()) error {
		defer release()
		if !guard(pipeline.NewDecodedPacketEnvelope(info.Packet, info.LinkType)) {
			return source.ErrRetainedSelectionRejected
		}
		mu.Lock()
		forwarded = append(forwarded, append([]byte(nil), info.Packet.Data()...))
		mu.Unlock()
		return nil
	}, nil)
	effective := tapNativeEmailConfig("smtp", 2025, email.ContentFilterConfig{SubjectPatterns: []string{"selected*"}})
	cfg, err := effective.streamProcessorConfig(64)
	require.NoError(t, err)
	var cores []*email.EmailPacketProcessor
	create := func(ctx context.Context) (*email.EmailPacketProcessor, error) {
		core, err := email.NewNativeMailPacketProcessorChecked(ctx, provider, email.NewContentFilter(effective.Content), cfg, effective.NativePorts)
		if err == nil {
			cores = append(cores, core)
		}
		return core, err
	}
	core, err := create(t.Context())
	require.NoError(t, err)
	owner := &tapEmailNativeOwner{processor: core, create: create}
	t.Cleanup(func() { require.NoError(t, owner.close()) })
	originals, selected := tapEmailExchange(t, "smtp", 2025, "selected message")
	for _, info := range originals[:6] {
		owner.ProcessPacket(info)
	}
	require.NoError(t, owner.QuiescePolicy(t.Context()))
	require.NoError(t, owner.ResumePolicy(t.Context()))
	for _, info := range originals[6:] {
		owner.ProcessPacket(info)
	}
	require.NoError(t, owner.QuiescePolicy(t.Context()))
	mu.Lock()
	require.Empty(t, forwarded, "a new policy cannot borrow retained MAIL/DATA/header bytes")
	mu.Unlock()
	require.NoError(t, owner.ResumePolicy(t.Context()))
	for _, info := range originals {
		owner.ProcessPacket(info)
	}
	require.NoError(t, owner.FinishCapture(t.Context()))
	require.Error(t, owner.ResumePolicy(t.Context()), "terminal capture cannot be reopened")
	var expected [][]byte
	for _, index := range selected {
		expected = append(expected, originals[index].Packet.Data())
	}
	mu.Lock()
	require.Equal(t, expected, forwarded)
	mu.Unlock()
	for _, retired := range cores {
		require.Zero(t, retired.GetBufferStats().RetainedBytes)
		require.Zero(t, retired.GetBufferStats().ActiveBuffers)
	}
}

func TestTapEmailFactoryOwnsConfiguration(t *testing.T) {
	tapNativeTLSSettings(t, "allow")
	dir := t.TempDir()
	input, output := filepath.Join(dir, "input.pcap"), filepath.Join(dir, "output.pcap")
	originals, selected := tapEmailExchange(t, "smtp", 2025, "selected message")
	tapEmailWriteInput(t, input, originals)
	config := processor.Config{ProcessorID: "native-email-config", ListenAddr: "127.0.0.1:0", FilterFile: filepath.Join(dir, "managed", "filters.yaml"), WriteFile: output, GracefulShutdownTimeout: time.Second}
	runtime := tapEmailTestRuntime(t, config, input, 1)
	effective := tapNativeEmailConfig("smtp", 2025, email.ContentFilterConfig{SubjectPatterns: []string{"selected*"}})
	runtime.capturePass = tapEmailProtocolPassFactory(runtime.localSource, runtime.appFilter, effective, runtime.sourceConfig.BufferSize)
	effective.Ports[0], effective.NativePorts.SMTP[0], effective.Content.SubjectPatterns[0] = 2526, 2526, "other*"
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	require.NoError(t, runtime.runWithContext(ctx, "owned email config", config))
	require.NoError(t, ctx.Err())
	assertTapEmailOutput(t, output, originals, selected, 1)
	assertTapEmailCustodyReleased(t, runtime, nil)
}

func TestTapEmailPolicyOwnerAdvancesReplayBeforeBackwardPackets(t *testing.T) {
	af, err := hunter.NewApplicationFilter(nil)
	require.NoError(t, err)
	t.Cleanup(af.Close)
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{{Id: "subject", Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: "selected*", Enabled: true}}))
	var forwarded int
	provider := hunter.NewMailPacketSelectionProvider(af, func(_ capture.PacketInfo, _ *data.PacketMetadata, _ func(*pipeline.PacketEnvelope) bool, release func()) error {
		defer release()
		forwarded++
		return nil
	}, nil)
	effective := tapNativeEmailConfig("smtp", 2025, email.ContentFilterConfig{SubjectPatterns: []string{"selected*"}})
	cfg, err := effective.streamProcessorConfig(64)
	require.NoError(t, err)
	cfg.HunterBuffer.IdleTimeout = time.Second
	core, err := email.NewNativeMailPacketProcessorChecked(t.Context(), provider, email.NewContentFilter(effective.Content), cfg, effective.NativePorts)
	require.NoError(t, err)
	owner := &tapEmailNativeOwner{processor: core}
	t.Cleanup(func() { require.NoError(t, owner.close()) })
	originals, _ := tapEmailExchange(t, "smtp", 2025, "selected message")
	for _, info := range originals[:6] {
		owner.ProcessPacket(info)
	}
	// Source observation also advances for excluded records. At the inclusive
	// deadline it must retire the retained prefix before any later lookup.
	require.NoError(t, owner.AdvanceReplayObservation(originals[5].ObservationTime.Add(time.Second)))
	require.EqualValues(t, 1, core.GetBufferStats().ExpiredSessions)
	for _, info := range originals[6:] {
		owner.ProcessPacket(info)
	}
	require.NoError(t, owner.FinishCapture(t.Context()))
	require.Zero(t, forwarded, "backward physical timestamps cannot revive the expired prefix")
	require.Zero(t, core.GetBufferStats().RetainedBytes)
	require.Zero(t, core.GetBufferStats().ActiveBuffers)
	require.Error(t, owner.AdvanceReplayObservation(time.Unix(200, 0)), "EOF seals replay progress")
}
