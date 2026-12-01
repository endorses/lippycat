//go:build hunter || all

package email

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/stretchr/testify/require"
)

type clippedMailOriginalProvider struct {
	deferredNativeMailProvider
}

func (p *clippedMailOriginalProvider) SnapshotMailSelection(info capture.PacketInfo, limit int) (MailSelectionSnapshot, error) {
	if limit < 32 {
		return nil, fmt.Errorf("fixture snapshot exceeds limit")
	}
	return &selectionTestSnapshot{lifetime: info.Interface, size: 32}, nil
}

func (p *clippedMailOriginalProvider) SelectMailOriginalOwners(snapshot MailSelectionSnapshot, owners []MailOwnerSelection, limit int) (MailSelectedContribution, error) {
	if len(owners) != 0 {
		return MailSelectedContribution{}, fmt.Errorf("unexpected completed mail evidence")
	}
	if limit < 64 {
		return MailSelectedContribution{}, fmt.Errorf("fixture proof exceeds limit")
	}
	source := snapshot.(*selectionTestSnapshot).lifetime
	if source == "pending SMTP" {
		return MailSelectedContribution{}, nil
	}
	forward := func(info capture.PacketInfo, metadata *data.PacketMetadata, current func() bool) error {
		if !current() || info.Interface != source {
			return fmt.Errorf("wrong capture lifetime for the original")
		}
		p.results <- processorMailResult{info: info, metadata: metadata}
		return nil
	}
	return MailSelectedContribution{Bytes: 64, Forward: forward, ForwardRetained: func(info capture.PacketInfo, metadata *data.PacketMetadata, current func() bool, release func()) error {
		defer release()
		return forward(info, metadata, current)
	}}, nil
}

func TestClippedMailOriginalsKeepIndependentCaptureOwnershipAndFIFO(t *testing.T) {
	provider := &clippedMailOriginalProvider{deferredNativeMailProvider: deferredNativeMailProvider{
		processorMailForwarder: processorMailForwarder{results: make(chan processorMailResult, 4)},
	}}
	clock := &processorMailClock{now: time.Unix(100, 0)}
	p, err := newEmailPacketProcessor(t.Context(), provider, nil, SMTPStreamFactoryConfig{}, clock)
	require.NoError(t, err)
	t.Cleanup(p.Close)
	pendingScope := mailScope(t, "pending SMTP")
	pending := p.store.Open(MailSessionKey{Scope: pendingScope, Flow: "pending"}, clock.Now())
	require.NotNil(t, pending)
	defer p.store.End(pending)
	require.True(t, p.store.Buffer(pending, processorMailPacket(t, pendingScope, 100, true, "DATA\r\n", clock.Now()), clock.Now()))

	inputs := make(map[string]capture.PacketInfo)
	for index, name := range []string{"lan0", "lan1"} {
		info := processorMailPacket(t, mailScope(t, name), 100, false, "Subject: unavailable\r\n", clock.Now())
		raw := info.Packet.Data()[:len(info.Packet.Data())-6]
		ci := info.Packet.Metadata().CaptureInfo
		ci.CaptureLength, ci.Length, ci.InterfaceIndex = len(raw), len(info.Packet.Data()), index
		original, err := capture.NewOriginalRecord(raw, info.LinkType, ci, packetview.Recipe{Version: packetview.Version})
		require.NoError(t, err)
		view := packetview.Decode(original.Data(), info.LinkType)
		require.Equal(t, packetview.Opaque, view.Status)
		view.Packet.Metadata().CaptureInfo = ci
		capture.StampOriginalRecord(view.Packet, original)
		info.Packet, info.Original, info.SourceInterfaceID = view.Packet, original, uint32(index)
		inputs[name] = info
	}
	var ingress sync.WaitGroup
	for _, info := range inputs {
		ingress.Go(func() { p.ProcessPacket(info) })
	}
	ingress.Wait()
	p.generationsMu.Lock()
	count := len(p.generations)
	p.generationsMu.Unlock()
	require.Zero(t, count, "opaque capture cannot establish a native generation")
	require.Empty(t, provider.results, "the current native queue head controls publication order")
	require.Equal(t, 2, p.GetBufferStats().InFlightPackets)
	require.Equal(t, 3, p.GetBufferStats().TotalPackets, "the unrelated pending original stays in custody")
	p.store.End(pending)
	require.NoError(t, p.FinishCapture(t.Context()))
	for range len(inputs) {
		publication := processorMailTake(t, &provider.processorMailForwarder)
		want, found := inputs[publication.info.Interface]
		require.True(t, found)
		delete(inputs, publication.info.Interface)
		require.Nil(t, publication.metadata)
		require.Equal(t, want.ObservationScope, publication.info.ObservationScope)
		require.Equal(t, want.SourceInterfaceID, publication.info.SourceInterfaceID)
		require.Equal(t, want.OriginalRecord().CaptureInfo(), publication.info.OriginalRecord().CaptureInfo())
		require.Equal(t, want.OriginalRecord().Data(), publication.info.OriginalRecord().Data())
		require.Nil(t, publication.info.Packet.TransportLayer())
	}
	require.Empty(t, inputs)
	require.Empty(t, provider.results)
	require.Zero(t, p.GetBufferStats().RetainedMetadataBytes)
	require.Zero(t, p.GetBufferStats().TotalPackets)
	require.Zero(t, p.GetBufferStats().ActiveBuffers)
}
