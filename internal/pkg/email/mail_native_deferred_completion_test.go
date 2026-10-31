//go:build hunter || all

package email

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

// This fixture isolates native callback scheduling. Its bounded provider selects
// completed messages and honors the handler's publication guard; actual Hunter
// matcher/producer qualification lives in the hunter integration tests.
type deferredNativeMailProvider struct {
	processorMailForwarder
	owners chan []string
}

func (p *deferredNativeMailProvider) MailSnapshotSelectionBudget(_ capture.PacketInfo, limit int) (int, error) {
	if limit < 32 {
		return 0, fmt.Errorf("fixture snapshot exceeds limit")
	}
	return 32, nil
}
func (p *deferredNativeMailProvider) SnapshotMailSelection(_ capture.PacketInfo, limit int) (MailSelectionSnapshot, error) {
	if limit < 32 {
		return nil, fmt.Errorf("fixture snapshot exceeds limit")
	}
	return &selectionTestSnapshot{lifetime: "deferred-native", size: 32}, nil
}
func (p *deferredNativeMailProvider) SelectMailContribution(MailSelectionSnapshot, MailSelectionSnapshot, *types.EmailMetadata) (MailSelectedContribution, error) {
	return MailSelectedContribution{}, nil
}
func (p *deferredNativeMailProvider) MailOriginalOwnersBudget(_ MailSelectionSnapshot, owners int) (int, error) {
	return 64 + 128*owners, nil
}
func (p *deferredNativeMailProvider) SelectMailOriginalOwners(_ MailSelectionSnapshot, owners []MailOwnerSelection, limit int) (MailSelectedContribution, error) {
	if len(owners) == 0 {
		return MailSelectedContribution{}, nil
	}
	if limit < 64 {
		return MailSelectedContribution{}, fmt.Errorf("fixture proof exceeds limit")
	}
	subjects := make([]string, len(owners))
	for i, owner := range owners {
		if owner.Metadata == nil || !strings.HasPrefix(owner.Metadata.Subject, "selected-") {
			return MailSelectedContribution{}, nil
		}
		subjects[i] = owner.Metadata.Subject
	}
	forward := func(info capture.PacketInfo, m *data.PacketMetadata, current func() bool) error {
		if !current() {
			return nil
		}
		if m != nil {
			m = proto.Clone(m).(*data.PacketMetadata)
		}
		p.owners <- append([]string(nil), subjects...)
		p.results <- processorMailResult{info: info, metadata: m}
		return nil
	}
	return MailSelectedContribution{Bytes: 64, Forward: forward, ForwardRetained: func(info capture.PacketInfo, m *data.PacketMetadata, current func() bool, release func()) error {
		defer release()
		return forward(info, m, current)
	}}, nil
}

func TestNativeSharedMailDefersFirstCompletionWhileLaterTransactionsArrive(t *testing.T) {
	provider := &deferredNativeMailProvider{processorMailForwarder: processorMailForwarder{results: make(chan processorMailResult, 32)}, owners: make(chan []string, 32)}
	limits := MailBufferConfig{MaxBytes: 1 << 20, MaxSessionBytes: 1 << 20, MaxContentBytes: 256 << 10, MaxPackets: 32, MaxSessionPackets: 32}
	clock := &processorMailClock{now: time.Unix(100, 0)}
	p, err := newEmailPacketProcessor(context.Background(), provider, NewContentFilter(ContentFilterConfig{SubjectPatterns: []string{"selected-*"}}), SMTPStreamFactoryConfig{HunterBuffer: limits}, clock)
	require.NoError(t, err)
	t.Cleanup(p.Close)
	scope := mailScope(t, "native-deferred-completion")
	command := func(i int) string {
		return fmt.Sprintf("MAIL FROM:<sender%d@example.test>\r\nRCPT TO:<recipient%d@example.test>\r\nDATA\r\n", i, i)
	}
	type part struct {
		server, syn, fin bool
		text             string
	}
	parts := []part{{syn: true, text: command(0)}, {server: true, text: "250 sender\r\n250 recipient\r\n354 continue\r\n"}}
	for i := 0; i < 3; i++ {
		text := fmt.Sprintf("Subject: selected-%d\r\n\r\nbody\r\n.\r\n", i)
		reply := "250 accepted\r\n"
		if i < 2 {
			text += command(i + 1)
			reply += "250 sender\r\n250 recipient\r\n354 continue\r\n"
		}
		parts = append(parts, part{text: text}, part{server: true, text: reply})
	}
	parts = append(parts, part{fin: true}, part{server: true, fin: true})
	seq := [2]uint32{100, 40100}
	originals := make([]capture.PacketInfo, 0, len(parts))
	for i, part := range parts {
		dir := 0
		if part.server {
			dir = 1
		}
		info := processorMailDirectionalPacket(t, scope, seq[dir], part.syn, part.server, part.text, clock.Now().Add(time.Duration(i)*time.Millisecond))
		if part.fin {
			ip := *info.Packet.Layer(layers.LayerTypeIPv4).(*layers.IPv4)
			tcp := *info.Packet.TransportLayer().(*layers.TCP)
			tcp.FIN = true
			require.NoError(t, tcp.SetNetworkLayerForChecksum(&ip))
			wire := gopacket.NewSerializeBuffer()
			require.NoError(t, gopacket.SerializeLayers(wire, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, &ip, &tcp))
			ci := info.Packet.Metadata().CaptureInfo
			info.Packet = gopacket.NewPacket(wire.Bytes(), layers.LayerTypeIPv4, gopacket.Default)
			info.Packet.Metadata().CaptureInfo = ci
		}
		info.SourceSequence = uint64(i)
		info.SourcePath = "deferred-native.pcap"
		info.SourceIndex = 2
		info.SourceInterfaceID = 3
		originals = append(originals, info)
		seq[dir] += uint32(len(part.text))
		if part.syn || part.fin {
			seq[dir]++
		}
	}
	for _, info := range originals[:2] {
		p.ProcessPacket(info)
	}
	p.generationsMu.Lock()
	require.Len(t, p.generations, 1)
	var generation *hunterMailGeneration
	for _, g := range p.generations {
		generation = g
	}
	p.generationsMu.Unlock()
	require.True(t, generation.sharedOriginals)
	// No body completion can have occurred yet. Holding the existing callback
	// serialization mutex defers A's completion before owner resolution, while
	// native capture, classification and raw retention remain free to advance.
	generation.publication.Lock()
	blocked := true
	defer func() {
		if blocked {
			generation.publication.Unlock()
		}
	}()
	p.store.mu.Lock()
	first := generation.session.graph.owners
	firstUnresolved := first != nil && !first.resolved
	p.store.mu.Unlock()
	require.True(t, firstUnresolved)
	before := p.GetBufferStats()
	for _, info := range originals[2:] {
		p.ProcessPacket(info)
	}
	held := p.GetBufferStats()
	require.Zero(t, held.AbortedSessions)
	require.Zero(t, held.RejectedPackets)
	require.Equal(t, len(originals), held.TotalPackets, "later originals remain retained behind unresolved completion")
	require.Greater(t, held.RetainedBytes, before.RetainedBytes)
	require.Greater(t, held.RetainedMetadataBytes, before.RetainedMetadataBytes)
	require.Positive(t, held.RetainedSelectionBytes)
	require.LessOrEqual(t, held.RetainedBytes, limits.MaxBytes)
	require.LessOrEqual(t, held.RetainedMetadataBytes, uint64(limits.MaxContentBytes))
	require.Zero(t, held.InFlightPackets)
	require.Empty(t, provider.results, "publication mutex is a deterministic pre-resolution barrier")
	p.store.mu.Lock()
	graph := generation.session.graph
	ownerCount, unresolved := 0, 0
	for o := graph.owners; o != nil; o = o.next {
		ownerCount++
		if !o.resolved {
			unresolved++
		}
	}
	covered := true
	for r := graph.head; r != nil; r = r.next {
		covered = covered && r.covered == r.end
	}
	p.store.mu.Unlock()
	require.Equal(t, 3, ownerCount)
	require.Equal(t, 3, unresolved, "later parser completions cannot overtake deferred A")
	require.True(t, covered, "native capture classifies later originals without resolving parser owners")
	generation.publication.Unlock()
	blocked = false
	require.Eventually(t, func() bool { return p.GetBufferStats().ActiveBuffers == 0 }, time.Second, time.Millisecond)
	wantOwners := map[uint64][]string{0: {"selected-0"}, 1: {"selected-0"}, 2: {"selected-0", "selected-1"}, 3: {"selected-0", "selected-1"}, 4: {"selected-1", "selected-2"}, 5: {"selected-1", "selected-2"}, 6: {"selected-2"}, 7: {"selected-2"}}
	require.Len(t, provider.results, len(wantOwners))
	seen := make(map[uint64]bool)
	var last uint64
	for len(provider.results) > 0 {
		result := <-provider.results
		owners := <-provider.owners
		id := result.info.SourceSequence
		require.Contains(t, wantOwners, id)
		require.False(t, seen[id])
		if len(seen) > 0 {
			require.Greater(t, id, last)
		}
		seen[id] = true
		last = id
		original := originals[id]
		require.Equal(t, original.Packet.Data(), result.info.Packet.Data())
		require.Equal(t, original.Packet.Metadata().CaptureInfo, result.info.Packet.Metadata().CaptureInfo)
		require.Equal(t, original.ObservationScope, result.info.ObservationScope)
		require.Equal(t, original.SourcePath, result.info.SourcePath)
		require.Equal(t, original.SourceIndex, result.info.SourceIndex)
		require.Equal(t, original.SourceInterfaceID, result.info.SourceInterfaceID)
		require.Equal(t, wantOwners[id], owners)
		if len(owners) > 1 {
			require.Nil(t, result.metadata, "shared original cannot acquire one message's metadata")
		} else {
			require.NotNil(t, result.metadata)
			require.NotNil(t, result.metadata.Email)
			require.Equal(t, owners[0], result.metadata.Email.Subject)
		}
	}
	require.Len(t, seen, len(wantOwners))
	final := p.GetBufferStats()
	require.Zero(t, final.RetainedBytes)
	require.Zero(t, final.RetainedMetadataBytes)
	require.Zero(t, final.RetainedSelectionBytes)
	require.Zero(t, final.InFlightContentBytes)
	require.Zero(t, final.TotalPackets)
}
