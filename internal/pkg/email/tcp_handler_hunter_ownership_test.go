//go:build hunter || all

package email

import (
	"errors"
	"math"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

type ownedEmailForwarder struct {
	mu       sync.Mutex
	packets  []capture.PacketInfo
	metadata []*data.PacketMetadata
	legacy   int
	entered  chan struct{}
	release  chan struct{}
	err      error
}

type legacyEmailForwarder struct {
	packet        gopacket.Packet
	metadata      *data.PacketMetadata
	interfaceName string
	link          layers.LinkType
}

func (f *legacyEmailForwarder) ForwardPacketWithMetadata(p gopacket.Packet, m *data.PacketMetadata, name string, link layers.LinkType) error {
	f.packet, f.metadata, f.interfaceName, f.link = p, m, name, link
	return nil
}

func TestEmailHunterLegacyForwarderCompatibility(t *testing.T) {
	store, session := handlerOwnedStore(t, MailBufferConfig{})
	f := &legacyEmailForwarder{}
	h := newEmailHunterHandlerWithStore(f, nil, store)
	require.NotNil(t, h)
	require.True(t, store.Buffer(session, handlerOwnedPacket(t), time.Unix(10, 0)))
	h.ForSession(session).HandleSMTPLine("", completeOwnedMail(), "", gopacket.Flow{})
	require.NotNil(t, f.packet)
	require.Equal(t, "vlan7", f.interfaceName)
	require.Equal(t, layers.LinkTypeEthernet, f.link)
	require.Equal(t, "fresh", f.metadata.Email.Subject)
	require.Zero(t, store.Stats().TotalPackets)
}

func (f *ownedEmailForwarder) ForwardPacketWithMetadata(gopacket.Packet, *data.PacketMetadata, string, layers.LinkType) error {
	f.mu.Lock()
	f.legacy++
	f.mu.Unlock()
	return f.err
}
func (f *ownedEmailForwarder) ForwardEmailPacket(info capture.PacketInfo, m *data.PacketMetadata) error {
	f.mu.Lock()
	f.packets = append(f.packets, info)
	f.metadata = append(f.metadata, m)
	f.mu.Unlock()
	if f.entered != nil {
		close(f.entered)
		<-f.release
	}
	return f.err
}
func handlerOwnedPacket(t *testing.T) capture.PacketInfo {
	t.Helper()
	scope, err := observationscope.New(observationscope.Facts{NodeID: "node", CaptureEpoch: "epoch", InterfaceName: "vlan7"})
	require.NoError(t, err)
	packet := gopacket.NewPacket([]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0x08, 0}, layers.LinkTypeEthernet, gopacket.Default)
	packet.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: time.Unix(10, 0), CaptureLength: 14, Length: 90, InterfaceIndex: 7}
	return capture.PacketInfo{Packet: packet, Interface: "vlan7", LinkType: layers.LinkTypeEthernet, ObservationScope: scope, SourcePath: "fixture.pcapng", SourceIndex: 2, SourceSequence: 11, SourceInterfaceID: 4, Provenance: &offline.PacketProvenance{SourcePath: "fixture.pcapng", LogicalSequence: 11}}
}
func handlerOwnedStore(t *testing.T, cfg MailBufferConfig) (*MailBufferStore, *MailBufferSession) {
	t.Helper()
	store, err := NewMailBufferStore(cfg)
	require.NoError(t, err)
	t.Cleanup(store.Close)
	session := store.Open(MailSessionKey{Flow: "tuple"}, time.Unix(10, 0))
	require.NotNil(t, session)
	return store, session
}
func completeOwnedMail() *types.EmailMetadata {
	return &types.EmailMetadata{Protocol: "SMTP", Command: "DATA_COMPLETE", MailFrom: "fresh@example.test", RcptTo: []string{"one@example.test"}, Subject: "fresh", MessageID: "message", BodyPreview: "content", BodySize: 7, ContentType: "text/plain"}
}

func TestEmailHunterBoundSnapshotForwardsOriginalProvenance(t *testing.T) {
	store, session := handlerOwnedStore(t, MailBufferConfig{})
	f := &ownedEmailForwarder{}
	h := newEmailHunterHandlerWithStore(f, nil, store)
	require.NotNil(t, h)
	require.True(t, store.Buffer(session, handlerOwnedPacket(t), time.Unix(10, 0)))
	bound := h.ForSession(session)
	bound.HandleSMTPLine("", &types.EmailMetadata{Command: "MAIL", MailFrom: "stale@example.test"}, "display", gopacket.Flow{})
	bound.HandleSMTPLine("", &types.EmailMetadata{Command: "RCPT", RcptTo: []string{"duplicate@example.test"}}, "display", gopacket.Flow{})
	bound.HandleSMTPLine("", completeOwnedMail(), "display", gopacket.Flow{})
	require.Len(t, f.packets, 1)
	require.Zero(t, f.legacy)
	original := handlerOwnedPacket(t)
	got := f.packets[0]
	require.Equal(t, original.Packet.Data(), got.Packet.Data())
	require.Equal(t, original.Packet.Metadata().CaptureInfo, got.Packet.Metadata().CaptureInfo)
	require.Equal(t, original.Interface, got.Interface)
	require.Equal(t, original.LinkType, got.LinkType)
	require.Equal(t, original.ObservationScope, got.ObservationScope)
	require.Equal(t, original.SourcePath, got.SourcePath)
	require.Equal(t, original.SourceIndex, got.SourceIndex)
	require.Equal(t, original.SourceSequence, got.SourceSequence)
	require.Equal(t, original.SourceInterfaceID, got.SourceInterfaceID)
	require.Equal(t, original.Provenance, got.Provenance)
	require.Equal(t, "fresh@example.test", f.metadata[0].Email.MailFrom)
	require.Equal(t, []string{"one@example.test"}, f.metadata[0].Email.RcptTo)
	require.Zero(t, store.Stats().TotalPackets)
	require.Zero(t, store.Stats().InFlightContentBytes)
}

func TestEmailHunterBlockedLeaseKeepsReservationsAfterOwnerClose(t *testing.T) {
	store, session := handlerOwnedStore(t, MailBufferConfig{})
	f := &ownedEmailForwarder{entered: make(chan struct{}), release: make(chan struct{})}
	h := newEmailHunterHandlerWithStore(f, nil, store)
	require.NotNil(t, h)
	require.True(t, store.Buffer(session, handlerOwnedPacket(t), time.Unix(10, 0)))
	done := make(chan struct{})
	var release sync.Once
	unblock := func() { release.Do(func() { close(f.release) }) }
	defer unblock()
	go func() {
		defer close(done)
		h.ForSession(session).HandleSMTPLine("", completeOwnedMail(), "", gopacket.Flow{})
	}()
	select {
	case <-f.entered:
	case <-time.After(time.Second):
		t.Fatal("forwarder did not enter")
	}
	before := store.Stats()
	require.Equal(t, 1, before.InFlightPackets)
	require.Positive(t, before.InFlightBytes)
	require.Positive(t, before.InFlightContentBytes)
	store.End(session)
	store.Expire(time.Unix(1000, 0))
	h.Close()
	after := store.Stats()
	require.Equal(t, before.InFlightPackets, after.InFlightPackets)
	require.Equal(t, before.RetainedBytes, after.RetainedBytes)
	require.Equal(t, before.InFlightContentBytes, after.InFlightContentBytes)
	unblock()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("forwarder did not return")
	}
	require.Zero(t, store.Stats().TotalPackets)
	require.Zero(t, store.Stats().RetainedBytes)
	require.Zero(t, store.Stats().InFlightContentBytes)
}

func TestEmailHunterRetiredCallbackAndLegacyIDCannotDrainReplacement(t *testing.T) {
	store, old := handlerOwnedStore(t, MailBufferConfig{})
	f := &ownedEmailForwarder{}
	h := newEmailHunterHandlerWithStore(f, nil, store)
	require.NotNil(t, h)
	require.True(t, store.Buffer(old, handlerOwnedPacket(t), time.Unix(10, 0)))
	stale := h.ForSession(old)
	store.End(old)
	replacement := store.Open(old.Key(), time.Unix(11, 0))
	require.NotNil(t, replacement)
	require.NotEqual(t, old.ID(), replacement.ID())
	require.True(t, store.Buffer(replacement, handlerOwnedPacket(t), time.Unix(11, 0)))
	stale.HandleSMTPLine("", completeOwnedMail(), "same-display", gopacket.Flow{})
	h.HandleSMTPLine("", completeOwnedMail(), "same-display", gopacket.Flow{})
	require.Empty(t, f.packets)
	require.Equal(t, 1, store.Stats().TotalPackets)
	h.ForSession(replacement).HandleSMTPLine("", completeOwnedMail(), "same-display", gopacket.Flow{})
	require.Len(t, f.packets, 1)
}

func TestEmailHunterRejectsUnrepresentableAndOversizedMetadata(t *testing.T) {
	for _, kind := range []string{"negative", "int32", "strings", "recipients"} {
		t.Run(kind, func(t *testing.T) {
			store, session := handlerOwnedStore(t, MailBufferConfig{MaxContentBytes: 128 + mailQueueBytes(t, 1)})
			losses := uint64(0)
			store.SetLossHandler(func(reason string, n uint64) { require.Equal(t, "metadata_limit", reason); losses += n })
			m := completeOwnedMail()
			switch kind {
			case "negative":
				m.BodySize = -1
			case "int32":
				if int64(int(^uint(0)>>1)) <= math.MaxInt32 {
					t.Skip("int cannot exceed protobuf bound")
				}
				n := int64(math.MaxInt32) + 1
				m.BodySize = int(n)
			case "strings":
				m.Subject = strings.Repeat("s", 128)
			case "recipients":
				m.RcptTo = []string{strings.Repeat("r", 80), strings.Repeat("r", 80)}
			}
			f := &ownedEmailForwarder{}
			h := newEmailHunterHandlerWithStore(f, nil, store)
			require.NotNil(t, h)
			require.True(t, store.Buffer(session, handlerOwnedPacket(t), time.Unix(10, 0)))
			h.ForSession(session).HandleSMTPLine("", m, "", gopacket.Flow{})
			require.Empty(t, f.packets)
			require.EqualValues(t, 1, losses)
			require.Zero(t, store.Stats().TotalPackets)
		})
	}
}

func TestEmailHunterIntentionalDiscardAndResetAreNotCaptureLoss(t *testing.T) {
	for _, command := range []string{"DATA_COMPLETE", "RSET", "QUIT"} {
		t.Run(command, func(t *testing.T) {
			store, session := handlerOwnedStore(t, MailBufferConfig{})
			losses := uint64(0)
			store.SetLossHandler(func(_ string, n uint64) { losses += n })
			f := &ownedEmailForwarder{}
			filter := NewContentFilter(ContentFilterConfig{SubjectPatterns: []string{"never"}})
			h := newEmailHunterHandlerWithStore(f, filter, store)
			require.NotNil(t, h)
			require.True(t, store.Buffer(session, handlerOwnedPacket(t), time.Unix(10, 0)))
			m := completeOwnedMail()
			m.Command = command
			h.ForSession(session).HandleSMTPLine("", m, "", gopacket.Flow{})
			require.Empty(t, f.packets)
			require.Zero(t, store.Stats().TotalPackets)
			require.Zero(t, losses)
		})
	}
}

func TestEmailHunterFilterReplacementAndForwardErrors(t *testing.T) {
	store, session := handlerOwnedStore(t, MailBufferConfig{})
	f := &ownedEmailForwarder{err: errors.New("transport rejected")}
	h := newEmailHunterHandlerWithStore(f, nil, store)
	require.NotNil(t, h)
	require.True(t, store.Buffer(session, handlerOwnedPacket(t), time.Unix(10, 0)))
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 100; i++ {
			h.UpdateContentFilter(NewContentFilter(ContentFilterConfig{}))
		}
	}()
	h.ForSession(session).HandleSMTPLine("", completeOwnedMail(), "", gopacket.Flow{})
	<-done
	// A concurrent replacement may retire the captured local lifetime before
	// handoff. Every attempted transport call is still counted exactly once.
	require.EqualValues(t, len(f.packets), h.ForwardErrorCount())
	prior := h.ForwardErrorCount()
	require.True(t, store.Buffer(session, handlerOwnedPacket(t), time.Unix(10, 0)))
	h.ForSession(session).HandleSMTPLine("", completeOwnedMail(), "", gopacket.Flow{})
	require.Equal(t, prior+1, h.ForwardErrorCount())
	require.Zero(t, store.Stats().TotalPackets)
}
