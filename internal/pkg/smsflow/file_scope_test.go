package smsflow

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/stretchr/testify/require"
)

func fileSMS(t *testing.T, r pipeline.SIPResult, facts observationscope.Facts) pipeline.SIPResult {
	t.Helper()
	scope, err := observationscope.New(facts)
	require.NoError(t, err)
	r.Packet.Source.Kind = pipeline.SourcePCAPReplay
	r.Packet.Source.InputFile = facts.InputFile
	r.Packet.Source.ObservationScope = scope
	r.Packet.Source.ObservationDomain, r.Packet.Source.ObservationDomainKnown = facts.ObservationDomain, facts.ObservationDomainKnown
	return r
}

func smsFileFacts() observationscope.Facts {
	return observationscope.Facts{NodeID: "hunter", ProducerSessionID: "session", CaptureEpoch: "capture", InputFile: "same.pcapng", FileArgumentIndexKnown: true, FileSectionIDKnown: true, FileInterfaceIDKnown: true, ObservationDomain: 5, ObservationDomainKnown: true}
}

func TestFileSMSMultipartCannotBorrowAnotherPhysicalContextsParts(t *testing.T) {
	for name, mutate := range map[string]func(*observationscope.Facts){
		"path":              func(f *observationscope.Facts) { f.InputFile = "other.pcapng" },
		"argument":          func(f *observationscope.Facts) { f.FileArgumentIndex++ },
		"section":           func(f *observationscope.Facts) { f.FileSectionID++ },
		"interface":         func(f *observationscope.Facts) { f.FileInterfaceID++ },
		"unknown argument":  func(f *observationscope.Facts) { f.FileArgumentIndexKnown = false },
		"unknown section":   func(f *observationscope.Facts) { f.FileSectionIDKnown = false },
		"unknown interface": func(f *observationscope.Facts) { f.FileInterfaceIDKnown = false },
	} {
		t.Run(name, func(t *testing.T) {
			c := newController(t, Config{Keywords: []string{"hello"}})
			rec := &recorder{}
			a, b := smsFileFacts(), smsFileFacts()
			mutate(&b)
			firstA := fileSMS(t, request("a", 1, partMessage(1, "hel")), a)
			lastB := fileSMS(t, request("b", 2, partMessage(2, "lo")), b)
			process(t, c, rec.entry("first A", firstA))
			process(t, c, rec.entry("last B", lastB))
			expectLabels(t, rec)
			process(t, c, rec.entry("first B", fileSMS(t, request("c", 3, partMessage(1, "hel")), b)))
			expectLabels(t, rec, "last B", "first B")
			process(t, c, rec.entry("last A", fileSMS(t, request("d", 4, partMessage(2, "lo")), a)))
			expectLabels(t, rec, "last B", "first B", "first A", "last A")
			require.Zero(t, c.Stats().PendingMessages)
			require.Zero(t, c.Stats().PendingBytes)
		})
	}
}

func TestFileSMSResponseCannotInheritOtherFileTransaction(t *testing.T) {
	c := newController(t, Config{Keywords: []string{"hello"}})
	rec := &recorder{}
	facts := smsFileFacts()
	a := fileSMS(t, request("same-call", 1, textMessage("hello")), facts)
	process(t, c, rec.entry("request A", a))
	b := fileSMS(t, request("same-call", 1, textMessage("hello")), facts)
	facts.FileArgumentIndex++
	b = fileSMS(t, b, facts)
	process(t, c, rec.entry("response B", response(b, 200)))
	expectLabels(t, rec, "request A")
	process(t, c, rec.entry("response A", response(a, 200)))
	expectLabels(t, rec, "request A", "response A")
}

func TestFileSMSLogicalAssociationIgnoresPacketLabelsAndLayers(t *testing.T) {
	c := newController(t, Config{Keywords: []string{"hello"}})
	rec := &recorder{}
	facts := smsFileFacts()
	a := fileSMS(t, request("a", 1, partMessage(1, "hel")), facts)
	facts.InterfaceName, facts.InterfaceIndex, facts.InterfaceIndexKnown = "different-label", 9, true
	facts.IPVersion = observationscope.IPv6
	vlan, err := observationscope.NewVLANLayer(0x8100, 17)
	require.NoError(t, err)
	facts.EncapsulationKnown, facts.Layers = true, []observationscope.Layer{vlan}
	b := fileSMS(t, request("b", 2, partMessage(2, "lo")), facts)
	a.Packet.Source.InterfaceName = "first-label"
	b.Packet.Source.InterfaceName = "second-label"
	require.Equal(t, Scope(a), Scope(b))
	process(t, c, rec.entry("first", a))
	process(t, c, rec.entry("last", b))
	expectLabels(t, rec, "first", "last")
}

func TestFileSMSConfiguredDomainsCannotShareMultipartSelection(t *testing.T) {
	c := newController(t, Config{Keywords: []string{"hello"}})
	rec := &recorder{}
	facts := smsFileFacts()
	a := fileSMS(t, request("a", 1, partMessage(1, "hel")), facts)
	b := fileSMS(t, request("b", 2, partMessage(2, "lo")), facts)
	a.Packet.Source.NativeCallDomainKnown = true
	b.Packet.Source.NativeCallDomainKnown, b.Packet.Source.NativeCallDomain = true, 1
	require.Equal(t, a.Packet.Source.ObservationScope, b.Packet.Source.ObservationScope)
	require.NotEqual(t, Scope(a), Scope(b))
	process(t, c, rec.entry("first domain zero", a))
	process(t, c, rec.entry("last domain one", b))
	expectLabels(t, rec)
	lastZero := fileSMS(t, request("c", 3, partMessage(2, "lo")), facts)
	lastZero.Packet.Source.NativeCallDomainKnown = true
	process(t, c, rec.entry("last domain zero", lastZero))
	expectLabels(t, rec, "first domain zero", "last domain zero")
}

func TestDetachedFileSMSReleasesOriginalsOnCompletingDrain(t *testing.T) {
	for _, cancelRelease := range []bool{false, true} {
		t.Run(map[bool]string{false: "resumed", true: "canceled"}[cancelRelease], func(t *testing.T) {
			owner := sipretention.New(1<<20, 1<<20)
			c := boundController(t, Config{Keywords: []string{"hello"}}, owner)
			facts := smsFileFacts()
			original := func(id string, ordinal uint64, part byte, content string) pipeline.SIPResult {
				r := fileSMS(t, request(id, uint64(part), partMessage(part, content)), facts)
				r.Packet.Source.LogicalSequence = ordinal
				r.Packet.Source.PacketProvenance = &offline.PacketProvenance{SourcePath: facts.InputFile, SourceIndex: facts.FileArgumentIndex, LogicalSequence: ordinal}
				return r
			}
			first, last := original("first", 0, 1, "hel"), original("last", 1, 2, "lo")
			first.Timestamp = last.Timestamp.Add(time.Second)
			prior, cancelPrior := context.WithCancel(t.Context())
			defer cancelPrior()
			current, cancelCurrent := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancelCurrent()
			type delivered struct {
				ctx            context.Context
				id, assembled  string
				retentionBytes uint64
			}
			received := make(chan delivered, 2)
			discarded := make(chan string, 2)
			resume := make(chan struct{})
			entry := func(r pipeline.SIPResult) Entry {
				return Entry{Result: r, Discard: func() { discarded <- r.CallID }, DeliverContext: func(ctx context.Context, got pipeline.SIPResult) error {
					received <- delivered{ctx: ctx, id: got.CallID, assembled: got.SMS.Assembly.Text, retentionBytes: owner.Snapshot().PayloadBytes}
					if got.CallID == "first" {
						select {
						case <-resume:
						case <-ctx.Done():
							return ctx.Err()
						}
					}
					return nil
				}}
			}
			forwarded, err := c.ProcessDetached(prior, entry(first))
			require.NoError(t, err)
			require.False(t, forwarded)
			cancelPrior()
			require.Equal(t, 1, c.Stats().PendingMessages)
			finished := make(chan error, 1)
			go func() { _, err := c.ProcessDetached(current, entry(last)); finished <- err }()
			select {
			case got := <-received:
				require.Equal(t, "first", got.id)
				require.Equal(t, "hello", got.assembled)
				require.Same(t, current, got.ctx)
				require.Positive(t, got.retentionBytes)
			case <-current.Done():
				t.Fatal("multipart release did not start")
			}
			stats := make(chan Stats, 1)
			go func() { stats <- c.Stats() }()
			select {
			case snapshot := <-stats:
				require.Zero(t, snapshot.PendingMessages)
			case <-current.Done():
				t.Fatal("multipart publication held the assembly mutex")
			}
			if cancelRelease {
				cancelCurrent()
				require.ErrorIs(t, <-finished, context.Canceled)
				require.Equal(t, "last", <-discarded)
				require.Empty(t, discarded)
				require.Empty(t, received)
			} else {
				close(resume)
				require.NoError(t, <-finished)
				got := <-received
				require.Equal(t, "last", got.id)
				require.Equal(t, "hello", got.assembled)
				require.Same(t, current, got.ctx)
				require.Empty(t, discarded)
			}
			c.Close()
			require.Zero(t, owner.Snapshot().PayloadBytes)
			require.Zero(t, owner.Snapshot().MetadataBytes)
		})
	}
}
