package smsflow

import (
	"testing"

	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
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
