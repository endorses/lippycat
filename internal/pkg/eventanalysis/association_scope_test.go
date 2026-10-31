package eventanalysis

import (
	"context"
	"crypto/sha256"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/stretchr/testify/require"
)

func TestAssociationScopePreservesEveryBoundary(t *testing.T) {
	r := &Runtime{cfg: Config{AnalysisEpoch: "analysis"}, generation: 1}
	src := Source{CaptureEpoch: "capture"}
	env := events.Envelope{NodeID: "node", Provenance: events.SourceProvenance{CaptureSource: "pcap", InterfaceName: "fixture0", InterfaceIndex: 1, InputFile: "fixture.pcap"}}
	previous := r.associationScope(src, env)
	for _, change := range []func(){
		func() { env.NodeID = "node/quoted\"" }, func() { r.cfg.AnalysisEpoch = "next" }, func() { src.CaptureEpoch = "next" }, func() { r.generation++ }, func() { env.Provenance.CaptureSource = "live" }, func() { env.Provenance.InterfaceName = "fixture1" }, func() { env.Provenance.InterfaceIndex++ }, func() { env.Provenance.InputFile = "other.pcap" },
	} {
		change()
		got := r.associationScope(src, env)
		require.True(t, strings.HasPrefix(got, "event-association-v2:"))
		require.Equal(t, sha256.Sum256([]byte(got)), r.associationDigest)
		require.NotEqual(t, previous, got)
		require.Equal(t, got, r.associationScope(src, env))
		previous = got
	}
}

func TestCachedScopeAllowsInventoryReemission(t *testing.T) {
	for _, mode := range []string{"eviction", "expiry"} {
		t.Run(mode, func(t *testing.T) {
			r, d, s := inventoryRuntime(t)
			if mode == "eviction" {
				r.cfg.Policy.Inventory.MaxEntries = 2
				r.cfg.Policy.Inventory.MaxEntriesPerScope = 2
			} else {
				r.cfg.Policy.Inventory.Retention = time.Second
			}
			require.NoError(t, r.Reset())
			source := Source{NodeID: "node", CaptureSource: "fixture", CaptureEpoch: "same"}
			at := time.Unix(1000, 0)
			observe := func(src, dst string, sp, dp uint16, ts time.Time) {
				p, err := eventfixture.NetworkDatagram(src, dst, sp, dp, []byte{1, 2, 3}, ts)
				require.NoError(t, err)
				require.NoError(t, r.ObservePacket(source, p))
			}
			observe("192.0.2.10", "192.0.2.20", 41000, 41001, at)
			observe("192.0.2.20", "192.0.2.10", 41001, 41000, at)
			if mode == "eviction" {
				observe("192.0.2.30", "192.0.2.40", 42000, 42001, at)
				observe("192.0.2.40", "192.0.2.30", 42001, 42000, at)
			} else {
				at = at.Add(2 * time.Second)
			}
			// Existing bidirectional flow proof must be offered to the tracker again.
			observe("192.0.2.10", "192.0.2.20", 41000, 41001, at)
			r.Close()
			require.NoError(t, d.Close(context.Background()))
			want := 4
			if mode == "eviction" {
				want = 6
			}
			require.Len(t, inventoryEvents(s), want)
			require.LessOrEqual(t, r.Stats().Inventory.Entries, 2)
		})
	}
}

func associationObservationScope(t *testing.T, facts observationscope.Facts) observationscope.Scope {
	t.Helper()
	scope, err := observationscope.New(facts)
	require.NoError(t, err)
	return scope
}

func associationScopeVariants(t *testing.T) (observationscope.Scope, map[string]observationscope.Scope) {
	t.Helper()
	vlan, err := observationscope.NewVLANLayer(0x8100, 100)
	require.NoError(t, err)
	otherVLAN, err := observationscope.NewVLANLayer(0x8100, 101)
	require.NoError(t, err)
	tunnel, err := observationscope.NewVXLANLayer(netip.MustParseAddrPort("192.0.2.1:40000"), netip.MustParseAddrPort("192.0.2.2:4789"), 77)
	require.NoError(t, err)
	otherTunnel, err := observationscope.NewVXLANLayer(netip.MustParseAddrPort("192.0.2.1:40000"), netip.MustParseAddrPort("192.0.2.2:4789"), 78)
	require.NoError(t, err)
	esp, err := observationscope.NewESPLayer(netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"), 1234)
	require.NoError(t, err)
	facts := observationscope.Facts{NodeID: "supplied-node", ProducerSessionID: "supplied-session", CaptureEpoch: "supplied-epoch", InterfaceName: "capture-a", InterfaceIndex: 7, InterfaceIndexKnown: true, InputFile: "capture.pcapng", FileArgumentIndexKnown: true, FileSectionIDKnown: true, FileInterfaceIDKnown: true, IPVersion: 4, EncapsulationKnown: true, Layers: []observationscope.Layer{vlan, tunnel, esp}}
	variants := map[string]func(*observationscope.Facts){
		"node":                      func(f *observationscope.Facts) { f.NodeID = "other-node" },
		"producer session":          func(f *observationscope.Facts) { f.ProducerSessionID = "other-session" },
		"capture epoch":             func(f *observationscope.Facts) { f.CaptureEpoch = "other-epoch" },
		"physical interface":        func(f *observationscope.Facts) { f.InterfaceName = "capture-b" },
		"physical index":            func(f *observationscope.Facts) { f.InterfaceIndex++ },
		"input path":                func(f *observationscope.Facts) { f.InputFile = "other.pcapng" },
		"file argument":             func(f *observationscope.Facts) { f.FileArgumentIndex++ },
		"file section":              func(f *observationscope.Facts) { f.FileSectionID++ },
		"file interface":            func(f *observationscope.Facts) { f.FileInterfaceID++ },
		"known file argument zero":  func(f *observationscope.Facts) { f.FileArgumentIndexKnown = false },
		"known file section zero":   func(f *observationscope.Facts) { f.FileSectionIDKnown = false },
		"known file interface zero": func(f *observationscope.Facts) { f.FileInterfaceIDKnown = false },
		"known domain zero":         func(f *observationscope.Facts) { f.ObservationDomainKnown = true },
		"ip family":                 func(f *observationscope.Facts) { f.IPVersion = 6 },
		"vlan":                      func(f *observationscope.Facts) { f.Layers[0] = otherVLAN },
		"tunnel":                    func(f *observationscope.Facts) { f.Layers[1] = otherTunnel },
		"ordered encapsulation":     func(f *observationscope.Facts) { f.Layers[0], f.Layers[1] = f.Layers[1], f.Layers[0] },
		"known empty encapsulation": func(f *observationscope.Facts) { f.Layers = nil },
		"unknown encapsulation":     func(f *observationscope.Facts) { f.Layers = nil; f.EncapsulationKnown = false },
	}
	base := associationObservationScope(t, facts)
	result := make(map[string]observationscope.Scope, len(variants))
	for name, change := range variants {
		next := base.Facts()
		change(&next)
		result[name] = associationObservationScope(t, next)
	}
	return base, result
}

func TestAssociationScopePreservesSuppliedFactsWithoutPublishingPrivateKeys(t *testing.T) {
	base, variants := associationScopeVariants(t)
	r := &Runtime{cfg: Config{AnalysisEpoch: "analysis"}, generation: 1}
	source := Source{NodeID: "node", CaptureSource: "logical-capture", ObservationScope: base}
	env := events.Envelope{NodeID: "node", Provenance: events.SourceProvenance{ObservationScope: base}}
	first := r.associationScope(source, env)
	require.NotContains(t, first, base.LocalKey())
	require.NotContains(t, first, "supplied-epoch")
	seen := map[string]bool{first: true}
	for name, scope := range variants {
		t.Run(name, func(t *testing.T) {
			current := source
			current.ObservationScope = scope
			value := r.associationScope(current, env)
			require.NotEqual(t, first, value)
			require.False(t, seen[value])
			seen[value] = true
			require.Equal(t, value, r.associationScope(current, env))
			require.Equal(t, sha256.Sum256([]byte(value)), r.associationDigest)
		})
	}
	// Packet-only adapters can supply the same immutable scope on the envelope.
	source.ObservationScope = observationscope.Scope{}
	require.Equal(t, first, r.associationScope(source, env))
}

func TestAssociationScopeSharesOnlyExplicitMirrorDomains(t *testing.T) {
	r := &Runtime{cfg: Config{AnalysisEpoch: "analysis"}, generation: 1}
	facts := observationscope.Facts{NodeID: "node", CaptureEpoch: "capture", ObservationDomainKnown: true, InterfaceName: "mirror-a", InterfaceIndex: 1, InterfaceIndexKnown: true}
	first := Source{NodeID: "node", CaptureSource: "logical-capture", ObservationScope: associationObservationScope(t, facts)}
	facts.InterfaceName = "mirror-b"
	facts.InterfaceIndex = 2
	mirror := first
	mirror.ObservationScope = associationObservationScope(t, facts)
	env := events.Envelope{NodeID: "node"}
	require.Equal(t, r.associationScope(first, env), r.associationScope(mirror, env))
	first.CaptureSource, first.InterfaceName = "mirror-a", "mirror-a"
	mirror.CaptureSource, mirror.InterfaceName = "mirror-b", "mirror-b"
	require.Equal(t, r.associationScope(first, env), r.associationScope(mirror, env), "physical capture aliases follow the same explicit-domain projection")
	first.CaptureSource, first.InterfaceName = "logical-capture", ""
	mirror.CaptureSource, mirror.InterfaceName = "logical-capture", ""
	facts.ObservationDomainKnown = false
	unknown := first
	unknown.ObservationScope = associationObservationScope(t, facts)
	require.NotEqual(t, r.associationScope(first, env), r.associationScope(unknown, env))
	facts.ObservationDomainKnown = true
	facts.ObservationDomain = 1
	otherDomain := first
	otherDomain.ObservationScope = associationObservationScope(t, facts)
	require.NotEqual(t, r.associationScope(first, env), r.associationScope(otherDomain, env))
}

func TestAssociationScopeDistinguishesUnavailableAndKnownZeroFacts(t *testing.T) {
	r := &Runtime{cfg: Config{AnalysisEpoch: "analysis"}, generation: 1}
	env := events.Envelope{NodeID: "node"}
	source := Source{NodeID: "node", CaptureSource: "capture"}
	empty := r.associationScope(source, env)
	for _, facts := range []observationscope.Facts{
		{InterfaceIndexKnown: true},
		{FileArgumentIndexKnown: true},
		{FileSectionIDKnown: true},
		{FileInterfaceIDKnown: true},
		{ObservationDomainKnown: true},
		{EncapsulationKnown: true},
	} {
		source.ObservationScope = associationObservationScope(t, facts)
		require.NotEqual(t, empty, r.associationScope(source, env))
	}
}
