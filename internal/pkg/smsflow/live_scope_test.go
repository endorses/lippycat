package smsflow

import (
	"testing"

	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
)

func liveSMS(t *testing.T, r pipeline.SIPResult, facts observationscope.Facts, prefix observationscope.Scope) pipeline.SIPResult {
	t.Helper()
	scope, err := observationscope.New(facts)
	require.NoError(t, err)
	r.Packet.Source = pipeline.SourceProvenance{Kind: pipeline.SourceLiveCapture, ObservationScope: scope, NativeEncapsulationScope: prefix}
	return r
}
func TestLiveSMSCannotBorrowPhysicalEpochOrEncapsulationParts(t *testing.T) {
	empty, err := observationscope.New(observationscope.Facts{EncapsulationKnown: true})
	require.NoError(t, err)
	vlan, err := observationscope.NewVLANLayer(0x8100, 7)
	require.NoError(t, err)
	tagged, err := observationscope.New(observationscope.Facts{EncapsulationKnown: true, Layers: []observationscope.Layer{vlan}})
	require.NoError(t, err)
	for _, changed := range []string{"session", "epoch", "interface", "actual VLAN", "unknown supplied encapsulation"} {
		t.Run(changed, func(t *testing.T) {
			c := newController(t, Config{Keywords: []string{"hello"}})
			rec := &recorder{}
			a := observationscope.Facts{NodeID: "node", ProducerSessionID: "session", CaptureEpoch: "epoch", InterfaceName: "eth0", EncapsulationKnown: true}
			b := a
			bp := empty
			switch changed {
			case "session":
				b.ProducerSessionID = "other"
			case "epoch":
				b.CaptureEpoch = "other"
			case "interface":
				b.InterfaceName = "eth1"
			case "actual VLAN":
				bp = tagged
			case "unknown supplied encapsulation":
				b.EncapsulationKnown = false
			}
			first := liveSMS(t, request("same", 1, partMessage(1, "hel")), a, empty)
			sibling := liveSMS(t, request("same", 2, partMessage(2, "lo")), b, bp)
			require.NotEqual(t, Scope(first), Scope(sibling))
			process(t, c, rec.entry("first", first))
			process(t, c, rec.entry("sibling", sibling))
			expectLabels(t, rec)
			process(t, c, rec.entry("same owner", liveSMS(t, request("same", 3, partMessage(2, "lo")), a, empty)))
			expectLabels(t, rec, "first", "same owner")
			c.Close()
			require.Zero(t, c.Stats().PendingMessages)
			require.Zero(t, c.Stats().PendingBytes)
		})
	}
}
func TestLiveSMSPreservesExplicitMirrorDomainSharing(t *testing.T) {
	c := newController(t, Config{Keywords: []string{"hello"}})
	rec := &recorder{}
	prefix, err := observationscope.New(observationscope.Facts{EncapsulationKnown: true})
	require.NoError(t, err)
	facts := observationscope.Facts{CaptureEpoch: "activation", InterfaceName: "eth0", InterfaceIndexKnown: true, ObservationDomainKnown: true}
	first := liveSMS(t, request("a", 1, partMessage(1, "hel")), facts, prefix)
	facts.InterfaceName = "eth1"
	facts.InterfaceIndex = 7
	last := liveSMS(t, request("b", 2, partMessage(2, "lo")), facts, prefix)
	require.Equal(t, Scope(first), Scope(last))
	process(t, c, rec.entry("first", first))
	process(t, c, rec.entry("mirror", last))
	expectLabels(t, rec, "first", "mirror")
	require.Zero(t, c.Stats().PendingMessages)
	require.Zero(t, c.Stats().PendingBytes)
}
