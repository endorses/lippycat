package radius

import (
	"encoding/json"
	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"testing"
	"time"
)

func TestExplicitAssociationNamespaceInvalidStaysDirectOnly(t *testing.T) {
	p, err := NewCaptureProcessor(CaptureScope{OriginNodeID: "node"})
	require.NoError(t, err)
	defer p.Close()
	raw := testIPPacket(false, 1812)
	invalid := NewAssociationNamespace(observationscope.Scope{}, observationscope.Scope{})
	o := p.ProcessDomain(clockdomain.Live, captureTestPacket(raw, time.Time{}), layers.LinkTypeRaw, "eth0", nil, invalid)
	require.NotNil(t, o)
	require.Equal(t, AssociationMissing, o.Association.Status)
	_, stats := p.Stats()
	require.Zero(t, stats.Candidates)
	require.Zero(t, stats.RetainedBytes)
	encoded, err := json.Marshal(o)
	require.NoError(t, err)
	require.NotContains(t, string(encoded), "associationNamespace")
}

func TestAssociationNamespaceKnownZeroAndPrivateFixedOwnership(t *testing.T) {
	facts := observationscope.Facts{NodeID: "node", InterfaceName: "eth0"}
	scope, err := observationscope.New(facts)
	require.NoError(t, err)
	prefix, err := observationscope.New(observationscope.Facts{EncapsulationKnown: true})
	require.NoError(t, err)
	first := NewAssociationNamespace(scope, prefix)
	require.True(t, first.known)
	facts.InterfaceIndexKnown = true
	scope, err = observationscope.New(facts)
	require.NoError(t, err)
	zero := NewAssociationNamespace(scope, prefix)
	require.True(t, zero.known)
	require.NotEqual(t, first, zero)
	for _, kind := range []string{"argument", "section", "interface", "domain"} {
		facts := observationscope.Facts{NodeID: "node", InterfaceName: "eth0"}
		switch kind {
		case "argument":
			facts.FileArgumentIndexKnown = true
		case "section":
			facts.FileSectionIDKnown = true
		case "interface":
			facts.FileInterfaceIDKnown = true
		case "domain":
			facts.ObservationDomainKnown = true
		}
		knownZero, err := observationscope.New(facts)
		require.NoError(t, err)
		require.NotEqual(t, first, NewAssociationNamespace(knownZero, prefix), kind)
	}
	require.NotEqual(t, first, AssociationNamespace{})
	require.EqualValues(t, 34, first.retainedBytes())
	hidden, err := observationscope.New(observationscope.Facts{NodeID: "hidden", EncapsulationKnown: true})
	require.NoError(t, err)
	require.False(t, NewAssociationNamespace(scope, hidden).known)
}
