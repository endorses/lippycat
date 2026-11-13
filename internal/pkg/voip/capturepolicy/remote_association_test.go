package capturepolicy

import (
	"testing"

	"github.com/endorses/lippycat/internal/pkg/callregistry"
	"github.com/stretchr/testify/require"
)

func TestRemoteAssociationPreservesExactDialogIdentity(t *testing.T) {
	original := RemoteCallAssociation{CallID: "call", FromTag: "from", ToTag: "to", Lifetime: callregistry.Lifetime{Session: 1, Generation: 2}, SelectionRevision: 3, CapturePolicyRevision: 4, ProcessorID: "processor", ControlGeneration: 5, InheritedFilterIDs: []string{"selected"}, CaptureSelectionProof: []byte{1, 2}}
	clone := original.Clone()
	require.Equal(t, original, clone)
	require.True(t, original.SameSelection(clone))
	clone.InheritedFilterIDs[0] = "changed"
	require.Equal(t, "selected", original.InheritedFilterIDs[0])
	clone.CaptureSelectionProof[0] = 3
	require.Equal(t, byte(1), original.CaptureSelectionProof[0])
	for _, change := range []func(*RemoteCallAssociation){
		func(a *RemoteCallAssociation) { a.FromTag = "refreshed" },
		func(a *RemoteCallAssociation) { a.ToTag = "refreshed" },
		func(a *RemoteCallAssociation) { a.FromTag, a.ToTag = a.ToTag, a.FromTag },
		func(a *RemoteCallAssociation) { a.Lifetime.Generation++ },
		func(a *RemoteCallAssociation) { a.ControlGeneration++ },
		func(a *RemoteCallAssociation) { a.SelectionRevision++ },
	} {
		changed := original.Clone()
		change(&changed)
		require.False(t, original.SameSelection(changed))
	}
}
