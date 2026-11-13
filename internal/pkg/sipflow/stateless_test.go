package sipflow

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/stretchr/testify/require"
)

type statelessRegistry struct{ completed int }

func (*statelessRegistry) Observe(pipeline.SIPResult) (RegistryObservation, error) {
	return RegistryObservation{Stateless: true, Attachment: "direct"}, nil
}
func (r *statelessRegistry) Complete(string, time.Time) ([]pipeline.CallLifecycleObservation, error) {
	r.completed++
	return nil, nil
}
func TestStatelessNativeObservationCannotBorrowStickyPermissionOrNotifyOwnership(t *testing.T) {
	for _, direct := range []bool{false, true} {
		t.Run(map[bool]string{false: "inherited_denied", true: "direct_export"}[direct], func(t *testing.T) {
			store := newMemorySelections()
			store.MarkSelected("shared")
			registry := &statelessRegistry{}
			observer := &metadataObserver{}
			flow := newStarted(t, Config{DeferSelectionUntilRegistry: true, Registry: registry, SelectionStore: store, MetadataObserver: observer})
			got := flow.Analyze(Message{Payload: sipMessage("BYE sip:b@example.test SIP/2.0", "shared", "CSeq: 2 BYE\r\n"), FilterConfigured: true, DirectMatch: direct})
			defer got.Discard()
			if direct {
				require.Equal(t, pipeline.OutcomeAccepted, got.Stage.Outcome)
				require.Equal(t, "direct", got.Attachment)
			} else {
				require.Equal(t, pipeline.OutcomeFiltered, got.Stage.Outcome)
			}
			require.False(t, got.Terminal)
			require.Zero(t, observer.validated)
			require.Zero(t, observer.selected)
			require.Zero(t, registry.completed)
			require.True(t, store.Selected("shared"))
		})
	}
}

// authorityTrace observes commits separately from lookups, so a retained old
// selection cannot hide an accidental mark or forgotten sibling entry.
type authorityTrace struct {
	events    []string
	stateless bool
	selected  bool
	marks     int
}

func (f *authorityTrace) Selected(string) bool { return f.selected }
func (f *authorityTrace) MarkSelected(string) {
	f.events = append(f.events, "mark")
	f.marks++
	f.selected = true
}
func (f *authorityTrace) Forget(string) { f.events = append(f.events, "forget"); f.selected = false }
func (*authorityTrace) SelectionRetentionCost(string) (RetentionCost, error) {
	return RetentionCost{Metadata: 64}, nil
}
func (f *authorityTrace) MarkSelectedRetained(id string, _ *sipretention.Lease) error {
	f.MarkSelected(id)
	return nil
}
func (f *authorityTrace) Observe(pipeline.SIPResult) (RegistryObservation, error) {
	f.events = append(f.events, "registry")
	return RegistryObservation{Stateless: f.stateless, Attachment: "observation"}, nil
}
func (*authorityTrace) RetentionPlan(pipeline.SIPResult) (RegistryRetention, error) {
	return RegistryRetention{Attachment: RetentionCost{Metadata: 64}, State: RetentionCost{Metadata: 64}}, nil
}
func (f *authorityTrace) ObserveRetained(result pipeline.SIPResult, _ RegistryLeases) (RegistryObservation, error) {
	return f.Observe(result)
}
func (f *authorityTrace) Complete(string, time.Time) ([]pipeline.CallLifecycleObservation, error) {
	f.events = append(f.events, "complete")
	return nil, nil
}

type authorityMetadata struct{ trace *authorityTrace }

func (o authorityMetadata) ObserveValidated(pipeline.SIPResult) error {
	o.trace.events = append(o.trace.events, "validated")
	return nil
}
func (o authorityMetadata) Selected(pipeline.SIPResult) error {
	o.trace.events = append(o.trace.events, "metadata-selected")
	return nil
}

func TestNativeSelectionCommitsAfterStatefulRegistryAndPreservesLegacyOrder(t *testing.T) {
	for _, deferred := range []bool{false, true} {
		t.Run(map[bool]string{false: "legacy", true: "native"}[deferred], func(t *testing.T) {
			trace := &authorityTrace{}
			flow := newStarted(t, Config{DeferSelectionUntilRegistry: deferred, SelectionStore: trace, Registry: trace, MetadataObserver: authorityMetadata{trace}})
			result := flow.Analyze(Message{Payload: sipMessage("BYE sip:b@example.test SIP/2.0", "call", "CSeq: 2 BYE\r\n"), FilterConfigured: true, DirectMatch: true})
			defer result.Discard()
			require.Equal(t, pipeline.OutcomeAccepted, result.Stage.Outcome)
			require.True(t, result.Terminal)
			require.Equal(t, 1, trace.marks)
			if deferred {
				require.Equal(t, []string{"registry", "mark", "validated", "metadata-selected"}, trace.events)
			} else {
				require.Equal(t, []string{"validated", "mark", "registry", "metadata-selected"}, trace.events)
			}
		})
	}
}

func TestNativeStatelessSelectionHasNoStickyCommitAndReleasesRetainedClaims(t *testing.T) {
	for _, selected := range []bool{false, true} {
		t.Run(map[bool]string{false: "fresh", true: "existing"}[selected], func(t *testing.T) {
			trace := &authorityTrace{stateless: true, selected: selected}
			owner := sipretention.New(1<<20, 1<<20)
			flow := newStarted(t, Config{DeferSelectionUntilRegistry: true, SelectionStore: trace, Registry: trace, MetadataObserver: authorityMetadata{trace}, SIPRetention: owner})
			result := flow.Analyze(Message{Payload: sipMessage("BYE sip:b@example.test SIP/2.0", "call", "CSeq: 2 BYE\r\n"), FilterConfigured: true, DirectMatch: true})
			require.Equal(t, pipeline.OutcomeAccepted, result.Stage.Outcome)
			require.False(t, result.Terminal)
			require.Equal(t, []string{"registry"}, trace.events)
			require.Zero(t, trace.marks)
			require.Equal(t, selected, trace.selected)
			require.Positive(t, owner.Snapshot().MetadataBytes)
			result.Discard()
			flow.Close()
			require.Zero(t, owner.Snapshot().MetadataBytes)
			require.Zero(t, owner.Snapshot().PayloadBytes)
		})
	}
}
