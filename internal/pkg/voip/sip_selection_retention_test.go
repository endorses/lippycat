//go:build all

package voip

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/sipflow"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/endorses/lippycat/internal/pkg/voip/capturepolicy"
	voipprocessor "github.com/endorses/lippycat/internal/pkg/voip/processor"
	"github.com/google/gopacket"
	"github.com/stretchr/testify/require"
)

func reserveSelection(t *testing.T, store sipflow.RetainedSelectionStore, owner *sipretention.Owner, id string) {
	t.Helper()
	cost, err := store.SelectionRetentionCost(id)
	require.NoError(t, err)
	lease, err := owner.TryReserve(cost.Payload, cost.Metadata)
	require.NoError(t, err)
	require.NoError(t, store.MarkSelectedRetained(id, lease))
	lease.Release()
}

func TestStickySelectionRetainsOnlyClonedKeyUntilForgetOrClose(t *testing.T) {
	for _, kind := range []string{"hunter", "tap"} {
		t.Run(kind, func(t *testing.T) {
			owner := sipretention.New(1<<20, 1<<20)
			var store sipflow.RetainedSelectionStore
			var closeStore func()
			var key func() string
			if kind == "hunter" {
				hunter := newHunterSelectionStore()
				store, closeStore = hunter, hunter.CloseSelectionRetention
				key = func() string {
					for id := range hunter.selected {
						return id
					}
					return ""
				}
			} else {
				tap := &tapSelections{m: make(map[string]struct{})}
				store, closeStore = tap, tap.closeRetention
				key = func() string {
					for id := range tap.m {
						return id
					}
					return ""
				}
			}
			message := strings.Repeat("unrelated-body", 1<<14) + "selected-dialog"
			id := message[len(message)-len("selected-dialog"):]
			reserveSelection(t, store, owner, id)
			require.True(t, store.Selected(id))
			require.Equal(t, id, key())
			require.True(t, unsafe.StringData(id) != unsafe.StringData(key()), "selection must not retain the parser's entire backing message")
			cost, err := store.SelectionRetentionCost("another-key")
			require.NoError(t, err)
			if kind == "hunter" {
				require.Zero(t, owner.Snapshot().PayloadBytes, "private identity bytes are metadata")
				require.GreaterOrEqual(t, owner.Snapshot().MetadataBytes, uint64(len(id)))
				require.Zero(t, cost.Payload)
			} else {
				require.EqualValues(t, len(id), owner.Snapshot().PayloadBytes)
			}
			before := owner.Snapshot()
			reserveSelection(t, store, owner, id)
			require.Equal(t, before.PayloadBytes, owner.Snapshot().PayloadBytes)
			require.Equal(t, before.MetadataBytes, owner.Snapshot().MetadataBytes)
			store.Forget(id)
			require.False(t, store.Selected(id))
			require.Zero(t, owner.Snapshot().PayloadBytes)
			require.Zero(t, owner.Snapshot().MetadataBytes)
			reserveSelection(t, store, owner, id)
			closeStore()
			closeStore()
			require.False(t, store.Selected(id))
			require.Zero(t, owner.Snapshot().PayloadBytes)
			require.Zero(t, owner.Snapshot().MetadataBytes)
			reserveSelection(t, store, owner, id)
			closeStore()
		})
	}
}

func TestStickySelectionRetentionRefusalPrecedesMutation(t *testing.T) {
	for _, store := range []sipflow.RetainedSelectionStore{newHunterSelectionStore(), &tapSelections{m: make(map[string]struct{})}} {
		owner := sipretention.New(4096, 4096)
		cost, err := store.SelectionRetentionCost("refused")
		require.NoError(t, err)
		lease, err := owner.TryReserve(cost.Payload, cost.Metadata)
		require.NoError(t, err)
		lease.Release()
		require.ErrorIs(t, store.MarkSelectedRetained("refused", lease), sipretention.ErrReleased)
		require.False(t, store.Selected("refused"))
		require.ErrorIs(t, store.MarkSelectedRetained("missing", nil), sipflow.ErrRetainedInput)
		require.False(t, store.Selected("missing"))
		bounded := sipretention.New(4096, cost.Metadata+sipretention.ClaimMetadataBytes+sipretention.LeaseMetadataBytes)
		limited, err := bounded.TryReserve(cost.Payload, cost.Metadata)
		require.NoError(t, err)
		require.ErrorIs(t, store.MarkSelectedRetained("refused", limited), sipretention.ErrMetadataFull)
		require.False(t, store.Selected("refused"), "retaining the store's token must precede insertion")
		limited.Release()
		require.Zero(t, bounded.Snapshot().PayloadBytes)
		require.Zero(t, bounded.Snapshot().MetadataBytes)
		reserveSelection(t, store, owner, "existing")
		cost, err = store.SelectionRetentionCost("existing")
		require.NoError(t, err)
		require.Zero(t, cost.Payload)
		store.Forget("existing")
		// A concurrent terminal completion may remove an entry between pure
		// preflight and commit. Its former zero-cost duplicate plan cannot
		// recreate an uncharged key.
		lease, err = owner.TryReserve(cost.Payload, cost.Metadata)
		require.NoError(t, err)
		require.ErrorIs(t, store.MarkSelectedRetained("existing", lease), sipflow.ErrRetainedInput)
		lease.Release()
		require.False(t, store.Selected("existing"))
		require.Zero(t, owner.Snapshot().PayloadBytes)
		require.Zero(t, owner.Snapshot().MetadataBytes)
	}
}

type retentionProofMatcher struct {
	proof capturepolicy.FilterSelectionProof
}

func (m *retentionProofMatcher) MatchPacket(gopacket.Packet) bool { return true }
func (m *retentionProofMatcher) MatchPacketWithSelectionProof(gopacket.Packet) (bool, []string, capturepolicy.FilterSelectionProof) {
	var ids []string
	for id := range m.proof {
		ids = append(ids, id)
	}
	return true, ids, m.proof
}
func (m *retentionProofMatcher) CurrentSelection(proof capturepolicy.FilterSelectionProof) (bool, []string) {
	var ids []string
	for id, fingerprint := range proof {
		if current, exists := m.proof[id]; exists && current == fingerprint {
			ids = append(ids, id)
		}
	}
	return len(ids) > 0, ids
}

func TestNativeTapTCPInjectionOwnsBoundedOriginalDirectProof(t *testing.T) {
	for _, exhausted := range []bool{false, true} {
		t.Run(map[bool]string{false: "owned", true: "quota"}[exhausted], func(t *testing.T) {
			owner := sipretention.New(32<<10, 1<<20)
			queue := make(chan source.InjectedPacket, 1)
			handler := NewTapTCPHandler(queue)
			t.Cleanup(handler.Close)
			require.NoError(t, handler.SetSIPRetention(owner))
			require.NoError(t, handler.SetCapturePolicies(CapturePolicies{Signalling: SignallingMatched, Media: MediaProcessor}, nil))
			id := "original"
			if exhausted {
				id = strings.Repeat("x", 32<<10)
			}
			matcher := &retentionProofMatcher{proof: capturepolicy.FilterSelectionProof{id: {1}}}
			handler.SetApplicationFilter(matcher)
			accepted := handler.HandleSIPMessageAt(tapPolicyMessage(), "policy", "192.0.2.1:5060", "198.51.100.2:5060", testNetFlow(t, "192.0.2.1", "198.51.100.2"), testTransportFlow(t, 5060, 5060), time.Unix(1, 0))
			require.Equal(t, !exhausted, accepted)
			handler.Close()
			if exhausted {
				require.Empty(t, queue)
				require.Positive(t, owner.Snapshot().PayloadRejected)
			} else {
				require.Len(t, queue, 1)
				item := <-queue
				matcher.proof[id] = [32]byte{2}
				require.True(t, item.RemoteSignallingEvaluated)
				require.Equal(t, capturepolicy.FilterSelectionProof{id: {1}}, item.DirectSignallingProof)
				require.Positive(t, owner.Snapshot().PayloadBytes)
				item.AfterProcess()
				item.ReleaseSIPResult()
			}
			require.Zero(t, owner.Snapshot().PayloadBytes)
			require.Zero(t, owner.Snapshot().MetadataBytes)
		})
	}
}

type nativeTapCallFilter struct{ tapProofFilter }

func (f *nativeTapCallFilter) MatchPacketWithIDs(packet gopacket.Packet) (bool, []string) {
	matched, ids, _ := f.MatchPacketWithSelectionProof(packet)
	return matched, ids
}

func TestDefaultLiveTapParserFreezesDirectAndPriorCallProof(t *testing.T) {
	owner := sipretention.New(1<<20, 1<<20)
	queue := make(chan source.InjectedPacket, 2)
	handler := NewTapTCPHandler(queue)
	filter := &nativeTapCallFilter{tapProofFilter{epoch: 1, target: "alice"}}
	config := voipprocessor.DefaultConfig()
	config.SIPRetention, config.ApplicationFilter = owner, filter
	proc := voipprocessor.New(config)
	t.Cleanup(func() {
		handler.Close()
		handler.CloseCaptureRetention()
		proc.Close()
		require.Zero(t, owner.Snapshot().PayloadBytes)
		require.Zero(t, owner.Snapshot().MetadataBytes)
	})
	handler.SetCallRegistry(proc)
	handler.SetApplicationFilter(filter)
	require.NoError(t, handler.SetSIPRetention(owner))
	forward := func(message []byte) source.InjectedPacket {
		require.True(t, handler.HandleSIPMessageAt(message, "policy", "192.0.2.1:5060", "198.51.100.2:5060", testNetFlow(t, "192.0.2.1", "198.51.100.2"), testTransportFlow(t, 5060, 5060), time.Unix(1, 0)))
		require.Len(t, queue, 1)
		item := <-queue
		t.Cleanup(item.AfterProcess)
		require.NotNil(t, item.LocalSignalling)
		return item
	}
	first := forward(tapPolicyMessage())
	second := forward(bytes.ReplaceAll(tapPolicyMessage(), []byte("alice"), []byte("unknown")))
	require.NotZero(t, first.CallLifetime)
	require.Equal(t, first.CallLifetime, second.CallLifetime)
	filter.epoch = 2
	require.Equal(t, capturepolicy.FilterSelectionProof{"same-id": {1}}, first.LocalSignalling.Direct)
	require.Empty(t, first.LocalSignalling.Inherited)
	require.Empty(t, second.LocalSignalling.Direct)
	require.Equal(t, first.LocalSignalling.Direct, second.LocalSignalling.Inherited)
}

func TestTapProofMergePrechargesReplacementAndPreservesDirectMatchOnRefusal(t *testing.T) {
	owner := sipretention.New(4096, 1<<20)
	message := strings.Repeat("body", 1<<12) + "filter-a"
	filterID := message[len(message)-len("filter-a"):]
	matcher := &retentionProofMatcher{proof: capturepolicy.FilterSelectionProof{filterID: {1}}}
	store := &tapSelections{m: make(map[string]struct{}), matcher: matcher}
	refusals := 0
	handler := &TapTCPHandler{sipRetention: owner, appFilter: matcher, selections: store, onSIPRetentionError: func(err error) { require.Error(t, err); refusals++ }}
	matched, _ := handler.matchWithProof("dialog", nil)
	require.True(t, matched)
	reserveSelection(t, store, owner, "dialog")
	require.True(t, store.Selected("dialog"))
	for key := range store.proofs["dialog"] {
		require.True(t, unsafe.StringData(filterID) != unsafe.StringData(key))
	}
	before := owner.Snapshot()
	fill, err := owner.TryReserve(before.PayloadLimit-before.PayloadBytes, 0)
	require.NoError(t, err)
	matcher.proof["filter-b"] = [32]byte{2}
	matched, ids := handler.matchWithProof("dialog", nil)
	require.True(t, matched, "retention refusal cannot revoke this packet's independent direct match")
	require.Len(t, ids, 2)
	require.Equal(t, 1, refusals)
	require.Len(t, store.proofs["dialog"], 1, "failed replacement leaves the prior owned proof unchanged")
	require.True(t, store.Selected("dialog"))
	fill.Release()
	matched, _ = handler.matchWithProof("dialog", nil)
	require.True(t, matched)
	require.Len(t, store.proofs["dialog"], 2)
	// A replacement fingerprint invalidates old authority; no accounting path
	// may reinterpret stale proof keys as the new predicate generation.
	matcher.proof = capturepolicy.FilterSelectionProof{"filter-b": {3}}
	require.False(t, store.Selected("dialog"))
	handler.matchWithProof("dialog", nil)
	require.Equal(t, matcher.proof, store.proofs["dialog"])
	store.Forget("dialog")
	require.Zero(t, owner.Snapshot().PayloadBytes)
	require.Zero(t, owner.Snapshot().MetadataBytes)
}

func TestTapProofRetentionSurvivesParserRestartUntilFinalCaptureClose(t *testing.T) {
	owner := sipretention.New(1<<20, 1<<20)
	matcher := &retentionProofMatcher{proof: capturepolicy.FilterSelectionProof{"filter": {1}}}
	handler := NewTapTCPHandler(make(chan source.InjectedPacket, 1))
	handler.SetApplicationFilter(matcher)
	require.NoError(t, handler.SetSIPRetention(owner))
	t.Cleanup(func() { handler.Close(); handler.CloseCaptureRetention() })
	require.NotNil(t, handler.ensureFlow())
	handler.matchWithProof("dialog", nil)
	reserveSelection(t, handler.selections, owner, "dialog")
	before := owner.Snapshot()
	handler.Close()
	require.True(t, handler.selections.Selected("dialog"))
	require.Equal(t, before.PayloadBytes, owner.Snapshot().PayloadBytes)
	require.Equal(t, before.MetadataBytes, owner.Snapshot().MetadataBytes)
	handler.RestartCapture(context.Background())
	require.NotNil(t, handler.ensureFlow())
	require.True(t, handler.selections.Selected("dialog"))
	handler.Close()
	handler.CloseCaptureRetention()
	handler.CloseCaptureRetention()
	require.False(t, handler.selections.Selected("dialog"))
	require.Zero(t, owner.Snapshot().PayloadBytes)
	require.Zero(t, owner.Snapshot().MetadataBytes)
}
