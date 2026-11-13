//go:build hunter || all

package email

import (
	"testing"
	"time"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/stretchr/testify/require"
)

func TestNativeMailEvidencePressureIsAtomicAndDependencyClaimsRelease(t *testing.T) {
	store, err := NewMailBufferStore(MailBufferConfig{MaxContentBytes: 4096, MaxBytes: 128 << 10, MaxSessionBytes: 128 << 10})
	require.NoError(t, err)
	t.Cleanup(store.Close)
	session := store.Open(MailSessionKey{Flow: "evidence"}, time.Now())
	require.NotNil(t, session)
	quota := store.ReserveMetadata(session, 0)
	require.NotNil(t, quota)
	t.Cleanup(quota.Release)
	control := &hunterPOP3Control{quota: quota, g: &hunterMailGeneration{processor: &EmailPacketProcessor{store: store}, session: session}}
	evidence := &nativeMailEvidence{control: control}
	first, err := evidence.newOwner(0, nil)
	require.NoError(t, err)
	bytes := int(unsafe.Sizeof(nativeMailEvidenceBlock{})) + 1 + int(unsafe.Sizeof(nativeMailEvidenceSequence{}))
	require.True(t, quota.Grow(bytes))
	block := &nativeMailEvidenceBlock{data: []byte{'x'}, sequences: []nativeMailEvidenceSequence{{begin: 0, end: 1, sequence: reassembly.Sequence(10)}}, begin: 0, end: 1, bytes: bytes}
	evidence.blocks = block
	store.mu.Lock()
	remaining := store.cfg.MaxContentBytes - session.contentBytes - session.selectionBytes
	store.mu.Unlock()
	filler := store.ReserveMetadata(session, remaining)
	require.NotNil(t, filler)
	before := store.Stats()
	refused, err := evidence.newOwner(1, first)
	require.Error(t, err)
	require.Nil(t, refused)
	require.Zero(t, first.refs)
	require.Error(t, evidence.classify(0, 0, 1, first))
	require.Nil(t, block.edges)
	require.Zero(t, evidence.classified[0])
	require.Equal(t, []byte{'x'}, block.data)
	require.Equal(t, before, store.Stats(), "refusal must preserve admitted evidence and all configured claims")
	filler.Release()
	require.NoError(t, evidence.classify(0, 0, 1, first))
	child, err := evidence.newOwner(1, first)
	require.NoError(t, err)
	first.pending = false
	evidence.prune()
	require.Same(t, block, evidence.blocks, "pending FETCH retains its retired selected-mailbox evidence")
	child.pending = false
	evidence.prune()
	require.Nil(t, evidence.blocks)
	require.Nil(t, evidence.owners)
	require.Zero(t, quota.bytes)
	quota.Release()
	store.End(session)
	require.Zero(t, store.Stats().RetainedBytes)
}

func TestNativeMailEvidenceSerialHalfSpace(t *testing.T) {
	const half = int64(1 << 31)
	for _, tc := range []struct {
		name      string
		begin     int64
		count     int
		wantError bool
	}{
		{"below", half - 1, 1, false},
		{"at", half, 1, true},
		{"chunk crosses", half - 1, 2, true},
		{"full wrap", 1 << 32, 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := &nativeMailEvidence{blocks: &nativeMailEvidenceBlock{begin: 0, end: 1}}
			before := *e.blocks
			err := e.validateAdvance(0, tc.begin, tc.count)
			if tc.wantError {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			require.Equal(t, before, *e.blocks, "validation cannot mutate retained evidence")
			require.NoError(t, e.validateAdvance(1, tc.begin, tc.count), "opposite direction is independent")
		})
	}
	e := &nativeMailEvidence{classified: [2]int64{100}, blocks: &nativeMailEvidenceBlock{begin: 0, end: 100, edges: &nativeMailEvidenceEdge{begin: 65, end: 100}}}
	require.NoError(t, e.validateAdvance(0, 65+half-1, 1), "released shared-allocation prefix is not live evidence")
	require.Error(t, e.validateAdvance(0, 65+half, 1))
	e.blocks.edges = nil
	require.NoError(t, e.validateAdvance(0, 1<<32, 1), "fully retired semantics impose no history window")
	require.Error(t, e.validateAdvance(0, -1, 1))
	require.Error(t, e.validateAdvance(0, 1<<63-1, 2))
}
