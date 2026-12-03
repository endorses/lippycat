//go:build hunter || all

package buffer

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
)

type multipartReference struct{ refs int }

func (g *multipartReference) Current() bool { return g.refs > 0 }
func (g *multipartReference) Retain() bool {
	if !g.Current() {
		return false
	}
	g.refs++
	return true
}
func (g *multipartReference) Release() { g.refs-- }

func TestOverflowMultipartOwnership(t *testing.T) {
	for _, outcome := range []string{"transfer", "legacy read", "unlink failure", "close", "write failure", "partial refusal"} {
		t.Run(outcome, func(t *testing.T) {
			pool := payloadbudget.New(32768)
			t.Cleanup(func() { require.Zero(t, pool.Snapshot().Bytes) })
			b, err := New(Config{Dir: t.TempDir(), ForwardingPayloadPool: pool})
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, b.Close()) })
			group := &multipartReference{refs: 1}
			first := &pipeline.LocalSelectionProof{MultipartSMS: group}
			proofs := []*pipeline.LocalSelectionProof{first, first.Clone()}
			require.Equal(t, 1, group.refs, "generic proof copies must borrow the reference")
			if outcome == "partial refusal" {
				proofs[1] = &pipeline.LocalSelectionProof{MultipartSMS: &multipartReference{}}
			}
			if outcome == "write failure" {
				injectWriter(b, func(w *faultWriter) { w.failAt = 2 })
			}
			err = b.WriteWithSelection(products(2), proofs)
			if outcome == "partial refusal" || outcome == "write failure" {
				require.Error(t, err)
				require.Equal(t, 1, group.refs)
				require.Zero(t, b.GetMetrics().TotalWrites)
				return
			}
			require.NoError(t, err)
			require.Equal(t, 3, group.refs)
			group.Release()
			switch outcome {
			case "transfer":
				_, got, settled, err := b.ReadWithDecodedAdmission(nil, func(*data.PacketBatch) error { return ErrReadAdmissionDeferred })
				require.ErrorIs(t, err, ErrReadAdmissionDeferred)
				require.Nil(t, got)
				require.Equal(t, Settlement{}, settled)
				require.Equal(t, 2, group.refs)
				_, got, _, err = b.ReadWithSelection()
				require.NoError(t, err)
				require.Len(t, got, 2)
				require.NoError(t, b.Close())
				require.Equal(t, 2, group.refs)
				for _, proof := range got {
					proof.MultipartSMS.Release()
				}
			case "legacy read":
				batch, settled, err := b.ReadWithOutcome()
				require.ErrorContains(t, err, "requires a selection owner")
				require.Nil(t, batch)
				require.EqualValues(t, 2, settled.PacketProducts)
			case "unlink failure":
				// Replace the decoded file with a nonempty directory before unlink.
				file := b.filename(0)
				child := filepath.Join(file, "held")
				_, got, settled, err := b.ReadWithDecodedAdmission(nil, func(*data.PacketBatch) error {
					require.NoError(t, os.Remove(file))
					require.NoError(t, os.Mkdir(file, 0700))
					return os.WriteFile(child, []byte{1}, 0600)
				})
				require.Error(t, err)
				require.Nil(t, got)
				require.EqualValues(t, 2, settled.PacketProducts)
				require.NoError(t, os.Remove(child))
				require.NoError(t, os.Remove(file))
			case "close":
				require.NoError(t, b.Close())
			}
			require.Zero(t, group.refs)
		})
	}
}
