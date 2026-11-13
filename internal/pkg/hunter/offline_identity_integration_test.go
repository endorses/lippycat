//go:build all

package hunter

import (
	"context"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

// The callback runs in actual forwarding ingress. Like a retained protocol
// owner, it forwards originals with the current selection proof explicitly.
type changedInputHunterProcessor struct {
	hunter   *Hunter
	err      error
	once     sync.Once
	entered  chan struct{}
	release  chan struct{}
	finished chan struct{}
}

func (p *changedInputHunterProcessor) ProcessPacket(info capture.PacketInfo) bool {
	p.once.Do(func() { close(p.entered); <-p.release })
	// Selection belongs to admission after the test's input-mutation gate. A
	// concurrent initial policy publication may retire tokens held before it.
	matched, ids, proof := p.hunter.applicationFilter.MatchPacketWithSelectionProof(info.Packet)
	selection := (&pipeline.LocalSelectionProof{Direct: pipeline.SelectionTokenSet(proof)}).Clone()
	if matched && p.err == nil {
		p.err = p.hunter.ForwardPacketInfoWithLocalSelection(info, nil, ids, nil, nil, nil, selection)
	}
	return false
}
func (p *changedInputHunterProcessor) FinishCapture(context.Context) error {
	close(p.finished)
	return p.err
}

func TestFiniteHunterChangedInputDrainsPrefixAndReportsIdentityFailure(t *testing.T) {
	for _, mutation := range []string{"replace", "truncate"} {
		t.Run(mutation, func(t *testing.T) {
			var snapshotSent atomic.Bool
			f := newFiniteHunterFixture(t, false, false, nil, finiteStatusOptions{beforeFilterSnapshot: func() { snapshotSent.Store(true) }})
			// Registration installs the first policy; the stream then echoes its
			// initial snapshot. Both validate the input identity before deciding
			// whether the capture policy is unchanged. Join that actual stream
			// candidate while the file is still intact, not a callback count.
			initialSnapshot := make(chan struct{})
			var snapshotCandidate sync.Once
			f.hunter.filterManager.SetFilterValidator(func([]*management.Filter) error {
				if snapshotSent.Load() {
					snapshotCandidate.Do(func() { close(initialSnapshot) })
				}
				return nil
			})
			path := f.config.OfflineFiles[0]
			file, err := os.Create(path)
			require.NoError(t, err)
			writer := pcapgo.NewWriterNanos(file)
			require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
			originals := make(map[string]time.Time)
			for i := byte(1); i <= 64; i++ {
				info := offlineRawPacket(t, i)
				require.NoError(t, writer.WritePacket(info.Packet.Metadata().CaptureInfo, info.Packet.Data()))
				originals[string(info.Packet.Data())] = info.Packet.Metadata().Timestamp
			}
			require.NoError(t, file.Close())
			gate := &changedInputHunterProcessor{hunter: f.hunter, entered: make(chan struct{}), release: make(chan struct{}), finished: make(chan struct{})}
			f.hunter.SetPacketProcessor(gate)
			var unblock sync.Once
			ctx, _, done := runFiniteHunter(t, f.hunter)
			t.Cleanup(func() { unblock.Do(func() { close(gate.release) }) })
			select {
			case <-gate.entered:
			case <-time.After(5 * time.Second):
				t.Fatal("actual original did not reach forwarding ingress")
			}
			select {
			case <-initialSnapshot:
			case <-time.After(5 * time.Second):
				t.Fatal("initial policy snapshot did not reach input validation")
			}
			// SetInitialFilters takes the same application mutex as the stream
			// update, joining its validation and unchanged-policy return. The
			// registration's identical empty policy preserves actual selection.
			require.NoError(t, f.hunter.filterManager.SetInitialFilters(nil))
			if mutation == "replace" {
				replacement := path + ".replacement"
				raw, err := os.ReadFile(path)
				require.NoError(t, err)
				before, err := os.Stat(path)
				require.NoError(t, err)
				require.NoError(t, os.WriteFile(replacement, raw, 0600))
				require.NoError(t, os.Chtimes(replacement, before.ModTime(), before.ModTime()))
				require.NoError(t, os.Rename(replacement, path))
			} else {
				require.NoError(t, os.Truncate(path, 24))
			}
			unblock.Do(func() { close(gate.release) })
			err = finiteHunterResult(t, done)
			require.ErrorIs(t, err, offline.ErrSourceChanged)
			require.NotErrorIs(t, err, context.Canceled)
			require.NoError(t, ctx.Err())
			select {
			case <-gate.finished:
			default:
				t.Fatal("identity failure skipped accepted-prefix protocol finalization")
			}
			count := 0
			for _, pending := range finiteHunterCustody(t, f) {
				for _, packet := range pending.Batch.Packets {
					at, found := originals[string(packet.Data)]
					require.True(t, found, "changed input cannot manufacture originals")
					require.Equal(t, at.UnixNano(), packet.TimestampNs)
					count++
				}
			}
			require.Positive(t, count, "the original already handed to ingress must reach reliable custody")
			require.Less(t, count, 64, "mutation must stop the unread tail")
			require.True(t, f.hunter.finiteCaptureCompleted.Load())
		})
	}
}
