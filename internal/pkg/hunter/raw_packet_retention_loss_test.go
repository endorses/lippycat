//go:build hunter || all

package hunter

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/endorses/lippycat/internal/pkg/securestore"
	"github.com/stretchr/testify/require"
)

type rawLossCheckpointFault struct {
	packetspool.FileOperations
	outcome securestore.Outcome
	publish bool
	err     error
}

func (f rawLossCheckpointFault) Replace(name string, data []byte) (securestore.Outcome, error) {
	if f.publish {
		outcome, err := f.FileOperations.Replace(name, data)
		if err != nil || outcome != securestore.Committed {
			return outcome, err
		}
	}
	return f.outcome, f.err
}

func TestRawPacketRetentionReportsOnlyCommittedDrops(t *testing.T) {
	for _, test := range []struct {
		name        string
		outcome     securestore.Outcome
		publish     bool
		wantCurrent uint64
		wantDurable uint64
	}{
		{name: "committed", outcome: securestore.Committed, publish: true, wantCurrent: 1, wantDurable: 1},
		{name: "uncommitted", outcome: securestore.NotCommitted},
		{name: "uncertain before publication", outcome: securestore.Uncertain},
		{name: "uncertain after publication", outcome: securestore.Uncertain, publish: true, wantDurable: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := packetspool.Config{
				Directory: filepath.Join(t.TempDir(), "spool"), SourceID: "edge", DestinationID: "central",
				AckScope: packetspool.Central, Protection: packetspool.Private, MaxBytes: 1, Policy: packetspool.DropNew,
			}
			require.NoError(t, packetspool.Initialize(cfg))
			spool, err := packetspool.Open(cfg)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, spool.Close()) })
			h, err := New(eventFixtureConfig(t, Config{HunterID: "edge", ProcessorAddr: "127.0.0.1:1", BufferSize: 8}))
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, h.Close()) })
			h.packetSpool = spool

			fault := errors.New("replace raw loss checkpoint")
			if test.outcome != securestore.Committed {
				require.NoError(t, spool.WrapFileOperations(func(actual packetspool.FileOperations) (packetspool.FileOperations, error) {
					return rawLossCheckpointFault{FileOperations: actual, outcome: test.outcome, publish: test.publish, err: fault}, nil
				}))
			}
			err = h.retainAdmittedPacketBatch(terminalFaultBatch())
			if test.outcome == securestore.Committed {
				require.NoError(t, err)
				require.NoError(t, h.terminalError())
			} else {
				require.ErrorIs(t, err, fault)
				require.ErrorIs(t, h.terminalError(), fault)
			}
			require.Equal(t, test.wantCurrent, h.statsCollector.ToProto(0).GetPacketsDropped())
			require.Equal(t, test.wantCurrent, spool.Status().DroppedRecords)

			require.NoError(t, spool.Close())
			reopened, err := packetspool.Open(cfg)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, reopened.Close()) })
			require.Equal(t, test.wantDurable, reopened.Status().DroppedRecords)
		})
	}
}
