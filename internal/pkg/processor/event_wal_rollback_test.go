//go:build processor || tap || all

package processor

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/endorses/lippycat/internal/pkg/eventloss"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type failingIngressFile struct {
	eventWALFile
	partialWrite  bool
	syncFailures  int
	truncateFails bool
}

func (f *failingIngressFile) Write(p []byte) (int, error) {
	if f.partialWrite {
		n, err := f.eventWALFile.Write(p[:1])
		return n, errors.Join(err, errors.New("injected partial write"))
	}
	return f.eventWALFile.Write(p)
}

func (f *failingIngressFile) Sync() error {
	if f.syncFailures > 0 {
		f.syncFailures--
		return errors.New("injected sync failure")
	}
	return f.eventWALFile.Sync()
}

func (f *failingIngressFile) Truncate(n int64) error {
	if f.truncateFails {
		return errors.New("injected truncate failure")
	}
	return f.eventWALFile.Truncate(n)
}

func TestEventIngressFailedAppendRollback(t *testing.T) {
	for _, tc := range []struct {
		name                   string
		partial, truncateFails bool
		syncFailures           int
		uncertain              bool
		recoveredBatch         uint64
	}{
		{name: "partial write rolled back", partial: true},
		{name: "sync failure rolled back", syncFailures: 1},
		{name: "torn header remains", partial: true, truncateFails: true, uncertain: true, recoveredBatch: 1},
		{name: "complete record remains", syncFailures: 1, truncateFails: true, uncertain: true, recoveredBatch: 2},
		{name: "rollback sync failed", syncFailures: 2, uncertain: true, recoveredBatch: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			i := sparseTestIngress(t, "reliable", dir, 1<<20)
			i.enqueueBatch = func([]events.Event) bool { return true }
			first, second := ingressBatch(t, 1, 1), ingressBatch(t, 2, 2)
			open := &eventsv1.EventIngressOpen{SourceNodeId: first.SourceNodeId, ProducerSessionId: first.ProducerSessionId, SemanticProfileRevision: 1}
			key := ingressKey(first.SourceNodeId, first.ProducerSessionId)
			admit := func(owner *eventIngress, b *eventsv1.ProtocolEventBatch) (*eventsv1.EventIngressControl, error) {
				return owner.admit(context.Background(), key, open, nil, b)
			}
			ctrl, err := admit(i, first)
			require.NoError(t, err)
			require.EqualValues(t, 1, ctrl.CumulativeAckSequence)
			w := i.wal
			committed := w.size
			file := w.file
			w.file = &failingIngressFile{eventWALFile: file, partialWrite: tc.partial, syncFailures: tc.syncFailures, truncateFails: tc.truncateFails}
			ctrl, err = admit(i, second)
			require.Error(t, err)
			require.Nil(t, ctrl)
			require.Equal(t, committed, w.size)
			require.EqualValues(t, 1, i.sessions[key].batch)
			require.Equal(t, tc.uncertain, (&Processor{eventIngress: i}).eventLossReportStatus().Uncertain)
			w.file = file
			if !tc.uncertain {
				require.Equal(t, codes.ResourceExhausted, status.Code(err))
				ctrl, err = admit(i, second)
				require.NoError(t, err)
				require.EqualValues(t, 2, ctrl.CumulativeAckSequence)
				return
			}
			require.Equal(t, codes.FailedPrecondition, status.Code(err))
			for _, b := range []*eventsv1.ProtocolEventBatch{first, second} {
				ctrl, err = admit(i, b)
				require.Nil(t, ctrl)
				require.Equal(t, codes.FailedPrecondition, status.Code(err))
			}
			loss := sparseLossCarrier(t, 3)
			payload, digest, err := eventloss.Encode(loss)
			require.NoError(t, err)
			require.ErrorIs(t, i.lossReceipts.admit(loss, payload, digest[:], w), errEventWALUncertain)
			require.Empty(t, i.lossReceipts.records)
			require.ErrorIs(t, w.checkpoint(i.delivered), errEventWALUncertain)
			require.ErrorIs(t, w.reset(), errEventWALUncertain)
			require.NoFileExists(t, filepath.Join(dir, "processor-events.checkpoint"))
			require.NoError(t, w.close())
			i.wal = nil
			recovered := sparseTestIngress(t, "reliable", dir, 1<<20)
			var dispatched int
			recovered.enqueueBatch = func(es []events.Event) bool { dispatched += len(es); return true }
			file = recovered.wal.file
			recovered.wal.file = &failingIngressFile{eventWALFile: file, syncFailures: 1}
			require.ErrorContains(t, recovered.recover(), "sync recovered event ingress WAL")
			require.Zero(t, dispatched)
			recovered.wal.file = file
			require.NoError(t, recovered.recover())
			require.EqualValues(t, tc.recoveredBatch, dispatched)
			require.Equal(t, tc.recoveredBatch, recovered.sessions[key].batch)
			ctrl, err = admit(recovered, second)
			require.NoError(t, err)
			require.EqualValues(t, 2, ctrl.CumulativeAckSequence)
			require.Equal(t, 2, dispatched)
			info, err := os.Stat(filepath.Join(dir, "processor-events.wal"))
			require.NoError(t, err)
			require.Equal(t, recovered.wal.size, info.Size())
		})
	}
}

func TestEventLossRPCAndShutdownPreserveUncertainWAL(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "custody")
	pki := newRelayTestPKI(t)
	_, cert, key := pki.identity(t, "central")
	p, err := newTestProcessor(t, Config{
		ProcessorID: "central", ListenAddr: "127.0.0.1:0", EventIngressProfile: "reliable",
		EventIngressWALDirectory: dir, EventIngressWALMaxBytes: 1 << 20, EventDestinationID: "central",
		TLSEnabled: true, TLSClientAuth: true, TLSCAFile: pki.caFile, TLSCertFile: cert, TLSKeyFile: key,
	})
	require.NoError(t, err)
	registration := lossRegistration(t, p)
	i := p.eventIngress
	req := lossRequest(t, sparseLossCarrier(t, 3), registration, i.profile)
	receipt, err := p.ReportEventLosses(context.Background(), req)
	require.NoError(t, err)
	require.True(t, receipt.Durable)
	first := ingressBatch(t, 1, 1)
	open := &eventsv1.EventIngressOpen{SourceNodeId: first.SourceNodeId, ProducerSessionId: first.ProducerSessionId, SemanticProfileRevision: 1}
	f := i.wal.file
	i.wal.file = &failingIngressFile{eventWALFile: f, partialWrite: true, truncateFails: true}
	ctrl, err := i.admit(context.Background(), ingressKey(first.SourceNodeId, first.ProducerSessionId), open, nil, first)
	require.Nil(t, ctrl)
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
	i.wal.file = f
	for _, seq := range []uint64{3, 4} {
		receipt, err = p.ReportEventLosses(context.Background(), lossRequest(t, sparseLossCarrier(t, seq), registration, i.profile))
		require.Nil(t, receipt)
		require.Equal(t, codes.FailedPrecondition, status.Code(err))
	}
	stats := p.statsCollector.GetProto().GetEventLossReports()
	require.True(t, stats.GetUncertain())
	require.EqualValues(t, 1, stats.GetUniqueReports())
	before, err := os.ReadFile(filepath.Join(dir, "processor-events.wal"))
	require.NoError(t, err)
	checkpoint, err := os.ReadFile(filepath.Join(dir, "processor-events.checkpoint"))
	require.NoError(t, err)
	require.NoError(t, p.Shutdown())
	after, err := os.ReadFile(filepath.Join(dir, "processor-events.wal"))
	require.NoError(t, err)
	require.Equal(t, before, after)
	after, err = os.ReadFile(filepath.Join(dir, "processor-events.checkpoint"))
	require.NoError(t, err)
	require.Equal(t, checkpoint, after)
}
