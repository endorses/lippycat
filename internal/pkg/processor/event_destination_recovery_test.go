//go:build processor || tap || all

package processor

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"github.com/endorses/lippycat/internal/pkg/eventdest"
	"github.com/endorses/lippycat/internal/pkg/events"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/stretchr/testify/require"
)

func ingressDestinationFiles(t *testing.T, dir string) map[string]string {
	t.Helper()
	files := map[string]string{}
	require.NoError(t, filepath.WalkDir(dir, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		name, e := filepath.Rel(dir, path)
		if e != nil {
			return e
		}
		payload, e := os.ReadFile(path)
		if e != nil {
			return e
		}
		files[name] = string(payload)
		return nil
	}))
	return files
}

func TestEventIngressDestinationPreflightPreservesLegacyBytes(t *testing.T) {
	for _, history := range []string{"torn-wal", "checkpoint", "loss"} {
		t.Run(history, func(t *testing.T) {
			dir := t.TempDir()
			require.NoError(t, os.Chmod(dir, 0750))
			legacy, err := newEventIngress(EventIngressPolicy{Profile: "reliable", WALDirectory: dir})
			require.NoError(t, err)
			switch history {
			case "torn-wal":
				require.NoError(t, legacy.wal.append(ingressBatch(t, 1, 1)))
			case "checkpoint":
				require.NoError(t, legacy.wal.checkpoint(map[ingressSessionKey]ingressSession{ingressKey("source", "session"): {batch: 1, event: 1}}))
			case "loss":
				require.NoError(t, os.WriteFile(filepath.Join(dir, "loss-receipts", lossReceiptFile), []byte(`{"version":2,"reports":[{"payload":"","digest":""}]}`), 0600))
			}
			require.NoError(t, legacy.wal.close())
			if history == "torn-wal" {
				f, e := os.OpenFile(filepath.Join(dir, "processor-events.wal"), os.O_APPEND|os.O_WRONLY, 0600)
				require.NoError(t, e)
				_, e = f.Write([]byte{0, 1, 2})
				require.NoError(t, e)
				require.NoError(t, f.Close())
			}
			before := ingressDestinationFiles(t, dir)
			_, err = newEventIngress(EventIngressPolicy{Profile: "reliable", WALDirectory: dir, DestinationID: "receiver"})
			require.ErrorContains(t, err, "legacy event ingress WAL")
			require.Equal(t, before, ingressDestinationFiles(t, dir))
		})
	}
}

func TestEventIngressDestinationBoundFormatsFenceLegacyReaders(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0750))
	policy := EventIngressPolicy{Profile: "reliable", WALDirectory: dir, DestinationID: "receiver"}
	i, err := newEventIngress(policy)
	require.NoError(t, err)
	batch := ingressBatch(t, 1, 1)
	require.NoError(t, i.wal.append(batch))
	require.NoError(t, i.wal.close())
	checkpoint, err := os.ReadFile(filepath.Join(dir, "processor-events.checkpoint"))
	require.NoError(t, err)
	// The committed pre-upgrade reader accepts exactly versions 0, 1 and 2.
	var old struct {
		Version uint32 `json:"version"`
	}
	require.NoError(t, json.Unmarshal(checkpoint, &old))
	require.EqualValues(t, 3, old.Version)
	wal, err := os.ReadFile(filepath.Join(dir, "processor-events.wal"))
	require.NoError(t, err)
	// Its WAL loop rejects this length before allocating or unmarshalling payload.
	require.Zero(t, binary.BigEndian.Uint32(wal[:4]))
	for _, id := range []string{"", "other"} {
		before := ingressDestinationFiles(t, dir)
		wrong := policy
		wrong.DestinationID = id
		_, err = newEventIngress(wrong)
		require.ErrorContains(t, err, "destination mismatch")
		require.Equal(t, before, ingressDestinationFiles(t, dir))
	}
	reopened, err := newEventIngress(policy)
	require.NoError(t, err)
	var seen int
	require.NoError(t, reopened.wal.replay(func(_ *eventsv1.ProtocolEventBatch) error { seen++; return nil }))
	require.Equal(t, 1, seen)
	require.NoError(t, reopened.wal.reset())
	require.EqualValues(t, len(boundIngressWALHeader("receiver")), reopened.wal.size)
	require.NoError(t, reopened.wal.close())
	drained, err := newEventIngress(policy)
	require.NoError(t, err)
	require.NoError(t, drained.wal.close())
	_, err = newEventIngress(EventIngressPolicy{Profile: "reliable", WALDirectory: dir, DestinationID: "other"})
	require.ErrorContains(t, err, "destination mismatch")
}

func TestEventIngressDestinationPartialBindingRemainsAuthoritative(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0750))
	policy := EventIngressPolicy{Profile: "reliable", WALDirectory: dir, DestinationID: "receiver"}
	i, err := newEventIngress(policy)
	require.NoError(t, err)
	require.NoError(t, i.wal.close())
	// Simulate loss of the supplementary sidecar after authoritative checkpoint
	// publication. The binding cannot be changed even before the first payload.
	require.NoError(t, os.Remove(filepath.Join(dir, eventDestinationFile)))
	before := ingressDestinationFiles(t, dir)
	other := policy
	other.DestinationID = "other"
	_, err = newEventIngress(other)
	require.ErrorContains(t, err, "destination mismatch")
	require.Equal(t, before, ingressDestinationFiles(t, dir))
	reopened, err := newEventIngress(policy)
	require.NoError(t, err)
	require.NoError(t, reopened.wal.close())
	// An interrupted header is uncertainty, never a legacy empty store to relabel.
	require.NoError(t, os.WriteFile(filepath.Join(dir, "processor-events.wal"), []byte("LCE"), 0600))
	before = ingressDestinationFiles(t, dir)
	_, err = newEventIngress(policy)
	require.ErrorContains(t, err, "invalid bound event ingress WAL header")
	require.Equal(t, before, ingressDestinationFiles(t, dir))
}

func TestEventIngressDestinationSparseCheckpointKeepsBinding(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0750))
	policy := EventIngressPolicy{Profile: "reliable", WALDirectory: dir, DestinationID: "receiver"}
	i, err := newEventIngress(policy)
	require.NoError(t, err)
	// Empty legacy sparse storage may acquire an explicit binding. Thereafter
	// sparse-version changes must never replace the downgrade fence with v2.
	require.NoError(t, i.wal.requireSparseStorageVersion())
	encoded, err := os.ReadFile(filepath.Join(dir, "processor-events.checkpoint"))
	require.NoError(t, err)
	var cp durableIngressCheckpoint
	require.NoError(t, json.Unmarshal(encoded, &cp))
	require.EqualValues(t, 3, cp.Version)
	require.EqualValues(t, 2, cp.CustodyVersion)
	require.Equal(t, "receiver", cp.DestinationID)
	require.NoError(t, i.wal.close())
}

func TestEventIngressDestinationFailedHeaderCommitCannotRelabel(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0750))
	w, err := openEventWALForDestination(dir, 1<<20, "receiver")
	require.NoError(t, err)
	// Force the actual WAL publication operation to fail after checkpoint commit.
	require.NoError(t, w.file.Close())
	err = w.bindDestination("receiver")
	require.ErrorContains(t, err, "write bound WAL header")
	before := ingressDestinationFiles(t, dir)
	_, err = newEventIngress(EventIngressPolicy{Profile: "reliable", WALDirectory: dir, DestinationID: "other"})
	require.ErrorContains(t, err, "destination mismatch")
	require.Equal(t, before, ingressDestinationFiles(t, dir))
	// No payload could have been admitted; the matching owner can finish the
	// zero-byte WAL initialization without inventing or discarding custody.
	i, err := newEventIngress(EventIngressPolicy{Profile: "reliable", WALDirectory: dir, DestinationID: "receiver"})
	require.NoError(t, err)
	require.NoError(t, i.wal.close())
}

func TestCompletedEventIngressBindingRejectsLostWALOnlyCustodyUnchanged(t *testing.T) {
	for _, corruption := range []string{"zero_wal", "missing_checkpoint", "zero_wal_missing_checkpoint"} {
		t.Run(corruption, func(t *testing.T) {
			dir := t.TempDir()
			require.NoError(t, os.Chmod(dir, 0750))
			// A stopped dispatcher deterministically leaves this accepted batch
			// in the WAL without adding a dispatched-session checkpoint entry.
			dispatcher, err := events.NewDispatcher(events.Config{QueueSize: 1})
			require.NoError(t, err)
			policy := EventIngressPolicy{Profile: "reliable", WALDirectory: dir, DestinationID: "receiver", Dispatcher: dispatcher}
			ingress, err := newEventIngress(policy)
			require.NoError(t, err)
			batch := ingressBatch(t, 1, 1)
			key := ingressKey(batch.SourceNodeId, batch.ProducerSessionId)
			open := &eventsv1.EventIngressOpen{SourceNodeId: batch.SourceNodeId, ProducerSessionId: batch.ProducerSessionId, SemanticProfileRevision: 1}
			ack, err := ingress.admit(context.Background(), key, open, nil, batch)
			require.NoError(t, err)
			require.EqualValues(t, 1, ack.CumulativeAckSequence)
			ingress.stopRetry()
			require.Empty(t, ingress.delivered)
			require.Len(t, ingress.pending[key], 1)
			checkpoint, err := ingress.wal.loadCheckpoint()
			require.NoError(t, err)
			require.Empty(t, checkpoint)
			require.Greater(t, ingress.wal.size, ingress.wal.walHeaderSize)
			require.FileExists(t, filepath.Join(dir, eventDestinationFile))
			require.NoError(t, ingress.wal.close())
			if strings.Contains(corruption, "zero_wal") {
				require.NoError(t, os.Truncate(filepath.Join(dir, "processor-events.wal"), 0))
			}
			if strings.Contains(corruption, "missing_checkpoint") {
				require.NoError(t, os.Remove(filepath.Join(dir, "processor-events.checkpoint")))
			}
			before := ingressDestinationFiles(t, dir)
			refused, err := newEventIngress(policy)
			require.Nil(t, refused)
			if corruption == "zero_wal" {
				require.ErrorContains(t, err, "WAL header is missing")
			} else {
				require.ErrorContains(t, err, "checkpoint is missing or incompatible")
			}
			require.Equal(t, before, ingressDestinationFiles(t, dir), "refusal cannot recreate the header/checkpoint or alter receipt and custody bytes")
		})
	}
}

type destinationIngressStream struct {
	grpc.ServerStream
	ctx       context.Context
	recvCalls int
	headers   metadata.MD
	headerErr error
}

func (s *destinationIngressStream) Context() context.Context { return s.ctx }
func (s *destinationIngressStream) SendHeader(md metadata.MD) error {
	s.headers = md.Copy()
	return s.headerErr
}
func (s *destinationIngressStream) Recv() (*eventsv1.EventIngressMessage, error) {
	s.recvCalls++
	if s.headers == nil {
		return nil, errors.New("payload received before destination header")
	}
	return nil, io.EOF
}
func (s *destinationIngressStream) Send(*eventsv1.EventIngressControl) error { return nil }

func TestEventIngressDestinationAuthenticatesBeforeRecv(t *testing.T) {
	d, err := events.NewDispatcher(events.Config{QueueSize: 1})
	require.NoError(t, err)
	service := &EventService{ingress: &eventIngress{destinationID: "receiver", dispatcher: d}}
	cert := &x509.Certificate{Raw: []byte("verified-client")}
	tlsCtx := peer.NewContext(context.Background(), &peer.Peer{AuthInfo: credentials.TLSInfo{State: tls.ConnectionState{Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{cert}, VerifiedChains: [][]*x509.Certificate{{cert}}}}})
	valid := metadata.Pairs(eventdest.VersionKey, eventdest.Version, eventdest.DestinationKey, "receiver")
	for _, tc := range []struct {
		name string
		ctx  context.Context
		md   metadata.MD
	}{
		{"missing", tlsCtx, nil}, {"wrong", tlsCtx, metadata.Pairs(eventdest.VersionKey, eventdest.Version, eventdest.DestinationKey, "other")},
		{"duplicate", tlsCtx, metadata.Pairs(eventdest.VersionKey, eventdest.Version, eventdest.DestinationKey, "receiver", eventdest.DestinationKey, "receiver")},
		{"unsupported", tlsCtx, metadata.Pairs(eventdest.VersionKey, "2", eventdest.DestinationKey, "receiver")},
		{"unverified", context.Background(), valid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stream := &destinationIngressStream{ctx: metadata.NewIncomingContext(tc.ctx, tc.md)}
			require.Equal(t, codes.PermissionDenied, status.Code(service.StreamEvents(stream)))
			require.Zero(t, stream.recvCalls)
			require.Nil(t, stream.headers)
		})
	}
	stream := &destinationIngressStream{ctx: metadata.NewIncomingContext(tlsCtx, valid)}
	require.ErrorIs(t, service.StreamEvents(stream), io.EOF)
	require.Equal(t, 1, stream.recvCalls)
	require.Equal(t, []string{"receiver"}, stream.headers.Get(eventdest.DestinationKey))
	refused := &destinationIngressStream{ctx: metadata.NewIncomingContext(tlsCtx, valid), headerErr: errors.New("header transport failed")}
	require.ErrorContains(t, service.StreamEvents(refused), "header transport failed")
	require.Zero(t, refused.recvCalls)
}

func TestEventIngressDestinationPreservesSparseAndOrdinaryRecovery(t *testing.T) {
	d, err := events.NewDispatcher(events.Config{QueueSize: 8})
	require.NoError(t, err)
	require.NoError(t, d.Start(context.Background()))
	defer func() { require.NoError(t, d.Close(context.Background())) }()
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0750))
	policy := EventIngressPolicy{Profile: "reliable", WALDirectory: dir, DestinationID: "receiver", WALMaxBytes: 1 << 20, Dispatcher: d}
	i, err := newEventIngress(policy)
	require.NoError(t, err)
	loss := sparseLossCarrier(t, 3)
	putSparse(t, i, loss)
	batch := ingressBatch(t, 1, 1)
	require.NoError(t, i.wal.append(batch))
	size := i.wal.size
	require.NoError(t, i.wal.close())
	f, err := os.OpenFile(filepath.Join(dir, "processor-events.wal"), os.O_APPEND|os.O_WRONLY, 0600)
	require.NoError(t, err)
	_, err = f.Write([]byte{0, 1})
	require.NoError(t, err)
	require.NoError(t, f.Close())
	reopened, err := newEventIngress(policy)
	require.NoError(t, err)
	require.Len(t, reopened.lossReceipts.records, 1)
	require.NoError(t, reopened.recover())
	require.Equal(t, size, reopened.wal.size)
	require.EqualValues(t, 1, reopened.sessions[ingressKey(batch.SourceNodeId, batch.ProducerSessionId)].batch)
	require.Len(t, reopened.lossReceipts.records, 1)
	putSparse(t, reopened, loss)
	require.NoError(t, reopened.wal.close())
}

func TestEventIngressDestinationRejectsAmbiguousCheckpointBeforeRecovery(t *testing.T) {
	for _, payload := range []string{
		`{"version":3,"version":3,"destination_id":"receiver","custody_version":1,"sessions":[]}`,
		`{"version":3,"destination_id":"receiver","custody_version":1,"sessions":[],"extra":1}`,
		`{"version":3,"destination_id":"receiver","custody_version":1}`,
	} {
		dir := t.TempDir()
		require.NoError(t, os.Chmod(dir, 0750))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "processor-events.checkpoint"), []byte(payload), 0600))
		before := ingressDestinationFiles(t, dir)
		_, err := newEventIngress(EventIngressPolicy{Profile: "reliable", WALDirectory: dir, DestinationID: "receiver"})
		require.Error(t, err)
		require.Equal(t, before, ingressDestinationFiles(t, dir))
	}
}
