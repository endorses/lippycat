//go:build processor || tap || all

package processor

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/eventloss"
	"github.com/endorses/lippycat/internal/pkg/securestore"
	"google.golang.org/protobuf/proto"
)

const lossReceiptFile = "processor-events.loss-receipts"

type lossReceiptKey struct {
	source, session string
	batch           uint64
}
type lossReceiptRecord struct {
	Payload []byte `json:"payload"`
	Digest  []byte `json:"digest"`
	batch   *eventsv1.ProtocolEventBatch
}
type lossReceiptSnapshot struct {
	Version uint32              `json:"version"`
	Reports []lossReceiptRecord `json:"reports"`
}

// lossReceiptStore is owned under eventIngress.mu. Sparse receipts deliberately
// never advance the ordinary stream's cumulative admission or dispatch frontier.
// Records remain until administrative retirement of the ingress directory; when
// the configured budget is exhausted admission refuses rather than evicting proof.
type lossReceiptStore struct {
	dir      *securestore.Dir
	owner    *securestore.Lock
	records  map[lossReceiptKey]lossReceiptRecord
	bytes    int64
	maxBytes int64
	fault    error
	replace  func(string, []byte) (securestore.Outcome, error)
}

func newLossReceiptStore(w *eventWAL, maxBytes int64) (_ *lossReceiptStore, retErr error) {
	if maxBytes <= 0 {
		maxBytes = 1 << 30
	}
	s := &lossReceiptStore{records: make(map[lossReceiptKey]lossReceiptRecord), maxBytes: maxBytes}
	if w == nil {
		return s, nil
	}
	storeDir := filepath.Join(w.dir, "loss-receipts")
	if err := os.MkdirAll(storeDir, 0o750); err != nil {
		return nil, fmt.Errorf("create loss receipt directory: %w", err)
	}
	if err := syncIngressDirectory(w.dir); err != nil {
		return nil, fmt.Errorf("sync loss receipt parent directory: %w", err)
	}
	dir, err := securestore.OpenDir(storeDir)
	if err != nil {
		return nil, fmt.Errorf("open loss receipt directory: %w", err)
	}
	s.dir = dir
	defer func() {
		if retErr != nil {
			retErr = errors.Join(retErr, s.close())
		}
	}()
	s.owner, err = dir.Lock(lossReceiptFile)
	if err != nil {
		return nil, fmt.Errorf("own loss receipts: %w", err)
	}
	s.replace = dir.Replace
	if _, err = w.loadCheckpoint(); err != nil {
		return nil, err
	}
	payload, err := dir.Read(lossReceiptFile, maxBytes)
	if errors.Is(err, os.ErrNotExist) {
		if w.storageVersion == 2 {
			return nil, errors.New("version 2 loss receipt snapshot is missing")
		}
		return s, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read loss receipts: %w", err)
	}
	var snapshot lossReceiptSnapshot
	if err = json.Unmarshal(payload, &snapshot); err != nil {
		return nil, fmt.Errorf("decode loss receipts: %w", err)
	}
	if snapshot.Version != 2 {
		return nil, errors.New("unsupported loss receipt storage version")
	}
	if w.storageVersion != 2 && len(snapshot.Reports) != 0 {
		return nil, errors.New("nonempty loss receipts require storage version 2 checkpoint")
	}
	for _, record := range snapshot.Reports {
		batch, err := eventloss.Decode(record.Payload, record.Digest)
		if err != nil {
			return nil, fmt.Errorf("recover loss receipt: %w", err)
		}
		record.batch = batch
		key := lossReceiptIdentity(batch)
		if _, ok := s.records[key]; ok {
			return nil, errors.New("duplicate recovered loss receipt identity")
		}
		s.records[key] = record
	}
	s.bytes = int64(len(payload))
	if s.bytes > maxBytes-w.size {
		return nil, errors.New("recovered WAL and loss receipts exceed configured byte limit")
	}
	w.receiptBytes = s.bytes
	return s, nil
}
func lossReceiptIdentity(b *eventsv1.ProtocolEventBatch) lossReceiptKey {
	return lossReceiptKey{b.SourceNodeId, b.ProducerSessionId, b.BatchSequence}
}
func (s *lossReceiptStore) check(b *eventsv1.ProtocolEventBatch, digest []byte) (bool, error) {
	if s.fault != nil {
		return false, s.fault
	}
	previous, ok := s.records[lossReceiptIdentity(b)]
	if ok && !bytes.Equal(previous.Digest, digest) {
		return false, errors.New("loss carrier identity already has different immutable bytes")
	}
	return ok, nil
}
func (s *lossReceiptStore) admit(b *eventsv1.ProtocolEventBatch, payload, digest []byte, w *eventWAL) error {
	if w.uncertain() {
		return errEventWALUncertain
	}
	if known, err := s.check(b, digest); err != nil || known {
		return err
	}
	snapshot := lossReceiptSnapshot{Version: 2, Reports: make([]lossReceiptRecord, 0, len(s.records)+1)}
	for _, record := range s.records {
		snapshot.Reports = append(snapshot.Reports, record)
	}
	record := lossReceiptRecord{Payload: bytes.Clone(payload), Digest: bytes.Clone(digest), batch: proto.Clone(b).(*eventsv1.ProtocolEventBatch)}
	snapshot.Reports = append(snapshot.Reports, record)
	sort.Slice(snapshot.Reports, func(a, b int) bool {
		return bytes.Compare(snapshot.Reports[a].Payload, snapshot.Reports[b].Payload) < 0
	})
	encoded, err := json.Marshal(snapshot)
	if err != nil {
		return err
	}
	walBytes := int64(0)
	if w != nil {
		walBytes = w.size
	}
	if int64(len(encoded)) > s.maxBytes-walBytes {
		return errors.New("event ingress WAL and loss receipts exceed configured byte limit")
	}
	if w != nil {
		// Publish the incompatible checkpoint version before any sparse proof. Old
		// binaries reject v2 instead of silently ignoring these independent receipt proofs.
		if w.storageVersion != 2 && len(s.records) == 0 {
			empty, marshalErr := json.Marshal(lossReceiptSnapshot{Version: 2, Reports: []lossReceiptRecord{}})
			if marshalErr != nil {
				return marshalErr
			}
			outcome, writeErr := s.replace(lossReceiptFile, empty)
			if writeErr != nil {
				if outcome != securestore.NotCommitted {
					s.fault = fmt.Errorf("loss receipt bootstrap uncertain; restart required: %w", writeErr)
				}
				return writeErr
			}
			s.bytes = int64(len(empty))
			w.receiptBytes = s.bytes
		}
		if err = w.requireSparseStorageVersion(); err != nil {
			s.fault = err
			return err
		}
		outcome, writeErr := s.replace(lossReceiptFile, encoded)
		if writeErr != nil {
			if outcome != securestore.NotCommitted {
				s.fault = fmt.Errorf("loss receipt durability uncertain; restart required: %w", writeErr)
			}
			return writeErr
		}
	}
	s.records[lossReceiptIdentity(b)] = record
	s.bytes = int64(len(encoded))
	if w != nil {
		w.receiptBytes = s.bytes
	}
	return nil
}
func (s *lossReceiptStore) close() error {
	if s == nil {
		return nil
	}
	var err error
	if s.owner != nil {
		err = s.owner.Close()
		s.owner = nil
	}
	if s.dir != nil {
		err = errors.Join(err, s.dir.Close())
		s.dir = nil
	}
	return err
}

// EventLossReportSnapshot exposes exact accepted sparse reports separately from
// event dispatch. Reliable snapshots survive restart; memory-only snapshots are
// explicitly volatile. Returned protobufs are detached from receipt ownership.
type EventLossReportSnapshot struct {
	Durable bool
	Reports []*eventsv1.ProtocolEventBatch
}

func (p *Processor) EventLossReports() EventLossReportSnapshot {
	result := EventLossReportSnapshot{}
	if p.eventIngress == nil {
		return result
	}
	i := p.eventIngress
	i.mu.Lock()
	defer i.mu.Unlock()
	result.Durable = i.wal != nil
	if i.lossReceipts == nil {
		return result
	}
	for _, r := range i.lossReceipts.records {
		result.Reports = append(result.Reports, proto.Clone(r.batch).(*eventsv1.ProtocolEventBatch))
	}
	sort.Slice(result.Reports, func(a, b int) bool {
		aa, bb := result.Reports[a], result.Reports[b]
		if aa.SourceNodeId != bb.SourceNodeId {
			return aa.SourceNodeId < bb.SourceNodeId
		}
		if aa.ProducerSessionId != bb.ProducerSessionId {
			return aa.ProducerSessionId < bb.ProducerSessionId
		}
		return aa.BatchSequence < bb.BatchSequence
	})
	return result
}

// eventLossReportStatus counts independently observed immutable carriers, not
// source heartbeat snapshots and not successful event/payload delivery.
func (p *Processor) eventLossReportStatus() *management.EventLossReportStatus {
	if p.eventIngress == nil {
		return nil
	}
	i := p.eventIngress
	i.mu.Lock()
	defer i.mu.Unlock()
	s := i.lossReceipts
	if s == nil {
		return nil
	}
	result := &management.EventLossReportStatus{Version: 1, Durable: i.wal != nil, UniqueReports: uint64(len(s.records)), RetainedReports: uint64(len(s.records)), RetainedBytes: uint64(s.bytes), MaxBytes: uint64(s.maxBytes), Uncertain: s.fault != nil || i.wal.uncertain()}
	add := func(target *uint64, count uint64) {
		if ^uint64(0)-*target < count {
			*target = ^uint64(0)
			result.Saturated = true
		} else {
			*target += count
		}
	}
	for _, record := range s.records {
		for _, loss := range record.batch.GetStats().GetLosses() {
			switch loss.Kind {
			case eventsv1.LossKind_LOSS_KIND_CAPTURE:
				add(&result.CaptureLosses, loss.Count)
			case eventsv1.LossKind_LOSS_KIND_ANALYSIS:
				add(&result.AnalysisLosses, loss.Count)
			case eventsv1.LossKind_LOSS_KIND_DISPATCH, eventsv1.LossKind_LOSS_KIND_BUFFER:
				add(&result.QueueLosses, loss.Count)
			case eventsv1.LossKind_LOSS_KIND_TRANSPORT, eventsv1.LossKind_LOSS_KIND_RECONNECT:
				add(&result.TransportLosses, loss.Count)
			case eventsv1.LossKind_LOSS_KIND_UNSUPPORTED_EVENT:
				add(&result.UnsupportedKindLosses, loss.Count)
			case eventsv1.LossKind_LOSS_KIND_POLICY_OMISSION:
				add(&result.PolicyOmissionLosses, loss.Count)
			case eventsv1.LossKind_LOSS_KIND_SUBSCRIBER:
				add(&result.SubscriberLosses, loss.Count)
			}
		}
	}
	return result
}
