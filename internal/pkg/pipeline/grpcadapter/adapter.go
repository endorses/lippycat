// Package grpcadapter is the only pipeline adapter that knows generated packet protobufs.
package grpcadapter

import (
	"bytes"
	"fmt"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/learnedevidence"
	"github.com/endorses/lippycat/internal/pkg/packetqueuetelemetry"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/radius"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"google.golang.org/protobuf/proto"
)

func FromCapturedPacket(p *data.CapturedPacket, source pipeline.SourceProvenance) (*pipeline.PacketEnvelope, error) {
	if err := packetwire.RejectOfflineProvenancePacket(p); err != nil {
		return nil, err
	}
	if p == nil {
		return nil, fmt.Errorf("convert captured packet: nil packet")
	}
	return fromCapturedPacketAt(p, source, time.Unix(0, p.TimestampNs))
}

// FromCapturedPacketWithMetadata preserves construction/recipe checks while the
// caller owns optional metadata pre-admission (including finite-source waits).
func FromCapturedPacketWithMetadata(p *data.CapturedPacket, source pipeline.SourceProvenance, set func(*pipeline.PacketEnvelope, *data.PacketMetadata) error) (*pipeline.PacketEnvelope, error) {
	if err := packetwire.RejectOfflineProvenancePacket(p); err != nil {
		return nil, err
	}
	if p == nil {
		return nil, fmt.Errorf("convert captured packet: nil packet")
	}
	return fromCapturedPacketAtWithMetadata(p, source, time.Unix(0, p.TimestampNs), set)
}

func fromCapturedPacketAt(p *data.CapturedPacket, source pipeline.SourceProvenance, captureTime time.Time) (*pipeline.PacketEnvelope, error) {
	return fromCapturedPacketAtWithMetadata(p, source, captureTime, nil)
}
func fromCapturedPacketAtWithMetadata(p *data.CapturedPacket, source pipeline.SourceProvenance, captureTime time.Time, set func(*pipeline.PacketEnvelope, *data.PacketMetadata) error) (*pipeline.PacketEnvelope, error) {
	return decodeCapturedPacket(p, source, captureTime, set, false)
}

// Private disk replay borrows immutable wire IDs and defers RADIUS reconstruction
// until their native representations can be admitted to the forwarding pool.
func decodeCapturedPacket(p *data.CapturedPacket, source pipeline.SourceProvenance, captureTime time.Time, set func(*pipeline.PacketEnvelope, *data.PacketMetadata) error, diskReplay bool) (*pipeline.PacketEnvelope, error) {
	if p == nil {
		return nil, fmt.Errorf("convert captured packet: nil packet")
	}
	if err := pipeline.ValidateCaptureEvidence(&pipeline.PacketEnvelope{CaptureSelectionProof: p.CaptureSelectionProof, LearnedCaptureEvidence: p.LearnedCaptureEvidence}); err != nil {
		return nil, fmt.Errorf("decode capture evidence: %w", err)
	}
	source.InterfaceName, source.InterfaceIndex = p.InterfaceName, p.InterfaceIndex
	source.ObservationDomain, source.ObservationDomainKnown = p.ObservationDomain, p.ObservationDomainKnown
	e := &pipeline.PacketEnvelope{Data: append([]byte(nil), p.Data...), LinkType: layers.LinkType(p.LinkType), CaptureTime: captureTime, CaptureLength: int(p.CaptureLength), OriginalLength: int(p.OriginalLength), Source: source}
	if p.PacketViewRecipe != nil {
		recipe, err := packetwire.RecipeFromProto(p.PacketViewRecipe)
		if err != nil {
			return nil, err
		}
		original, err := packetview.NewOriginalRecord(p.Data, layers.LinkType(p.LinkType), gopacket.CaptureInfo{Timestamp: captureTime, CaptureLength: int(p.CaptureLength), Length: int(p.OriginalLength), InterfaceIndex: int(p.InterfaceIndex)}, recipe)
		if err != nil {
			return nil, err
		}
		view, err := packetview.Apply(original.Data(), original.LinkType(), recipe)
		if err != nil {
			return nil, err
		}
		view.Packet.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: e.CaptureTime, CaptureLength: len(view.Packet.Data()), Length: len(view.Packet.Data()), InterfaceIndex: int(p.InterfaceIndex)}
		packetview.StampStatus(view.Packet, view.Status)
		decoded := pipeline.NewDecodedPacketEnvelope(view.Packet, view.LinkType)
		decoded.Source = e.Source
		decoded.Original = original
		e = decoded
	}
	if err := applyCapturedPacketAnnotations(e, p, set, diskReplay); err != nil {
		// This constructor owns the new envelope until it returns. A composed
		// setter may install metadata and then fail a later admission check.
		e.ReleasePreparedMetadata()
		return nil, err
	}
	return e, nil
}

// ApplyCapturedPacketAnnotations imports owned transport annotations without
// copying or replacing native capture bytes, timestamps, or provenance.
func ApplyCapturedPacketAnnotations(e *pipeline.PacketEnvelope, p *data.CapturedPacket) error {
	return ApplyCapturedPacketAnnotationsWithMetadata(e, p, nil)
}

// ApplyCapturedPacketAnnotationsWithPool opts into metadata pre-admission while
// retaining the existing original/recipe/RADIUS annotation decisions.
func ApplyCapturedPacketAnnotationsWithPool(e *pipeline.PacketEnvelope, p *data.CapturedPacket, pool *payloadbudget.Pool) error {
	return ApplyCapturedPacketAnnotationsWithMetadata(e, p, func(env *pipeline.PacketEnvelope, m *data.PacketMetadata) error {
		return SetMetadataWithPool(env, m, pool)
	})
}

// ApplyCapturedPacketAnnotationsWithMetadata invokes set exactly once, after
// importing other annotations. The caller may wait/retry metadata admission
// without repeating annotation allocations. Nil set preserves legacy behavior.
func ApplyCapturedPacketAnnotationsWithMetadata(e *pipeline.PacketEnvelope, p *data.CapturedPacket, set func(*pipeline.PacketEnvelope, *data.PacketMetadata) error) error {
	return applyCapturedPacketAnnotations(e, p, set, false)
}

func applyCapturedPacketAnnotations(e *pipeline.PacketEnvelope, p *data.CapturedPacket, set func(*pipeline.PacketEnvelope, *data.PacketMetadata) error, diskReplay bool) error {
	if e == nil || p == nil {
		return fmt.Errorf("convert captured packet annotations: nil packet")
	}
	if err := pipeline.ValidateCaptureEvidence(&pipeline.PacketEnvelope{CaptureSelectionProof: p.CaptureSelectionProof, LearnedCaptureEvidence: p.LearnedCaptureEvidence}); err != nil {
		return fmt.Errorf("decode capture evidence: %w", err)
	}
	if diskReplay {
		e.MatchedFilterIDs, e.DirectMatchedFilterIDs, e.InheritedMatchedFilterIDs = p.MatchedFilterIds, p.DirectMatchedFilterIds, p.InheritedMatchedFilterIds
	} else {
		e.MatchedFilterIDs = append([]string(nil), p.MatchedFilterIds...)
		e.DirectMatchedFilterIDs = append([]string(nil), p.DirectMatchedFilterIds...)
		e.InheritedMatchedFilterIDs = append([]string(nil), p.InheritedMatchedFilterIds...)
	}
	e.TLSKeys = fromTLSKeys(p.TlsKeys)
	e.CaptureSelectionProof = append([]byte(nil), p.CaptureSelectionProof...)
	if p.LearnedCaptureEvidence != nil {
		e.LearnedCaptureEvidence = proto.Clone(p.LearnedCaptureEvidence).(*learnedevidence.LearnedCaptureEvidence)
	}
	if !diskReplay {
		e.RADIUS, e.RADIUSValidationError = RADIUSFromProto(p)
	}
	if p.Radius != nil {
		// RADIUS claims never authorize through the generic SIP/RTP ID path,
		// including rejected claims that are dropped before the next adapter.
		e.MatchedFilterIDs = nil
		e.DirectMatchedFilterIDs = nil
		e.InheritedMatchedFilterIDs = nil
	}
	if p.Metadata != nil && (p.PacketViewRecipe == nil || packetview.StatusOf(e.Packet()) == packetview.Terminal) {
		if set != nil {
			if err := set(e, p.Metadata); err != nil {
				return err
			}
		} else {
			metadata, err := MetadataFromProto(p.Metadata)
			if err != nil {
				return err
			}
			e.Metadata = metadata
		}
	}
	if len(e.MatchedFilterIDs) > 0 {
		e.Stages = e.Stages.With(pipeline.StageFiltered)
	}
	return nil
}

// MetadataFromProto encodes analyzer metadata for storage on a transport-neutral
// envelope. Generated protobuf values must not escape the adapter boundary.
func MetadataFromProto(metadata *data.PacketMetadata) (*pipeline.Metadata, error) {
	if metadata == nil {
		return nil, nil
	}
	payload, err := marshalMetadata(metadata)
	if err != nil {
		return nil, err
	}
	return &pipeline.Metadata{Protocol: metadata.Protocol, SourceIP: metadata.SrcIp, DestinationIP: metadata.DstIp, SourcePort: metadata.SrcPort, DestinationPort: metadata.DstPort, Transport: metadata.Transport, Info: metadata.Info, Details: cloneMap(metadata.Details), Encoding: pipeline.MetadataProtobuf, Payload: payload}, nil
}

func FromPacketBatch(b *data.PacketBatch) (*pipeline.PacketBatch, error) {
	if err := packetwire.RejectOfflineProvenanceBatch(b); err != nil {
		return nil, err
	}
	return fromPacketBatch(b, FromCapturedPacket)
}

func fromPacketBatch(b *data.PacketBatch, decode func(*data.CapturedPacket, pipeline.SourceProvenance) (*pipeline.PacketEnvelope, error)) (*pipeline.PacketBatch, error) {
	if b == nil {
		return nil, fmt.Errorf("convert packet batch: nil batch")
	}
	source := pipeline.SourceProvenance{Kind: pipeline.SourceGRPC, NodeID: b.HunterId, ProducerSessionID: b.ProducerSessionId, CaptureEpoch: b.CaptureEpoch, BatchSequence: b.Sequence, BatchTimestamp: time.Unix(0, b.TimestampNs)}
	out := &pipeline.PacketBatch{Source: source, Sequence: b.Sequence, CreatedAt: source.BatchTimestamp, Packets: make([]*pipeline.PacketEnvelope, 0, len(b.Packets)), SignedCapturePolicy: append([]byte(nil), b.SignedCapturePolicy...)}
	if b.Stats != nil {
		out.HasStats = true
		out.Stats = pipeline.BatchStats{CounterEpoch: b.Stats.CounterEpoch, CountersSaturated: b.Stats.GetCountersSaturated(), CountersSaturatedKnown: b.Stats.CountersSaturated != nil, QueueGaugesAvailable: b.Stats.GetQueueGaugesAvailable(), QueueGaugesAvailableKnown: b.Stats.QueueGaugesAvailable != nil, BufferUsageAvailable: b.Stats.GetBufferUsageAvailable(), BufferUsageAvailableKnown: b.Stats.BufferUsageAvailable != nil, TotalCaptured: b.Stats.TotalCaptured, FilteredMatched: b.Stats.FilteredMatched, Dropped: b.Stats.Dropped, BufferUsage: b.Stats.BufferUsage, CaptureBufferRegularDrops: b.Stats.CaptureBufferRegularDrops, CaptureBufferSIPDrops: b.Stats.CaptureBufferSipDrops, CaptureBufferSIPDemotions: b.Stats.CaptureBufferSipDemotions, CaptureQueueRetiredPacketProducts: b.Stats.GetCaptureQueueRetiredPacketProducts(), CaptureQueueRetiredPacketProductsKnown: b.Stats.CaptureQueueRetiredPacketProducts != nil, BatchChannelDrops: b.Stats.BatchChannelDrops, RetirementDiscards: b.Stats.GetRetirementDiscards(), RetirementDiscardsKnown: b.Stats.RetirementDiscards != nil, BatchQueueRefusedPacketProducts: b.Stats.GetBatchQueueRefusedPacketProducts(), BatchQueueRefusedPacketProductsKnown: b.Stats.BatchQueueRefusedPacketProducts != nil, CaptureBufferRegularLen: b.Stats.CaptureBufferRegularLen, CaptureBufferRegularCapacity: b.Stats.CaptureBufferRegularCapacity, CaptureBufferSIPLen: b.Stats.CaptureBufferSipLen, CaptureBufferSIPCapacity: b.Stats.CaptureBufferSipCapacity, CaptureBufferOutputLen: b.Stats.CaptureBufferOutputLen, CaptureBufferOutputCapacity: b.Stats.CaptureBufferOutputCapacity}
		out.Stats.ShutdownDiscardedPacketProducts = b.Stats.GetShutdownDiscardedPacketProducts()
		out.Stats.ShutdownDiscardedPacketProductsKnown = b.Stats.ShutdownDiscardedPacketProducts != nil
		out.Stats.ManagerRetirementDiscardedPacketProducts = b.Stats.GetManagerRetirementDiscardedPacketProducts()
		out.Stats.ManagerRetirementDiscardedPacketProductsKnown = b.Stats.ManagerRetirementDiscardedPacketProducts != nil
		out.Stats.SelectionRevalidationRejectedPacketProducts = b.Stats.GetSelectionRevalidationRejectedPacketProducts()
		out.Stats.SelectionRevalidationRejectedPacketProductsKnown = b.Stats.SelectionRevalidationRejectedPacketProducts != nil
		out.Stats.SendErrorPacketProducts = b.Stats.GetSendErrorPacketProducts()
		out.Stats.SendErrorPacketProductsKnown = b.Stats.SendErrorPacketProducts != nil
		out.Stats.ForwardingRepresentationRefusedPacketProducts = b.Stats.GetForwardingRepresentationRefusedPacketProducts()
		out.Stats.ForwardingRepresentationRefusedPacketProductsKnown = b.Stats.ForwardingRepresentationRefusedPacketProducts != nil
		out.Stats.BestEffortNoStreamPacketProducts = b.Stats.GetBestEffortNoStreamPacketProducts()
		out.Stats.BestEffortNoStreamPacketProductsKnown = b.Stats.BestEffortNoStreamPacketProducts != nil
		out.Stats.BestEffortEncodingErrorPacketProducts = b.Stats.GetBestEffortEncodingErrorPacketProducts()
		out.Stats.BestEffortEncodingErrorPacketProductsKnown = b.Stats.BestEffortEncodingErrorPacketProducts != nil
		out.Stats.BestEffortDiskWriteFailedPacketProducts = b.Stats.GetBestEffortDiskWriteFailedPacketProducts()
		out.Stats.BestEffortDiskCapacityRefusedPacketProducts = b.Stats.GetBestEffortDiskCapacityRefusedPacketProducts()
		out.Stats.DnsAnalysisLostOriginalRecords = b.Stats.GetDnsAnalysisLostOriginalRecords()
		out.Stats.PacketAnalysisLostOriginalRecords = b.Stats.GetPacketAnalysisLostOriginalRecords()
		out.Stats.BestEffortDiskReplayDiscardedPacketProducts = b.Stats.GetBestEffortDiskReplayDiscardedPacketProducts()
		out.Stats.BestEffortDiskWriteFailedPacketProductsKnown = b.Stats.BestEffortDiskWriteFailedPacketProducts != nil
		out.Stats.BestEffortDiskCapacityRefusedPacketProductsKnown = b.Stats.BestEffortDiskCapacityRefusedPacketProducts != nil
		out.Stats.DnsAnalysisLostOriginalRecordsKnown = b.Stats.DnsAnalysisLostOriginalRecords != nil
		out.Stats.PacketAnalysisLostOriginalRecordsKnown = b.Stats.PacketAnalysisLostOriginalRecords != nil
		out.Stats.BestEffortDiskReplayDiscardedPacketProductsKnown = b.Stats.BestEffortDiskReplayDiscardedPacketProducts != nil
		out.Stats.ForwardingPayloadRefusedPacketProducts = b.Stats.GetForwardingPayloadRefusedPacketProducts()
		out.Stats.ForwardingMetadataRefusedPacketProducts = b.Stats.GetForwardingMetadataRefusedPacketProducts()
		out.Stats.ForwardingPayloadRefusedPacketProductsKnown = b.Stats.ForwardingPayloadRefusedPacketProducts != nil
		out.Stats.ForwardingMetadataRefusedPacketProductsKnown = b.Stats.ForwardingMetadataRefusedPacketProducts != nil
		out.Stats.BestEffortDiskReplayDiscardedUnknownRecords = b.Stats.GetBestEffortDiskReplayDiscardedUnknownRecords()
		out.Stats.BestEffortDiskReplayDiscardedUnknownRecordsKnown = b.Stats.BestEffortDiskReplayDiscardedUnknownRecords != nil
		out.Stats.BestEffortDiskShutdownDiscardedUnknownRecords = b.Stats.GetBestEffortDiskShutdownDiscardedUnknownRecords()
		out.Stats.BestEffortDiskShutdownDiscardedUnknownRecordsKnown = b.Stats.BestEffortDiskShutdownDiscardedUnknownRecords != nil
		out.Stats.BestEffortDiskRetirementDiscardedUnknownRecords = b.Stats.GetBestEffortDiskRetirementDiscardedUnknownRecords()
		out.Stats.BestEffortDiskRetirementDiscardedUnknownRecordsKnown = b.Stats.BestEffortDiskRetirementDiscardedUnknownRecords != nil
		out.Stats.ObservedCaptureBoundaryRefusedAttempts = b.Stats.GetObservedCaptureBoundaryRefusedAttempts()
		out.Stats.PrequeueBoundaryRefusedPacketProducts = b.Stats.GetPrequeueBoundaryRefusedPacketProducts()
		out.Stats.PrequeueBoundaryRefusedPacketProductsKnown = b.Stats.PrequeueBoundaryRefusedPacketProducts != nil
		out.Stats.QueuedBoundaryRefusedPacketProducts = b.Stats.GetQueuedBoundaryRefusedPacketProducts()
		out.Stats.NativeAnalysisLostOriginalRecords = b.Stats.GetNativeAnalysisLostOriginalRecords()
		out.Stats.ForwardingMetadataEncodingErrorPacketProducts = b.Stats.GetForwardingMetadataEncodingErrorPacketProducts()
		out.Stats.NativeOriginalConversionFailedAttempts = b.Stats.GetNativeOriginalConversionFailedAttempts()
		out.Stats.NativeSIPMetadataRetentionRefusedPacketProducts = b.Stats.GetNativeSipMetadataRetentionRefusedPacketProducts()
		out.Stats.ApplicationFilterRejectedPacketProducts = b.Stats.GetApplicationFilterRejectedPacketProducts()
		out.Stats.CaptureQueueDestinationRefusedPacketProducts = b.Stats.GetCaptureQueueDestinationRefusedPacketProducts()
		out.Stats.CaptureQueueShutdownRefusedPacketProducts = b.Stats.GetCaptureQueueShutdownRefusedPacketProducts()
		out.Stats.NativeAnalysisLostOriginalRecordsKnown = b.Stats.NativeAnalysisLostOriginalRecords != nil
		out.Stats.ForwardingMetadataEncodingErrorPacketProductsKnown = b.Stats.ForwardingMetadataEncodingErrorPacketProducts != nil
		out.Stats.NativeOriginalConversionFailedAttemptsKnown = b.Stats.NativeOriginalConversionFailedAttempts != nil
		out.Stats.NativeSIPMetadataRetentionRefusedPacketProductsKnown = b.Stats.NativeSipMetadataRetentionRefusedPacketProducts != nil
		out.Stats.ApplicationFilterRejectedPacketProductsKnown = b.Stats.ApplicationFilterRejectedPacketProducts != nil
		out.Stats.CaptureQueueDestinationRefusedPacketProductsKnown = b.Stats.CaptureQueueDestinationRefusedPacketProducts != nil
		out.Stats.CaptureQueueShutdownRefusedPacketProductsKnown = b.Stats.CaptureQueueShutdownRefusedPacketProducts != nil
		out.Stats.BestEffortHandedOffPacketProducts = b.Stats.GetBestEffortHandedOffPacketProducts()
		out.Stats.ObservedCaptureBoundaryRefusedAttemptsKnown = b.Stats.ObservedCaptureBoundaryRefusedAttempts != nil
		out.Stats.QueuedBoundaryRefusedPacketProductsKnown = b.Stats.QueuedBoundaryRefusedPacketProducts != nil
		out.Stats.BestEffortHandedOffPacketProductsKnown = b.Stats.BestEffortHandedOffPacketProducts != nil
		out.Stats.RawDestinationRefusedPacketProducts = b.Stats.GetRawDestinationRefusedPacketProducts()
		out.Stats.SelectedPacketProducts = b.Stats.GetSelectedPacketProducts()
		out.Stats.RawDestinationRefusedPacketProductsKnown = b.Stats.RawDestinationRefusedPacketProducts != nil
		out.Stats.SelectedPacketProductsKnown = b.Stats.SelectedPacketProducts != nil
		out.Stats.PacketQueues = packetqueuetelemetry.FromProto(b.Stats.PacketQueues)
	}
	for i, p := range b.Packets {
		e, err := decode(p, source)
		if err != nil {
			return nil, fmt.Errorf("convert packet %d: %w", i, err)
		}
		// Metadata on the gRPC ingress contract was produced upstream by the
		// hunter. Attribute those edge operations here, where the transport
		// topology is known, rather than in FromCapturedPacket (which is also
		// used to normalize locally and centrally enriched packets).
		if e.Metadata != nil {
			e.Stages = e.Stages.With(pipeline.StageDetected).With(pipeline.StageAnalyzed)
		}
		out.Packets = append(out.Packets, e)
	}
	return out, nil
}

func ToPacketBatch(b *pipeline.PacketBatch) (*data.PacketBatch, error) {
	return toPacketBatch(b, ToCapturedPacket)
}

// ToPacketBatchWithLogicalView explicitly projects verified logical products
// to analysis and monitor consumers that use the standard packet view.
func ToPacketBatchWithLogicalView(b *pipeline.PacketBatch) (*data.PacketBatch, error) {
	return toPacketBatch(b, func(e *pipeline.PacketEnvelope) (*data.CapturedPacket, error) {
		if e != nil && e.LiveTCPProvenance != nil {
			// A legacy view can carry only the compatibility timestamp. Native
			// outputs still use the envelope's exact completing capture time.
			return capturedPacketWithTimestamp(e, true, func(at time.Time, _ bool) (int64, error) {
				return packetwire.LiveFragmentTimestamp(at, true), nil
			})
		}
		return capturedPacket(e, true)
	})
}

func toPacketBatch(b *pipeline.PacketBatch, encode func(*pipeline.PacketEnvelope) (*data.CapturedPacket, error)) (*data.PacketBatch, error) {
	if b == nil {
		return nil, fmt.Errorf("convert packet batch: nil batch")
	}
	createdNs, err := checkedWireTimestamp(b.CreatedAt, true)
	if err != nil {
		return nil, fmt.Errorf("encode batch creation timestamp: %w", err)
	}
	out := &data.PacketBatch{HunterId: b.Source.NodeID, ProducerSessionId: b.Source.ProducerSessionID, CaptureEpoch: b.Source.CaptureEpoch, Sequence: b.Sequence, TimestampNs: createdNs, Packets: make([]*data.CapturedPacket, 0, len(b.Packets)), SignedCapturePolicy: append([]byte(nil), b.SignedCapturePolicy...)}
	if b.HasStats {
		out.Stats = &data.BatchStats{CounterEpoch: b.Stats.CounterEpoch, TotalCaptured: b.Stats.TotalCaptured, FilteredMatched: b.Stats.FilteredMatched, Dropped: b.Stats.Dropped, BufferUsage: b.Stats.BufferUsage, CaptureBufferRegularDrops: b.Stats.CaptureBufferRegularDrops, CaptureBufferSipDrops: b.Stats.CaptureBufferSIPDrops, CaptureBufferSipDemotions: b.Stats.CaptureBufferSIPDemotions, BatchChannelDrops: b.Stats.BatchChannelDrops, CaptureBufferRegularLen: b.Stats.CaptureBufferRegularLen, CaptureBufferRegularCapacity: b.Stats.CaptureBufferRegularCapacity, CaptureBufferSipLen: b.Stats.CaptureBufferSIPLen, CaptureBufferSipCapacity: b.Stats.CaptureBufferSIPCapacity, CaptureBufferOutputLen: b.Stats.CaptureBufferOutputLen, CaptureBufferOutputCapacity: b.Stats.CaptureBufferOutputCapacity}
		if b.Stats.QueueGaugesAvailableKnown {
			out.Stats.QueueGaugesAvailable = proto.Bool(b.Stats.QueueGaugesAvailable)
		}
		out.Stats.PacketQueues = packetqueuetelemetry.ToProto(b.Stats.PacketQueues)
		if b.Stats.BufferUsageAvailableKnown {
			out.Stats.BufferUsageAvailable = proto.Bool(b.Stats.BufferUsageAvailable)
		}
		if b.Stats.CountersSaturatedKnown {
			out.Stats.CountersSaturated = proto.Bool(b.Stats.CountersSaturated)
		}
		if b.Stats.BatchQueueRefusedPacketProductsKnown {
			out.Stats.BatchQueueRefusedPacketProducts = proto.Uint64(b.Stats.BatchQueueRefusedPacketProducts)
		}
		if b.Stats.ObservedCaptureBoundaryRefusedAttemptsKnown {
			out.Stats.ObservedCaptureBoundaryRefusedAttempts = proto.Uint64(b.Stats.ObservedCaptureBoundaryRefusedAttempts)
		}
		if b.Stats.PrequeueBoundaryRefusedPacketProductsKnown {
			out.Stats.PrequeueBoundaryRefusedPacketProducts = proto.Uint64(b.Stats.PrequeueBoundaryRefusedPacketProducts)
		}
		if b.Stats.QueuedBoundaryRefusedPacketProductsKnown {
			out.Stats.QueuedBoundaryRefusedPacketProducts = proto.Uint64(b.Stats.QueuedBoundaryRefusedPacketProducts)
		}
		if b.Stats.NativeAnalysisLostOriginalRecordsKnown {
			out.Stats.NativeAnalysisLostOriginalRecords = proto.Uint64(b.Stats.NativeAnalysisLostOriginalRecords)
		}
		if b.Stats.ForwardingMetadataEncodingErrorPacketProductsKnown {
			out.Stats.ForwardingMetadataEncodingErrorPacketProducts = proto.Uint64(b.Stats.ForwardingMetadataEncodingErrorPacketProducts)
		}
		if b.Stats.NativeOriginalConversionFailedAttemptsKnown {
			out.Stats.NativeOriginalConversionFailedAttempts = proto.Uint64(b.Stats.NativeOriginalConversionFailedAttempts)
		}
		if b.Stats.NativeSIPMetadataRetentionRefusedPacketProductsKnown {
			out.Stats.NativeSipMetadataRetentionRefusedPacketProducts = proto.Uint64(b.Stats.NativeSIPMetadataRetentionRefusedPacketProducts)
		}
		if b.Stats.ApplicationFilterRejectedPacketProductsKnown {
			out.Stats.ApplicationFilterRejectedPacketProducts = proto.Uint64(b.Stats.ApplicationFilterRejectedPacketProducts)
		}
		if b.Stats.CaptureQueueDestinationRefusedPacketProductsKnown {
			out.Stats.CaptureQueueDestinationRefusedPacketProducts = proto.Uint64(b.Stats.CaptureQueueDestinationRefusedPacketProducts)
		}
		if b.Stats.CaptureQueueShutdownRefusedPacketProductsKnown {
			out.Stats.CaptureQueueShutdownRefusedPacketProducts = proto.Uint64(b.Stats.CaptureQueueShutdownRefusedPacketProducts)
		}
		if b.Stats.BestEffortHandedOffPacketProductsKnown {
			out.Stats.BestEffortHandedOffPacketProducts = proto.Uint64(b.Stats.BestEffortHandedOffPacketProducts)
		}
		if b.Stats.RawDestinationRefusedPacketProductsKnown {
			out.Stats.RawDestinationRefusedPacketProducts = proto.Uint64(b.Stats.RawDestinationRefusedPacketProducts)
		}
		if b.Stats.SelectedPacketProductsKnown {
			out.Stats.SelectedPacketProducts = proto.Uint64(b.Stats.SelectedPacketProducts)
		}
		if b.Stats.SendErrorPacketProductsKnown {
			out.Stats.SendErrorPacketProducts = proto.Uint64(b.Stats.SendErrorPacketProducts)
		}
		if b.Stats.ForwardingRepresentationRefusedPacketProductsKnown {
			out.Stats.ForwardingRepresentationRefusedPacketProducts = proto.Uint64(b.Stats.ForwardingRepresentationRefusedPacketProducts)
		}
		if b.Stats.BestEffortNoStreamPacketProductsKnown {
			out.Stats.BestEffortNoStreamPacketProducts = proto.Uint64(b.Stats.BestEffortNoStreamPacketProducts)
		}
		if b.Stats.BestEffortEncodingErrorPacketProductsKnown {
			out.Stats.BestEffortEncodingErrorPacketProducts = proto.Uint64(b.Stats.BestEffortEncodingErrorPacketProducts)
		}
		if b.Stats.BestEffortDiskWriteFailedPacketProductsKnown {
			out.Stats.BestEffortDiskWriteFailedPacketProducts = proto.Uint64(b.Stats.BestEffortDiskWriteFailedPacketProducts)
		}
		if b.Stats.BestEffortDiskCapacityRefusedPacketProductsKnown {
			out.Stats.BestEffortDiskCapacityRefusedPacketProducts = proto.Uint64(b.Stats.BestEffortDiskCapacityRefusedPacketProducts)
		}
		if b.Stats.DnsAnalysisLostOriginalRecordsKnown {
			out.Stats.DnsAnalysisLostOriginalRecords = proto.Uint64(b.Stats.DnsAnalysisLostOriginalRecords)
		}
		if b.Stats.PacketAnalysisLostOriginalRecordsKnown {
			out.Stats.PacketAnalysisLostOriginalRecords = proto.Uint64(b.Stats.PacketAnalysisLostOriginalRecords)
		}
		if b.Stats.BestEffortDiskReplayDiscardedPacketProductsKnown {
			out.Stats.BestEffortDiskReplayDiscardedPacketProducts = proto.Uint64(b.Stats.BestEffortDiskReplayDiscardedPacketProducts)
		}
		if b.Stats.ForwardingPayloadRefusedPacketProductsKnown {
			out.Stats.ForwardingPayloadRefusedPacketProducts = proto.Uint64(b.Stats.ForwardingPayloadRefusedPacketProducts)
		}
		if b.Stats.ForwardingMetadataRefusedPacketProductsKnown {
			out.Stats.ForwardingMetadataRefusedPacketProducts = proto.Uint64(b.Stats.ForwardingMetadataRefusedPacketProducts)
		}
		if b.Stats.BestEffortDiskReplayDiscardedUnknownRecordsKnown {
			out.Stats.BestEffortDiskReplayDiscardedUnknownRecords = proto.Uint64(b.Stats.BestEffortDiskReplayDiscardedUnknownRecords)
		}
		if b.Stats.BestEffortDiskShutdownDiscardedUnknownRecordsKnown {
			out.Stats.BestEffortDiskShutdownDiscardedUnknownRecords = proto.Uint64(b.Stats.BestEffortDiskShutdownDiscardedUnknownRecords)
		}
		if b.Stats.BestEffortDiskRetirementDiscardedUnknownRecordsKnown {
			out.Stats.BestEffortDiskRetirementDiscardedUnknownRecords = proto.Uint64(b.Stats.BestEffortDiskRetirementDiscardedUnknownRecords)
		}
		if b.Stats.SelectionRevalidationRejectedPacketProductsKnown {
			out.Stats.SelectionRevalidationRejectedPacketProducts = proto.Uint64(b.Stats.SelectionRevalidationRejectedPacketProducts)
		}
		if b.Stats.CaptureQueueRetiredPacketProductsKnown {
			out.Stats.CaptureQueueRetiredPacketProducts = proto.Uint64(b.Stats.CaptureQueueRetiredPacketProducts)
		}
		if b.Stats.ShutdownDiscardedPacketProductsKnown {
			out.Stats.ShutdownDiscardedPacketProducts = proto.Uint64(b.Stats.ShutdownDiscardedPacketProducts)
		}
		if b.Stats.ManagerRetirementDiscardedPacketProductsKnown {
			out.Stats.ManagerRetirementDiscardedPacketProducts = proto.Uint64(b.Stats.ManagerRetirementDiscardedPacketProducts)
		}
		if b.Stats.RetirementDiscardsKnown {
			out.Stats.RetirementDiscards = proto.Uint64(b.Stats.RetirementDiscards)
		}
	}
	for i, e := range b.Packets {
		p, err := encode(e)
		if err != nil {
			return nil, fmt.Errorf("convert envelope %d: %w", i, err)
		}
		out.Packets = append(out.Packets, p)
	}
	return out, nil
}

func ToCapturedPacket(e *pipeline.PacketEnvelope) (*data.CapturedPacket, error) {
	if e != nil && e.LiveTCPProvenance != nil {
		return nil, packetwire.ErrLiveTCPOriginalsUnsupported
	}
	return capturedPacket(e, true)
}

// CapturedPacketCarrier exposes annotations to local analyzer integrations while
// borrowing immutable packet bytes from the supplied envelope. Its Data remains
// valid only while that local owner is retained. Transport writers must use
// ToCapturedPacket to obtain an independently owned packet.
func CapturedPacketCarrier(e *pipeline.PacketEnvelope) (*data.CapturedPacket, error) {
	return capturedPacket(e, false)
}

func capturedPacket(e *pipeline.PacketEnvelope, ownPayload bool) (*data.CapturedPacket, error) {
	return capturedPacketWithTimestamp(e, ownPayload, checkedWireTimestamp)
}

func capturedPacketWithTimestamp(e *pipeline.PacketEnvelope, ownPayload bool, timestamp func(time.Time, bool) (int64, error)) (*data.CapturedPacket, error) {
	return capturedPacketWithTimestampProfile(e, ownPayload, timestamp, false)
}

func capturedPacketWithTimestampProfile(e *pipeline.PacketEnvelope, ownPayload bool, timestamp func(time.Time, bool) (int64, error), exactOffline bool) (*data.CapturedPacket, error) {
	if e == nil {
		return nil, fmt.Errorf("convert packet envelope: nil envelope")
	}
	if err := pipeline.ValidateCaptureEvidence(e); err != nil {
		return nil, fmt.Errorf("encode capture evidence: %w", err)
	}
	captureNs, err := timestamp(e.CaptureTime, e.Source.Kind != pipeline.SourcePCAPReplay)
	if err != nil {
		return nil, fmt.Errorf("encode capture timestamp: %w", err)
	}
	p := &data.CapturedPacket{Data: e.Data, TimestampNs: captureNs, CaptureLength: uint32(e.CaptureLength), OriginalLength: uint32(e.OriginalLength), InterfaceIndex: e.Source.InterfaceIndex, LinkType: uint32(e.LinkType), InterfaceName: e.Source.InterfaceName, MatchedFilterIds: append([]string(nil), e.MatchedFilterIDs...), DirectMatchedFilterIds: append([]string(nil), e.DirectMatchedFilterIDs...), InheritedMatchedFilterIds: append([]string(nil), e.InheritedMatchedFilterIDs...), TlsKeys: toTLSKeys(e.TLSKeys)} // #nosec G115 -- pcap lengths and link type are wire fields
	allowSemanticMetadata := true
	if e.Original != nil {
		view, err := packetview.Apply(e.Original.Data(), e.Original.LinkType(), e.Original.Recipe())
		if err != nil {
			return nil, err
		}
		if view.LinkType != e.LinkType || !bytes.Equal(view.Packet.Data(), e.Data) {
			return nil, fmt.Errorf("analysis view differs from original packet recipe")
		}
		allowSemanticMetadata = view.Status == packetview.Terminal
		if !allowSemanticMetadata {
			p.TlsKeys = nil
		}
		ci := e.Original.CaptureInfo()
		originalNs, err := timestamp(ci.Timestamp, e.Source.Kind != pipeline.SourcePCAPReplay)
		if err != nil {
			return nil, err
		}
		recipe, err := packetwire.RecipeToProto(e.Original.Recipe())
		if err != nil {
			return nil, err
		}
		p.Data, p.LinkType, p.TimestampNs = e.Original.Data(), uint32(e.Original.LinkType()), originalNs
		p.CaptureLength, p.OriginalLength, p.PacketViewRecipe = uint32(ci.CaptureLength), uint32(ci.Length), recipe
	}
	if ownPayload {
		p.Data = append([]byte(nil), p.Data...)
	}
	p.CaptureSelectionProof = append([]byte(nil), e.CaptureSelectionProof...)
	if e.LearnedCaptureEvidence != nil {
		p.LearnedCaptureEvidence = proto.Clone(e.LearnedCaptureEvidence).(*learnedevidence.LearnedCaptureEvidence)
	}
	p.ObservationDomain, p.ObservationDomainKnown = e.Source.ObservationDomain, e.Source.ObservationDomainKnown
	if e.RADIUS != nil {
		if !e.RADIUS.Capture.Timestamp.Equal(e.CaptureTime) || e.RADIUS.Capture.LinkType != e.LinkType || e.RADIUS.Capture.CapturedLength != e.CaptureLength || e.RADIUS.Capture.OriginalLength != e.OriginalLength {
			return nil, fmt.Errorf("RADIUS capture metadata differs from packet envelope")
		}
		omitRADIUS := false
		if exactOffline {
			if err := radius.ValidateNativeProvenance(e.RADIUS); err != nil {
				return nil, fmt.Errorf("encode exact RADIUS provenance: %w", err)
			}
			if !bytes.Equal(e.RADIUS.Packet, e.Data) {
				return nil, fmt.Errorf("RADIUS observation differs from effective packet bytes")
			}
			missing := e.Source.PacketProvenance != nil && e.Source.PacketProvenance.Context.TimestampMissing
			omitRADIUS = RADIUSWireTimes(e.RADIUS, missing) != nil
		}
		if !omitRADIUS {
			// Request-first-seen has its own legacy nanosecond axis. A response
			// captured in range may still refer to a native request outside that range.
			if e.RADIUS.Association.Status == radius.AssociationRequest || e.RADIUS.Association.Status == radius.AssociationUnique {
				ns, err := checkedWireTimestamp(e.RADIUS.Association.RequestFirstSeen, false)
				if err != nil {
					return nil, fmt.Errorf("encode RADIUS request timestamp: %w", err)
				}
				if ns == 0 {
					return nil, fmt.Errorf("encode RADIUS request timestamp: epoch collides with unavailable wire timestamp")
				}
			}
			p.Radius = RADIUSToProto(e.RADIUS)
			verification := p
			if exactOffline {
				// The annotation describes the effective analysis view. Physical time and
				// bytes remain on the original record and its checked file sidecar.
				verification = &data.CapturedPacket{Data: e.Data, TimestampNs: packetwire.OfflineLegacyTimestamp(e.CaptureTime), CaptureLength: uint32(e.CaptureLength), OriginalLength: uint32(e.OriginalLength), LinkType: uint32(e.LinkType), Radius: p.Radius}
			}
			if _, err := RADIUSFromProto(verification); err != nil {
				return nil, fmt.Errorf("encode RADIUS provenance: %w", err)
			}
		}
	}
	if e.Metadata != nil && allowSemanticMetadata {
		if e.Metadata.Encoding != pipeline.MetadataProtobuf {
			return nil, fmt.Errorf("convert metadata: unsupported encoding %d", e.Metadata.Encoding)
		}
		p.Metadata = &data.PacketMetadata{}
		if err := proto.Unmarshal(e.Metadata.Payload, p.Metadata); err != nil {
			return nil, fmt.Errorf("decode packet metadata: %w", err)
		}
	}
	return p, nil
}

func cloneMap(in map[string]string) map[string]string {
	if in == nil {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

// The packet wire format uses signed nanoseconds. The domain envelope and
// offline readers support a wider seconds+nanos range; never wrap those dates.
func checkedWireTimestamp(t time.Time, missingZero bool) (int64, error) {
	if missingZero && t.IsZero() {
		return 0, nil
	}
	ns := t.UnixNano()
	if !time.Unix(0, ns).Equal(t) {
		return 0, fmt.Errorf("timestamp is outside the signed nanosecond wire range")
	}
	return ns, nil
}

func unixNano(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixNano()
}

func fromTLSKeys(k *data.TLSSessionKeys) *pipeline.TLSSessionKeys {
	if k == nil {
		return nil
	}
	return &pipeline.TLSSessionKeys{ClientRandom: append([]byte(nil), k.ClientRandom...), ServerRandom: append([]byte(nil), k.ServerRandom...), PreMasterSecret: append([]byte(nil), k.PreMasterSecret...), ClientHandshakeSecret: append([]byte(nil), k.ClientHandshakeTrafficSecret...), ServerHandshakeSecret: append([]byte(nil), k.ServerHandshakeTrafficSecret...), ClientTrafficSecret0: append([]byte(nil), k.ClientTrafficSecret_0...), ServerTrafficSecret0: append([]byte(nil), k.ServerTrafficSecret_0...), ExporterSecret: append([]byte(nil), k.ExporterSecret...), EarlyExporterSecret: append([]byte(nil), k.EarlyExporterSecret...), ClientEarlyTrafficSecret: append([]byte(nil), k.ClientEarlyTrafficSecret...), TLSVersion: k.TlsVersion, CipherSuite: k.CipherSuite, SourceIP: k.SrcIp, SourcePort: k.SrcPort, DestinationIP: k.DstIp, DestinationPort: k.DstPort}
}
func toTLSKeys(k *pipeline.TLSSessionKeys) *data.TLSSessionKeys {
	if k == nil {
		return nil
	}
	return &data.TLSSessionKeys{ClientRandom: append([]byte(nil), k.ClientRandom...), ServerRandom: append([]byte(nil), k.ServerRandom...), PreMasterSecret: append([]byte(nil), k.PreMasterSecret...), ClientHandshakeTrafficSecret: append([]byte(nil), k.ClientHandshakeSecret...), ServerHandshakeTrafficSecret: append([]byte(nil), k.ServerHandshakeSecret...), ClientTrafficSecret_0: append([]byte(nil), k.ClientTrafficSecret0...), ServerTrafficSecret_0: append([]byte(nil), k.ServerTrafficSecret0...), ExporterSecret: append([]byte(nil), k.ExporterSecret...), EarlyExporterSecret: append([]byte(nil), k.EarlyExporterSecret...), ClientEarlyTrafficSecret: append([]byte(nil), k.ClientEarlyTrafficSecret...), TlsVersion: k.TLSVersion, CipherSuite: k.CipherSuite, SrcIp: k.SourceIP, SrcPort: k.SourcePort, DstIp: k.DestinationIP, DstPort: k.DestinationPort}
}
