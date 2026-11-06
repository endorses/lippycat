// Package eventloss defines independently receipted event loss carriers. These
// receipts never authorize ordered event acknowledgement or custody retirement.
package eventloss

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"

	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/events/protoadapter"
	"google.golang.org/protobuf/proto"
)

const Version uint32 = 1
const GenerationBytes = 32

func ValidateSelection(version uint32, generation []byte) error {
	if version == 0 && len(generation) == 0 {
		return nil
	}
	if version != Version || len(generation) != GenerationBytes {
		return errors.New("invalid independent event loss reporting selection")
	}
	return nil
}

// Encode preserves the original batch identity and exact loss ranges; it never
// strips ordinary events to fabricate a loss-only replacement.
func Encode(batch *eventsv1.ProtocolEventBatch) ([]byte, [sha256.Size]byte, error) {
	if err := validateCarrier(batch); err != nil {
		return nil, [sha256.Size]byte{}, err
	}
	payload, err := proto.MarshalOptions{Deterministic: true}.Marshal(batch)
	if err != nil {
		return nil, [sha256.Size]byte{}, err
	}
	return payload, sha256.Sum256(payload), nil
}

func validateCarrier(batch *eventsv1.ProtocolEventBatch) error {
	if batch == nil || len(batch.Events) != 0 || len(batch.GetStats().GetLosses()) == 0 {
		return errors.New("independent event report requires an original loss-only batch")
	}
	if batch.SemanticProfileRevision != 1 {
		return errors.New("unsupported independent event loss semantic profile")
	}
	if err := protoadapter.ValidateBatch(batch); err != nil {
		return fmt.Errorf("invalid independent event loss carrier: %w", err)
	}
	return nil
}

func Decode(payload, digest []byte) (*eventsv1.ProtocolEventBatch, error) {
	if len(payload) == 0 || len(payload) > protoadapter.MaxEncodedBatchBytes || len(digest) != sha256.Size {
		return nil, errors.New("invalid independent event loss encoding size")
	}
	hash := sha256.Sum256(payload)
	if !bytes.Equal(hash[:], digest) {
		return nil, errors.New("independent event loss digest mismatch")
	}
	batch := &eventsv1.ProtocolEventBatch{}
	if err := proto.Unmarshal(payload, batch); err != nil {
		return nil, errors.New("invalid independent event loss encoding")
	}
	canonical, _, err := Encode(batch)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(payload, canonical) {
		return nil, errors.New("independent event loss encoding is not canonical")
	}
	return batch, nil
}

func ValidateReceipt(request *management.EventLossReportRequest, receipt *management.EventLossReportReceipt) error {
	if request == nil || request.Version != Version || request.SourceNodeId == "" || request.ProducerSessionId == "" || request.BatchSequence == 0 ||
		len(request.BatchSha256) != sha256.Size || ValidateSelection(request.Version, request.RegistrationGeneration) != nil ||
		(request.IngressProfile != uint32(eventsv1.IngressProfile_INGRESS_PROFILE_RELIABLE) && request.IngressProfile != uint32(eventsv1.IngressProfile_INGRESS_PROFILE_MEMORY_ONLY)) ||
		receipt == nil || len(receipt.ProtoReflect().GetUnknown()) != 0 || receipt.Version != Version ||
		receipt.SourceNodeId != request.SourceNodeId || receipt.ProducerSessionId != request.ProducerSessionId || receipt.BatchSequence != request.BatchSequence ||
		!bytes.Equal(receipt.BatchSha256, request.BatchSha256) || !bytes.Equal(receipt.RegistrationGeneration, request.RegistrationGeneration) ||
		receipt.IngressProfile != request.IngressProfile || receipt.Durable != (request.IngressProfile == uint32(eventsv1.IngressProfile_INGRESS_PROFILE_RELIABLE)) {
		return errors.New("independent event loss receipt does not match the report contract")
	}
	return nil
}

// Reporter binds every report and receipt to one accepted registration. The
// resulting callback is safe to retain on that stream attempt only.
func Reporter(client management.ManagementServiceClient, sender string, generation []byte, profile uint32) func(context.Context, *eventsv1.ProtocolEventBatch) error {
	generation = bytes.Clone(generation)
	return func(ctx context.Context, batch *eventsv1.ProtocolEventBatch) error {
		if client == nil || sender == "" || ValidateSelection(Version, generation) != nil ||
			(profile != uint32(eventsv1.IngressProfile_INGRESS_PROFILE_MEMORY_ONLY) && profile != uint32(eventsv1.IngressProfile_INGRESS_PROFILE_RELIABLE)) {
			return errors.New("invalid independent event loss reporter contract")
		}
		payload, digest, err := Encode(batch)
		if err != nil {
			return err
		}
		request := &management.EventLossReportRequest{Version: Version, SenderNodeId: sender, RegistrationGeneration: bytes.Clone(generation),
			SourceNodeId: batch.SourceNodeId, ProducerSessionId: batch.ProducerSessionId, BatchSequence: batch.BatchSequence,
			EncodedBatch: payload, BatchSha256: digest[:], IngressProfile: profile}
		receipt, err := client.ReportEventLosses(ctx, request)
		if err != nil {
			return err
		}
		return ValidateReceipt(request, receipt)
	}
}
