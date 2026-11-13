//go:build hunter || all

package packetforwarding

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"google.golang.org/protobuf/proto"
)

var ErrRetirementUnsupported = errors.New("reliable raw session retirement contract is unavailable")

func (s *Stream) matchesSpoolIdentity(id packetspool.Identity) bool {
	return s.identity != nil && id.SourceID == s.identity.SourceId && id.SessionID == s.identity.ProducerSessionId && id.CaptureEpoch == s.identity.CaptureEpoch && id.DestinationID == s.identity.DestinationId && id.AckScope == s.identity.AckScope
}

func retirementStatusError(state packetspool.Status) error {
	if state.Closed {
		return packetspool.ErrClosed
	}
	if state.DurabilityUncertain {
		return packetspool.ErrUncertain
	}
	if state.CleanupError != "" {
		return packetspool.ErrCleanup
	}
	return nil
}

// acceptRetirementLocked runs only after the complete envelope/control contract
// has been validated. Retirement never consumes a batch/loss offer or increments
// their frontiers, acknowledgements or duplicate telemetry.
func (s *Stream) acceptRetirementLocked(receipt *data.RawPacketReceipt, result *data.StreamControl) (*data.StreamControl, error) {
	if s.retirementVersion != packetreceipt.SessionRetirementVersion || receipt.SessionRetirementVersion != s.retirementVersion || receipt.Sequence != 0 || receipt.LossGeneration != 0 || len(receipt.Losses) != 0 || len(receipt.ContentSha256) != 0 {
		return nil, errors.New("invalid raw session retirement receipt contract")
	}
	if !s.retirementExpected && !s.retired || s.expected != nil || s.losses != nil {
		return nil, errors.New("unexpected raw session retirement receipt")
	}
	if err := s.verifier.Verify(receipt, s.identity, nil); err != nil {
		return nil, err
	}
	state := s.spool.Status()
	if !s.matchesSpoolIdentity(state.Identity) {
		return nil, packetspool.ErrIdentity
	}
	if err := retirementStatusError(state); err != nil {
		return nil, err
	}
	if !state.RetirementRequested || state.PendingRecords != 0 || state.PendingLosses != 0 || state.AckedSequence != state.LastSequence {
		return nil, errors.New("raw retirement receipt preceded settled production")
	}
	if err := s.spool.ConfirmRetirement(state.Identity); err != nil {
		return nil, fmt.Errorf("commit verified raw session retirement: %w", err)
	}
	advanced := !s.retired
	s.retired, s.retirementExpected = true, false
	s.lastRetirementReceipt = proto.Clone(receipt).(*data.RawPacketReceipt)
	s.flow = result.FlowControl
	if advanced {
		select {
		case s.changed <- struct{}{}:
		default:
		}
	}
	return result, nil
}

// sendRetirement is called only by SendNext's existing sole wire sender after
// all ordinary custody has settled. Data PAUSE/pacing never holds this control.
func (s *Stream) sendRetirement(ctx context.Context, receiptTimeout time.Duration, state packetspool.Status) error {
	if !s.matchesSpoolIdentity(state.Identity) {
		return packetspool.ErrIdentity
	}
	if err := retirementStatusError(state); err != nil {
		return err
	}
	s.mu.Lock()
	if !s.ready || s.retirementVersion != packetreceipt.SessionRetirementVersion {
		s.mu.Unlock()
		return ErrRetirementUnsupported
	}
	if s.expected != nil || s.losses != nil || !state.RetirementRequested || state.PendingRecords != 0 || state.PendingLosses != 0 || state.AckedSequence != state.LastSequence {
		s.mu.Unlock()
		return errors.New("raw retirement offer preceded settled custody")
	}
	s.retirementExpected = true
	s.mu.Unlock()
	message := &data.ReliablePacketMessage{ProtocolVersion: packetreceipt.ProtocolVersion, Identity: s.identity, RetireSession: true}
	if err := s.boundedSend(receiptTimeout, func() error { return s.ReliablePacketService_StreamReliablePacketsClient.Send(message) }); err != nil {
		return err
	}
	ackCtx, cancel := context.WithTimeout(ctx, receiptTimeout)
	defer cancel()
	for {
		s.mu.Lock()
		retired := s.retired
		s.mu.Unlock()
		if retired {
			return nil
		}
		select {
		case <-ackCtx.Done():
			return ackCtx.Err()
		case <-s.changed:
		}
	}
}
