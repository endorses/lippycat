package voip

import (
	"context"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"math"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
	sharedsip "github.com/endorses/lippycat/internal/pkg/sip"
	"github.com/endorses/lippycat/internal/pkg/sipflow"
	"github.com/google/gopacket/layers"
)

type sniffSelectionStore struct {
	mark   bool
	buffer *BufferManager
}

func (s sniffSelectionStore) Selected(callID string) bool {
	return s.buffer != nil && s.buffer.IsCallMatched(callID)
}

func (s sniffSelectionStore) MarkSelected(callID string) {
	if s.mark && s.buffer != nil {
		cost, err := s.SelectionRetentionCost(callID)
		if err != nil {
			s.buffer.retentionError(err)
			return
		}
		lease, err := s.buffer.sipRetention.TryReserve(cost.Payload, cost.Metadata)
		if err != nil {
			s.buffer.retentionError(err)
			return
		}
		defer lease.Release()
		s.buffer.retentionError(s.MarkSelectedRetained(callID, lease))
	}
}

func (s sniffSelectionStore) SelectionRetentionCost(callID string) (sipflow.RetentionCost, error) {
	if !s.mark || s.buffer == nil {
		return sipflow.RetentionCost{}, nil
	}
	return s.buffer.SelectionRetentionCost(callID)
}
func (s sniffSelectionStore) MarkSelectedRetained(callID string, lease *sipretention.Lease) error {
	if !s.mark || s.buffer == nil {
		return nil
	}
	return s.buffer.markSelectedRetained(callID, lease)
}

// Sniff retains the decision for the buffer manager's bounded TTL. This keeps
// final responses selected after a BYE/CANCEL request, matching legacy output.
func (sniffSelectionStore) Forget(string) {}

type sniffRegistry struct {
	tracker    *CallTracker
	markBuffer bool
	buffer     *BufferManager
}

func (r sniffRegistry) RetentionPlan(result pipeline.SIPResult) (sipflow.RegistryRetention, error) {
	cost, err := r.tracker.SIPRetentionPlan(result)
	if err != nil {
		return sipflow.RegistryRetention{}, err
	}
	if uint64(len(result.SDP)) > (math.MaxUint64-cost.Metadata)/33 {
		return sipflow.RegistryRetention{}, sipretention.ErrTooLarge
	}
	cost.Metadata += 33 * uint64(len(result.SDP))
	if r.markBuffer && r.buffer != nil {
		metadata := CallMetadata{CallID: result.CallID, From: result.From, To: result.To, FromTag: result.FromTag, ToTag: result.ToTag, PAssertedIdentity: result.PAssertedIdentity, Method: result.Method, CSeqMethod: result.CSeqMethod}
		bufferCost, err := r.buffer.bufferStateCost(result.CallID, &metadata, "")
		if err != nil {
			return sipflow.RegistryRetention{}, err
		}
		if err := cost.Add(bufferCost); err != nil {
			return sipflow.RegistryRetention{}, err
		}
	}
	return sipflow.RegistryRetention{State: cost}, nil
}
func (r sniffRegistry) Observe(result pipeline.SIPResult) (sipflow.RegistryObservation, error) {
	plan, err := r.RetentionPlan(result)
	if err != nil {
		return sipflow.RegistryObservation{}, err
	}
	lease, err := r.tracker.config.SIPRetention.TryReserve(plan.State.Payload, plan.State.Metadata)
	if err != nil {
		return sipflow.RegistryObservation{}, err
	}
	defer lease.Release()
	return r.ObserveRetained(result, sipflow.RegistryLeases{State: lease})
}
func (r sniffRegistry) ObserveRetained(result pipeline.SIPResult, leases sipflow.RegistryLeases) (sipflow.RegistryObservation, error) {
	trackerState, err := leases.State.Retain()
	if err != nil {
		return sipflow.RegistryObservation{}, err
	}
	var bufferState, selection *sipretention.Lease
	if r.markBuffer && r.buffer != nil {
		bufferState, err = leases.State.Retain()
		if err != nil {
			trackerState.Release()
			return sipflow.RegistryObservation{}, err
		}
		selection, err = r.buffer.prepareSelectionRetention(result.CallID)
		if err != nil {
			trackerState.Release()
			bufferState.Release()
			return sipflow.RegistryObservation{}, err
		}
	}
	defer func() { bufferState.Release(); selection.Release() }()
	if err := r.tracker.ObserveOwnedSIP(result, trackerState); err != nil {
		return sipflow.RegistryObservation{}, err
	}
	linkType := layers.LinkTypeEthernet
	if result.Packet != nil && result.Packet.LinkType != 0 {
		linkType = result.Packet.LinkType
	}
	if len(result.SDP) > 0 && BytesContains(result.SDP, []byte("m=audio")) {
		r.tracker.ExtractPortFromSDP(string(result.SDP), result.CallID)
	}
	if r.markBuffer && r.buffer != nil {
		owned, selected := bufferState, selection
		bufferState = nil
		selection = nil
		if err := r.buffer.markCallMatchedOwned(result.CallID, callMetadataFromSIPResult(result), "", linkType, owned, selected); err != nil {
			return sipflow.RegistryObservation{}, err
		}
	} else if r.buffer != nil {
		r.buffer.bindMatchedLifetime(result.CallID)
	}
	return sipflow.RegistryObservation{}, nil
}

func (sniffRegistry) Complete(string, time.Time) ([]pipeline.CallLifecycleObservation, error) {
	return nil, nil
}

type sniffNeverComplete struct{}

func (sniffNeverComplete) Completes(sharedsip.Event) bool { return false }

type sniffSink struct {
	tracker       *CallTracker
	packetOutputs *pipeline.PacketFanout
}

const (
	sniffSIPSinkName  = "sniff-output"
	sniffSIPQueueSize = 256
)

func (s sniffSink) HandleSIP(_ context.Context, input sipflow.SinkInput) pipeline.Result {
	pkt, ok := input.Attachment.(capture.PacketInfo)
	if !ok || pkt.Packet == nil {
		return pipeline.Result{Outcome: pipeline.OutcomePermanentFailure}
	}
	if s.packetOutputs != nil {
		env := captureadapter.FromPacketInfo(pkt, pipeline.SourceLiveCapture)
		for _, result := range s.packetOutputs.Dispatch(context.Background(), env) {
			if result.Result.Outcome != pipeline.OutcomeAccepted {
				return result.Result
			}
		}
	}
	if s.tracker.config.WriteVoIP {
		WriteSIP(s.tracker, input.Result.CallID, pkt.Packet)
	}
	return pipeline.Result{Outcome: pipeline.OutcomeAccepted}
}

func newSniffSIPFlow(tracker *CallTracker, markSelection, updateRegistry bool, buffers ...*BufferManager) *sipflow.Orchestrator {
	return newSniffSIPFlowWithOutputs(tracker, markSelection, updateRegistry, nil, buffers...)
}

func newSniffSIPFlowWithOutputs(tracker *CallTracker, markSelection, updateRegistry bool, outputs *pipeline.PacketFanout, buffers ...*BufferManager) *sipflow.Orchestrator {
	var buffer *BufferManager
	if len(buffers) > 0 {
		buffer = buffers[0]
	} else {
		buffer = globalBufferMgr
	}
	if buffer != nil {
		buffer.BindRegistry(tracker.AdmissionRegistry(), tracker.config.MaxEndpointsPerCall)
		tracker.sdpReporter.Disable()
	}
	cfg := sipflow.Config{
		SelectionStore: sniffSelectionStore{mark: markSelection, buffer: buffer},
		Completion:     sniffNeverComplete{},
	}
	if tracker.config != nil {
		cfg.SIPRetention = tracker.config.SIPRetention
		cfg.OnSIPRetentionError = tracker.config.OnSIPRetentionError
	}
	if updateRegistry {
		cfg.Registry = sniffRegistry{tracker: tracker, markBuffer: true, buffer: buffer}
	}
	flow, err := sipflow.New(cfg)
	if err != nil {
		panic(err)
	}
	if err := flow.RegisterSink(sniffSIPSinkName, sniffSink{tracker: tracker, packetOutputs: outputs}, sniffSIPQueueSize); err != nil {
		panic(err)
	}
	if err := flow.Start(context.Background()); err != nil {
		panic(err)
	}
	return flow
}

func sniffSIPMessage(packet capture.PacketInfo, payload []byte, opts sharedsip.ParseOptions, tracker *CallTracker, markSelection, updateRegistry bool, buffers ...*BufferManager) (*sipflow.Orchestrator, sipflow.ProcessResult) {
	return sniffSIPMessageWithOutputs(packet, payload, opts, tracker, markSelection, updateRegistry, nil, buffers...)
}

func sniffSIPMessageWithOutputs(packet capture.PacketInfo, payload []byte, opts sharedsip.ParseOptions, tracker *CallTracker, markSelection, updateRegistry bool, outputs *pipeline.PacketFanout, buffers ...*BufferManager) (*sipflow.Orchestrator, sipflow.ProcessResult) {
	envelope := &pipeline.PacketEnvelope{LinkType: packet.LinkType}
	if packet.Packet != nil {
		envelope.Data = packet.Packet.Data()
		envelope.CaptureTime = packet.Packet.Metadata().Timestamp
	}
	flow := newSniffSIPFlowWithOutputs(tracker, markSelection, updateRegistry, outputs, buffers...)
	result := flow.Analyze(sipflow.Message{
		Payload:          payload,
		Envelope:         envelope,
		ParseOptions:     opts,
		FilterConfigured: true,
		Match: func(event sharedsip.Event) bool {
			return containsUserInHeaders(event.Headers)
		},
		Validate: func(event sharedsip.Event) error {
			return ValidateCallIDForSecurity(event.CallID)
		},
	})
	return flow, result
}

func callMetadataFromSIPResult(result pipeline.SIPResult) *CallMetadata {
	return &CallMetadata{
		CallID: result.CallID, From: result.From, To: result.To,
		FromTag: result.FromTag, ToTag: result.ToTag,
		PAssertedIdentity: result.PAssertedIdentity, Method: result.Method,
		CSeqMethod: result.CSeqMethod, ResponseCode: uint32(result.ResponseCode),
		SDPBody: string(result.SDP),
	}
}
