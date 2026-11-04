//go:build tui || all

package tui

import (
	tea "github.com/charmbracelet/bubbletea"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/tui/components"
	"github.com/endorses/lippycat/internal/pkg/types"
	"google.golang.org/protobuf/proto"
)

// TUIEventHandler adapts types.EventHandler to Bubbletea's tea.Program
// This bridges the gap between the infrastructure layer (remotecapture)
// and the presentation layer (TUI) without creating a dependency violation.
type TUIEventHandler struct {
	program         *tea.Program
	localPacketSink func([]types.PacketDisplay)
	localEventSink  func(types.EventBatch)
	pendingEvents   *pendingLocalEventBuffer
}

// newLocalTUIEventHandler publishes local capture packets through the same
// EventHandler boundary as remote capture. Local delivery uses the bridge's
// bounded pending store so a slow Bubble Tea update loop cannot block capture.
func newLocalTUIEventHandler(program *tea.Program, preserveAll bool) *TUIEventHandler {
	return &TUIEventHandler{
		program: program,
		localPacketSink: func(packets []types.PacketDisplay) {
			pendingPackets.addPackets(packets, preserveAll)
		},
	}
}

// NewTUIEventHandler creates a new TUI event handler
func NewTUIEventHandler(program *tea.Program) *TUIEventHandler {
	return newRemoteTUIEventHandler(program, &pendingLocalEventBuffer{})
}

// newRemoteTUIEventHandler shares the model's bounded pull queue. Event arrivals
// never send Bubble Tea messages: the regular model tick drains this queue.
func newRemoteTUIEventHandler(program *tea.Program, pending *pendingLocalEventBuffer) *TUIEventHandler {
	return &TUIEventHandler{program: program, pendingEvents: pending}
}

// DrainEventBatches returns ordered deliveries for one UI tick. Delivery
// boundaries are retained because stream cursors and loss records belong to
// their original batch.
func (h *TUIEventHandler) DrainEventBatches() []types.EventBatch {
	if h.pendingEvents == nil {
		return nil
	}
	return h.pendingEvents.drain(50)
}

// OnPacketBatch sends PacketBatchMsg to TUI
func (h *TUIEventHandler) OnPacketBatch(packets []types.PacketDisplay) {
	if h.localPacketSink != nil {
		h.localPacketSink(packets)
		return
	}
	if h.program != nil {
		// Convert to components.PacketDisplay (which is now an alias)
		// and send as PacketBatchMsg
		h.program.Send(PacketBatchMsg{Packets: packets})
	}
}

// OnEventBatch queues normalized protocol events without triggering a render.
func (h *TUIEventHandler) OnEventBatch(batch types.EventBatch) {
	if h.localEventSink != nil {
		h.localEventSink(batch)
		return
	}
	if h.pendingEvents != nil {
		h.pendingEvents.addBatch(batch)
	}
}

var _ types.EventHandler = (*TUIEventHandler)(nil)
var _ types.MediaAdmissionStatusHandler = (*TUIEventHandler)(nil)

// OnHunterStatus sends HunterStatusMsg to TUI
func (h *TUIEventHandler) OnHunterStatus(hunters []types.HunterInfo, processorID string, processorStatus management.ProcessorStatus, processorAddr string, upstreamProcessor string) {
	if h.program != nil {
		// Convert to components.HunterInfo (which is now an alias)
		// and send as HunterStatusMsg
		h.program.Send(HunterStatusMsg{
			Hunters:           types.CloneHunterTelemetrySnapshots(hunters),
			ProcessorID:       processorID,
			ProcessorStatus:   processorStatus,
			ProcessorAddr:     processorAddr,
			UpstreamProcessor: upstreamProcessor,
		})
	}
}

// OnCallUpdate sends CallUpdateMsg to TUI
func (h *TUIEventHandler) OnCallUpdate(calls []types.CallInfo) {
	if h.program != nil {
		h.program.Send(CallUpdateMsg{Calls: calls})
	}
}

// OnCorrelatedCallUpdate sends CorrelatedCallUpdateMsg to TUI
func (h *TUIEventHandler) OnCorrelatedCallUpdate(correlatedCalls []types.CorrelatedCallInfo) {
	if h.program != nil {
		h.program.Send(CorrelatedCallUpdateMsg{CorrelatedCalls: correlatedCalls})
	}
}

// OnDisconnect sends ProcessorDisconnectedMsg to TUI
func (h *TUIEventHandler) OnDisconnect(address string, err error) {
	if h.program != nil {
		h.program.Send(ProcessorDisconnectedMsg{
			Address: address,
			Error:   err,
		})
	}
}

// OnTopologyUpdate sends TopologyUpdateMsg to TUI
func (h *TUIEventHandler) OnTopologyUpdate(update *management.TopologyUpdate, processorAddr string) {
	if h.program != nil {
		h.program.Send(TopologyUpdateMsg{
			Update:        update,
			ProcessorAddr: processorAddr,
		})
	}
}

// PacketBatchMsg is sent when multiple packets are captured
type PacketBatchMsg struct {
	Packets []components.PacketDisplay
}

// EventBatchMsg is kept separate from PacketBatchMsg: normalized events are
// not packet display records and have independent loss semantics.
type EventBatchMsg struct {
	Batch types.EventBatch
	// Batches coalesces a tick's deliveries into one message without flattening
	// stream cursors, losses, or compatibility omissions across boundaries.
	Batches []types.EventBatch
	// Local distinguishes batches produced by the active watch live/file
	// runtime from remote processor subscriptions.
	Local bool
}

// HunterStatusMsg is sent with hunter status updates from remote processor
type HunterStatusMsg struct {
	Hunters           []components.HunterInfo
	ProcessorID       string
	ProcessorStatus   management.ProcessorStatus
	ProcessorAddr     string // Address of the processor that sent this status
	UpstreamProcessor string // Address of processor's upstream (if hierarchical)
}

// CallUpdateMsg is sent with updated call state
type CallUpdateMsg struct {
	Calls []types.CallInfo
}

// CorrelatedCallUpdateMsg is sent with correlated call updates
type CorrelatedCallUpdateMsg struct {
	CorrelatedCalls []types.CorrelatedCallInfo
}

// ProcessorDisconnectedMsg is sent when a processor connection is lost
type ProcessorDisconnectedMsg struct {
	Address string
	Error   error
}

// TopologyReceivedMsg is sent when topology is fetched from a processor
type TopologyReceivedMsg struct {
	Address  string
	Topology *management.ProcessorNode
}

// TopologyUpdateMsg is sent when a topology update is received from a processor
type TopologyUpdateMsg struct {
	Update        *management.TopologyUpdate
	ProcessorAddr string
}

// OnMediaAdmissionStatus implements the optional remote diagnostics callback.
func (h *TUIEventHandler) OnMediaAdmissionStatus(status *management.MediaAdmissionStatus, processorAddr string) {
	if h.program != nil {
		if status != nil {
			status = proto.Clone(status).(*management.MediaAdmissionStatus)
		}
		h.program.Send(MediaAdmissionStatusMsg{Status: status, ProcessorAddr: processorAddr})
	}
}

type MediaAdmissionStatusMsg struct {
	Status        *management.MediaAdmissionStatus
	ProcessorAddr string
}
