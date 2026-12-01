//go:build tui || all

package tui

import (
	tea "github.com/charmbracelet/bubbletea"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/tui/components"
	"github.com/endorses/lippycat/internal/pkg/types"
)

var _ types.PacketWorkCountersHandler = (*TUIEventHandler)(nil)
var _ types.RawPacketReceiverCountersHandler = (*TUIEventHandler)(nil)

type PacketWorkCountersMsg struct {
	Counters      *management.PacketWorkCounters
	ProcessorAddr string
}

func (h *TUIEventHandler) OnPacketWorkCounters(value *management.PacketWorkCounters, addr string) {
	if h.program != nil {
		h.program.Send(PacketWorkCountersMsg{Counters: types.ClonePacketWorkCounters(value), ProcessorAddr: addr})
	}
}
func (m Model) handlePacketWorkCountersMsg(msg PacketWorkCountersMsg) (Model, tea.Cmd) {
	proc, ok := m.connectionMgr.Processors[msg.ProcessorAddr]
	if !ok {
		return m, nil
	}
	proc.PacketWorkCounters = types.ClonePacketWorkCounters(msg.Counters)
	return m.refreshProcessorCounters()
}

type RawPacketReceiverCountersMsg struct {
	Counters      *management.RawPacketReceiverCounters
	ProcessorAddr string
}

func (h *TUIEventHandler) OnRawPacketReceiverCounters(value *management.RawPacketReceiverCounters, addr string) {
	if h.program != nil {
		h.program.Send(RawPacketReceiverCountersMsg{Counters: types.CloneRawPacketReceiverCounters(value), ProcessorAddr: addr})
	}
}

func (m Model) handleRawPacketReceiverCountersMsg(msg RawPacketReceiverCountersMsg) (Model, tea.Cmd) {
	proc, ok := m.connectionMgr.Processors[msg.ProcessorAddr]
	if !ok {
		return m, nil
	}
	proc.RawPacketReceiver = types.CloneRawPacketReceiverCounters(msg.Counters)
	return m.refreshProcessorCounters()
}

func (m Model) refreshProcessorCounters() (Model, tea.Cmd) {
	processors := m.getProcessorInfoList()
	m.uiState.NodesView.SetProcessors(processors)
	var hunters []components.HunterInfo
	for _, h := range m.connectionMgr.HuntersByProcessor {
		hunters = append(hunters, h...)
	}
	m.uiState.StatisticsView.UpdateDistributedStats(hunters, processors)
	return m, nil
}
