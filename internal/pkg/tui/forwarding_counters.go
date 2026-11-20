//go:build tui || all

package tui

import (
	tea "github.com/charmbracelet/bubbletea"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/tui/components"
	"github.com/endorses/lippycat/internal/pkg/types"
)

var _ types.ForwardingCountersHandler = (*TUIEventHandler)(nil)

type ForwardingCountersMsg struct {
	Counters      *management.ForwardingCounters
	ProcessorAddr string
}

func (h *TUIEventHandler) OnForwardingCounters(value *management.ForwardingCounters, addr string) {
	if h.program != nil {
		h.program.Send(ForwardingCountersMsg{Counters: types.CloneForwardingCounters(value), ProcessorAddr: addr})
	}
}
func (m Model) handleForwardingCountersMsg(msg ForwardingCountersMsg) (Model, tea.Cmd) {
	proc, ok := m.connectionMgr.Processors[msg.ProcessorAddr]
	if !ok {
		return m, nil
	}
	proc.ForwardingCounters = types.CloneForwardingCounters(msg.Counters)
	processors := m.getProcessorInfoList()
	m.uiState.NodesView.SetProcessors(processors)
	var hunters []components.HunterInfo
	for _, h := range m.connectionMgr.HuntersByProcessor {
		hunters = append(hunters, h...)
	}
	m.uiState.StatisticsView.UpdateDistributedStats(hunters, processors)
	return m, nil
}
