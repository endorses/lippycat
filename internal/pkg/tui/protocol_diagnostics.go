//go:build tui || all

package tui

import (
	tea "github.com/charmbracelet/bubbletea"
	"github.com/endorses/lippycat/internal/pkg/tui/components"
	"github.com/endorses/lippycat/internal/pkg/types"
)

var _ types.ProtocolDiagnosticsHandler = (*TUIEventHandler)(nil)

type ProtocolDiagnosticsMsg struct {
	Value         types.ProtocolDiagnostics
	ProcessorAddr string
}

func (h *TUIEventHandler) OnProtocolDiagnostics(value types.ProtocolDiagnostics, addr string) {
	if h.program != nil {
		h.program.Send(ProtocolDiagnosticsMsg{Value: value.Clone(), ProcessorAddr: addr})
	}
}

func (m Model) handleProtocolDiagnosticsMsg(msg ProtocolDiagnosticsMsg) (Model, tea.Cmd) {
	proc, ok := m.connectionMgr.Processors[msg.ProcessorAddr]
	if !ok {
		return m, nil
	}
	proc.ProtocolDiagnostics = msg.Value.Clone()
	processors := m.getProcessorInfoList()
	m.uiState.NodesView.SetProcessors(processors)
	var hunters []components.HunterInfo
	for _, h := range m.connectionMgr.HuntersByProcessor {
		hunters = append(hunters, h...)
	}
	m.uiState.StatisticsView.UpdateDistributedStats(hunters, processors)
	return m, nil
}
