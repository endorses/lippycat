//go:build tui || all

package tui

import (
	tea "github.com/charmbracelet/bubbletea"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/tui/components"
	"github.com/endorses/lippycat/internal/pkg/types"
)

var _ types.PacketBatchReportsHandler = (*TUIEventHandler)(nil)

type PacketBatchReportsMsg struct {
	Reports       *management.PacketBatchReportSet
	ProcessorAddr string
}

func (h *TUIEventHandler) OnPacketBatchReports(reports *management.PacketBatchReportSet, processorAddr string) {
	if h.program != nil {
		h.program.Send(PacketBatchReportsMsg{Reports: types.ClonePacketBatchReports(reports), ProcessorAddr: processorAddr})
	}
}

func (m Model) handlePacketBatchReportsMsg(msg PacketBatchReportsMsg) (Model, tea.Cmd) {
	proc, ok := m.connectionMgr.Processors[msg.ProcessorAddr]
	if !ok {
		return m, nil
	}
	proc.PacketBatchReports = types.ClonePacketBatchReports(msg.Reports)
	processors := m.getProcessorInfoList()
	m.uiState.NodesView.SetProcessors(processors)
	var hunters []components.HunterInfo
	for _, values := range m.connectionMgr.HuntersByProcessor {
		hunters = append(hunters, values...)
	}
	m.uiState.StatisticsView.UpdateDistributedStats(hunters, processors)
	return m, nil
}
