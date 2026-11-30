//go:build tui || all

package tui

import (
	"errors"
	"fmt"
	"path/filepath"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/pcap"
	"github.com/endorses/lippycat/internal/pkg/tui/components"
)

// determineSaveMode returns the save mode (oneshot or streaming)
func (m *Model) determineSaveMode() string {
	if m.captureMode == components.CaptureModeOffline {
		return "oneshot"
	}
	if m.uiState.IsPaused() {
		return "oneshot"
	}
	return "streaming"
}

// proceedWithSave starts the save operation for the given file path
func (m *Model) proceedWithSave(filePath string) tea.Cmd {
	if m.streamingSaves.busy() {
		return m.markError(fmt.Errorf("streaming save is active or still closing"))
	}
	if len(m.packetMarks.records) > 0 {
		return m.startMarkedPacketExport(filePath)
	}
	if m.offlineSession != nil {
		return m.startOfflineExport(filePath)
	}
	// Determine save mode and start save
	mode := m.determineSaveMode()

	if mode == "oneshot" {
		// One-shot save (offline or paused)
		m.uiState.SaveInProgress = true
		// Show info toast
		toastCmd := m.uiState.Toast.ShowWithKey(
			"Saving packets...",
			components.ToastInfo,
			0, // Will be replaced when complete
			components.ToastKeyFileSave,
		)
		// Start save
		saveCmd := m.startOneShotSave(filePath)
		return tea.Batch(toastCmd, saveCmd)
	} else {
		// Streaming save (live/remote)
		return m.startStreamingSave(filePath)
	}
}

// getPacketsToSave returns packets to save based on filter state
func (m *Model) getPacketsToSave() []components.PacketDisplay {
	if m.packetStore.HasFilter() {
		return m.packetStore.GetFilteredPackets()
	}
	return m.packetStore.GetPacketsInOrder()
}

// getFilterFunction returns a filter function for the streaming writer
func (m *Model) getFilterFunction() func(components.PacketDisplay) bool {
	if !m.packetStore.HasFilter() {
		return nil // No filter, save everything
	}

	// Return filter function that checks if packet matches
	filterChain := m.packetStore.FilterChain
	return func(pkt components.PacketDisplay) bool {
		if filterChain == nil {
			return true
		}
		return filterChain.Match(pkt)
	}
}

// startOneShotSave starts a one-shot save operation (offline/paused mode)
func (m *Model) startOneShotSave(filePath string) tea.Cmd {
	if m.offlineSession != nil {
		return m.startOfflineExport(filePath)
	}
	return func() tea.Msg {
		if m.streamingSaves.busy() {
			return SaveCompleteMsg{Path: filePath, Error: fmt.Errorf("streaming save is active or still closing")}
		}
		// Get packets to save
		packets := m.getPacketsToSave()

		if len(packets) == 0 {
			return SaveCompleteMsg{
				Success: false,
				Path:    filePath,
				Error:   fmt.Errorf("no packets to save"),
			}
		}

		config, err := residentSaveConfig(packets)
		if err != nil {
			return SaveCompleteMsg{Path: filePath, Error: err}
		}
		config.FilePath = filePath
		// Preflight all records before opening or replacing the destination.
		writer, err := pcap.NewOneShotWriter(config)
		if err != nil {
			return SaveCompleteMsg{
				Success: false,
				Path:    filePath,
				Error:   fmt.Errorf("failed to create writer: %w", err),
			}
		}

		// Write all packets
		for _, pkt := range packets {
			if err := writer.WritePacket(pkt); err != nil {
				if closeErr := writer.Close(); closeErr != nil {
					logger.Error("Failed to close writer during error cleanup", "error", closeErr, "file", filePath)
				}
				return SaveCompleteMsg{
					Success: false,
					Path:    filePath,
					Error:   fmt.Errorf("failed to write packet: %w", err),
				}
			}
		}

		// Close and get final count
		if err := writer.Close(); err != nil {
			return SaveCompleteMsg{
				Success: false,
				Path:    filePath,
				Error:   fmt.Errorf("failed to close file: %w", err),
			}
		}

		return SaveCompleteMsg{
			Success:      true,
			Path:         filePath,
			PacketsSaved: uint64(writer.PacketCount()),
			Streaming:    false,
		}
	}
}

// startStreamingSave starts a streaming save operation (live/remote mode)
func (m *Model) startStreamingSave(filePath string) tea.Cmd {
	// Get filter function
	filterFunc := m.getFilterFunction()

	packets := m.getPacketsToSave()
	config, err := residentSaveConfig(packets)
	if err != nil {
		return func() tea.Msg { return SaveCompleteMsg{Path: filePath, Error: err} }
	}
	config.FilePath = filePath
	config.SyncInterval = 5 * time.Second
	state, err := m.ensureStreamingSaveOwner().start(filePath, func() (pcap.PcapWriter, error) {
		return pcap.NewStreamingWriter(config, filterFunc)
	})

	if err != nil {
		// Return error immediately
		return func() tea.Msg {
			return SaveCompleteMsg{
				Success: false,
				Path:    filePath,
				Error:   fmt.Errorf("failed to create streaming writer: %w", err),
			}
		}
	}

	// Store writer in model after its joining owner has accepted it.
	writer := state.writer
	m.activeWriter = writer
	m.savePath = filePath
	m.uiState.StreamingSave = true
	m.uiState.Footer.SetStreamingSave(true) // Update footer hint
	m.uiState.Header.SetStreamingSave(true) // Update header status

	// The joining owner includes the retained-packet feeder as well as file I/O.
	go state.feed(packets)

	toast := m.uiState.Toast.ShowWithKey(
		fmt.Sprintf("Recording to %s...", filepath.Base(filePath)),
		components.ToastInfo, components.ToastDurationNormal, components.ToastKeyFileSave,
	)
	return tea.Batch(toast, state.waitFailure)
}

// stopStreamingSave stops the active streaming save
func (m *Model) stopStreamingSave() tea.Cmd {
	if m.activeWriter == nil {
		return nil
	}

	state := m.retireStreamingSave()
	path := m.savePath

	// Closing starts immediately; the command only delivers the joined result.
	return func() tea.Msg {
		err := state.join()
		count := state.writer.PacketCount()

		if err != nil {
			return SaveCompleteMsg{
				Success:        false,
				Path:           path,
				Error:          fmt.Errorf("failed to close file: %w", err),
				Streaming:      true,
				streamingState: state,
			}
		}

		return SaveCompleteMsg{
			Success:        true,
			Path:           path,
			PacketsSaved:   uint64(count),
			Streaming:      true,
			streamingState: state,
		}
	}
}

// residentSaveConfig checks retained records before the output is opened. The
// source's captured bytes determine the required snaplen for known file data.
func residentSaveConfig(packets []components.PacketDisplay) (pcap.Config, error) {
	config := pcap.DefaultConfig()
	if len(packets) > 0 {
		first := packets[0]
		if first.FileFacts != nil || first.Original != nil || first.LinkType != 0 {
			config.LinkType = pcap.PacketDisplayLinkType(first)
			config.LinkTypeKnown = true
		}
	}
	for _, packet := range packets {
		if packet.FileFacts != nil {
			ci, _, err := pcap.PacketDisplayToGopacket(packet)
			if err != nil {
				return config, err
			}
			config.Snaplen = max(config.Snaplen, uint32(ci.CaptureLength))
		}
	}
	for _, packet := range packets {
		if err := pcap.ValidatePacketDisplay(packet, config); err != nil {
			return config, err
		}
	}
	return config, nil
}

// writeStreamingPacket reports terminal record errors on the current UI update.
// A full asynchronous queue remains a transient drop, as on the live path.
func (m *Model) writeStreamingPacket(packet components.PacketDisplay) {
	if m.activeWriter == nil {
		return
	}
	err := m.activeWriter.WritePacket(packet)
	if err == nil || errors.Is(err, pcap.ErrWriteBufferFull) {
		return
	}
	m.retireStreamingSave()
	m.activeWriter = nil
	m.savePath = ""
	m.uiState.StreamingSave = false
	m.uiState.Footer.SetStreamingSave(false)
	m.uiState.Header.SetStreamingSave(false)
	m.uiState.Toast.ShowWithKey(fmt.Sprintf("Recording stopped: %s", err), components.ToastError, 0, components.ToastKeyFileSave)
	// The shared owner retains the writer until Shutdown or a mode switch joins it.
}

func (m Model) handleStreamingSaveFailedMsg(msg streamingSaveFailedMsg) (Model, tea.Cmd) {
	if m.streamingSaves.current() != msg.state {
		return m, nil
	}
	m.retireStreamingSave()
	m.activeWriter = nil
	m.savePath = ""
	m.uiState.StreamingSave = false
	m.uiState.Footer.SetStreamingSave(false)
	m.uiState.Header.SetStreamingSave(false)
	return m, m.uiState.Toast.ShowWithKey(fmt.Sprintf("Recording stopped: %s", msg.err), components.ToastError, 0, components.ToastKeyFileSave)
}
