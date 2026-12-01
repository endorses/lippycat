//go:build tui || all

package tui

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/constants"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/pcap"
	"github.com/endorses/lippycat/internal/pkg/sysmetrics"
	"github.com/endorses/lippycat/internal/pkg/tui/components"
	"github.com/endorses/lippycat/internal/pkg/tui/components/settings"
	"github.com/endorses/lippycat/internal/pkg/tui/store"
	"github.com/endorses/lippycat/internal/pkg/tui/themes"
	"github.com/google/gopacket/layers"
	"github.com/spf13/viper"
)

// captureHandle holds cancellation and completion signaling for a capture session.
// Used by CaptureState (in capture_state.go) to manage capture lifecycle.
type captureHandle struct {
	cancel context.CancelFunc
	done   chan struct{} // Closed when capture goroutine exits
}

// Note: Capture state is now managed by globalCaptureState (see capture_state.go)
// which provides thread-safe access via sync.RWMutex.

// PacketMsg is sent when a new packet is captured
type PacketMsg struct {
	Packet components.PacketDisplay
}

// ProcessorConnectedMsg is sent when a processor connection succeeds
type ProcessorConnectedMsg struct {
	Address           string
	Client            interface{ Close() }
	TLSInsecure       bool     // True if connection is insecure (no TLS)
	ProcessorID       string   // ID of the processor (from GetTopology)
	NodeType          int32    // NodeType: 0=PROCESSOR, 1=TAP (from GetTopology)
	CaptureInterfaces []string // Interfaces being captured (TAP only, from GetTopology)
}

// ProcessorReconnectMsg is sent to trigger a reconnection attempt
type ProcessorReconnectMsg struct {
	Address   string
	HunterIDs []string // Optional: specific hunters to subscribe to (empty = all)
}

// TickMsg is sent periodically to trigger UI updates
type TickMsg struct{ Time time.Time }

func tickCmd() tea.Cmd {
	return tea.Tick(constants.TUITickInterval, func(t time.Time) tea.Msg {
		return TickMsg{Time: t}
	})
}

// slowTickCmd returns a tick command at 1 second interval for when capture is paused.
// This allows TUI metrics (CPU chart) to continue updating without the overhead of 20 Hz ticks.
func slowTickCmd() tea.Cmd {
	return tea.Tick(time.Second, func(t time.Time) tea.Msg {
		return TickMsg{Time: t}
	})
}

// CleanupOldProcessorsMsg is sent periodically to clean up old disconnected processors
type CleanupOldProcessorsMsg struct{}

func cleanupProcessorsCmd() tea.Cmd {
	return tea.Tick(5*time.Minute, func(t time.Time) tea.Msg {
		return CleanupOldProcessorsMsg{}
	})
}

// SaveCompleteMsg is sent when a save operation completes
type SaveCompleteMsg struct {
	Success        bool
	Path           string
	Error          error
	PacketsSaved   uint64
	Streaming      bool // True if this was a streaming save stop
	streamingState *streamingSaveState
}

// CaptureCompleteMsg is sent when offline capture finishes or fails.
// This triggers a final drain of pending packets to ensure none are lost.
type CaptureCompleteMsg struct {
	PacketsReceived int64 // Total packets received by bridge
	Err             error // Non-nil when the retained packets are an incomplete replay
}

// CaptureTelemetryMsg carries cumulative local capture health counters.
type CaptureTelemetryMsg capture.Telemetry

// Model represents the TUI application state
// Data management is delegated to specialized stores
type Model struct {
	packetMarks                  packetMarks
	markedExports                *markedExportOwner
	streamingSaves               *streamingSaveOwner
	textSelection                *mouseTextSelection
	modalDismissMouseDown        bool
	offlineModalState            components.ModalState
	scrollDrag                   string
	scrollDragRow                int
	scrollDragOffset             int
	captureResizeDrag            *capturePaneDrag
	captureSideRatio             float64
	captureStackRatio            float64
	offlineController            *offlineController
	offlineSession               *offlineIndexedSession
	offlineTasks                 *offlineTaskOwner
	offlineView                  *offlineRevisionSnapshot
	offlinePacketViews           map[offline.AnalysisRevision]*offlineBrowserState
	offlineFilterOwners          map[offline.AnalysisRevision]*offlineFilterOwner
	offlineRelatedOwner          *offlineRelatedOwner
	offlineAnalysisState         string
	offlineAnalysisError         string
	offlineAnalysisCancelled     bool
	offlinePendingPacketFilter   *offlinePendingFilter
	offlineBrowse                *offlineBrowserState
	offlineFilter                *offlineFilterState
	offlineFilterGeneration      offline.QueryGeneration
	offlineEventBrowse           *offlineEventBrowserState
	offlineEventFilter           *offlineEventFilterState
	offlineEventFilterGeneration offline.QueryGeneration
	scrollDragLogicalOffset      uint64
	offlineExport                *offlineExportState
	offlineLastClick             uint64
	offlineLastClickValid        bool
	offlineRelated               *offlineRelatedState
	offlineOpening               bool
	offlineStarted               time.Time
	offlineLeaving               bool
	offlineQuitRequested         bool
	offlineQueued                *OpenOfflineDatasetMsg
	offlineCleanupFailed         bool
	offlineCleanupError          string
	offlineCancelledSession      *offlineIndexedSession
	offlineRestart               *components.RestartCaptureMsg
	offlineGeneration            offline.DatasetGeneration
	offlineProgress              offline.Progress
	offlinePending               OpenOfflineDatasetMsg
	offlineInstalled             OpenOfflineDatasetMsg
	maxOfflineCalls              int

	// Data stores (thread-safe)
	packetStore   *store.PacketStore
	callStore     *store.CallStore
	eventStore    *store.EventStore
	connectionMgr *store.ConnectionManager
	uiState       *store.UIState

	// High-level application state
	statistics    *components.Statistics // Statistics data
	interfaceName string                 // Capture interface name
	bpfFilter     string                 // Current BPF filter
	captureMode   components.CaptureMode // Current capture mode (live or offline)
	nodesFilePath string                 // Path to nodes YAML file for remote mode
	remoteNodes   []string               // Direct remote processor addresses for remote mode
	insecure      bool                   // Allow insecure connections (no TLS)
	pcapFiles     []string               // PCAP files for offline mode (stored for header/restart)

	// Save state
	activeWriter    pcap.PcapWriter // Active streaming writer (nil if not saving)
	savePath        string          // Path being written to (for streaming save)
	pendingSavePath string          // Path pending confirmation (for overwrite dialog)
	captureLinkType layers.LinkType // Link type from capture source (for PCAP writing)

	// Performance optimization - throttle details panel updates during high packet rate
	lastDetailsPanelUpdate     time.Time     // Last time details panel was updated
	detailsPanelUpdateInterval time.Duration // Minimum interval between updates (e.g., 50ms = 20 Hz)
	captureInspectionMode      string        // View held while its list is hidden

	// Performance optimization - throttle packet list updates during high packet rate
	lastPacketListUpdate     time.Time     // Last time packet list was updated
	packetListUpdateInterval time.Duration // Minimum interval between updates (e.g., 100ms = 10 Hz)

	// Event presentation refreshes only on a dirty tick or a direct user action.
	pendingRemoteEvents *pendingLocalEventBuffer
	eventViewDirty      bool
	lastEventViewUpdate time.Time

	packetViewDirty               bool
	callViewDirty                 bool
	callStatisticsDirty           bool
	lastCapturePresentationUpdate time.Time
	lastNodesPresentationUpdate   time.Time

	// Rate tracking - record rates every 1 second for statistics sparklines
	lastRateRecord time.Time // Last time rate was recorded

	// Incremental packet list sync tracking
	lastSyncedTotal         int64 // Last synced TotalPackets for unfiltered mode
	lastSyncedFilteredCount int64 // Last synced MatchedPackets value for filtered mode
	lastFilterState         bool  // Was filter active on last sync (to detect filter changes)

	// Call aggregation (offline and live modes)
	offlineCallAggregator *LocalCallAggregator // Call aggregator for offline PCAP analysis
	liveCallAggregator    *LocalCallAggregator // Call aggregator for live capture
	callTracker           *CallTracker         // Session-owned RTP-to-CallID mapping

	// Background processor for non-critical packet processing (DNS, HTTP, call aggregator)
	backgroundProcessor *BackgroundProcessor

	// System metrics collector for TUI process CPU/RAM
	metricsCollector sysmetrics.Collector

	// Test state
	testToastCycle         int    // Cycles through toast types for testing
	eventViewSyncCount     uint64 // Counts event presentation synchronizations for benchmarks and regression tests
	eventViewFullSyncCount uint64 // Counts full projections, excluding ordinary arrival deltas.
	eventViewCursor        store.EventCursor
	eventViewStore         *store.EventStore // Detect replacement on capture restart, even with an identical cursor.
}

// getPacketsInOrder returns packets from the circular buffer in chronological order
func NewModel(bufferSize int, maxCalls int, interfaceName string, bpfFilter string, pcapFiles []string, promiscuous bool, startInRemoteMode bool, nodesFilePath string, insecure bool, remoteNodes ...string) Model {
	// Load theme from config, default to Solarized Dark
	themeName := viper.GetString("watch.theme")
	if themeName == "" {
		themeName = "dark"
	}
	theme := themes.GetTheme(themeName)

	// Initialize data stores
	packetStore := store.NewPacketStore(bufferSize)
	callStore := store.NewCallStore(maxCalls)
	eventStore := store.NewEventStore(settings.LoadEventBufferSize(bufferSize))
	connectionMgr := store.NewConnectionManager()
	uiState := store.NewUIState(theme)

	// Load filter history from config
	loadFilterHistory(&uiState.FilterInput)
	loadCallFilterHistory(&uiState.CallFilterInput)
	loadEventFilterHistory(&uiState.EventFilterInput)
	loadNodeHistory(uiState.NodesView)
	uiState.NodesView.SetHighlightMode(loadNodesHighlightingPreference())

	// Determine initial capture mode and interface name
	initialMode := components.CaptureModeLive
	initialInterfaceName := interfaceName
	initialPCAPFile := ""
	if len(pcapFiles) > 0 {
		initialMode = components.CaptureModeOffline
		initialPCAPFile = pcapFiles[0] // First file for settings (until phase 3.3)
		initialInterfaceName = formatPCAPFilesDisplay(pcapFiles)
		// Update first tab for offline mode
		uiState.Tabs.UpdateTab(0, "Offline Capture", "📄")
	} else if startInRemoteMode {
		initialMode = components.CaptureModeRemote
		// Set interface name to nodes file or look for default
		if nodesFilePath == "" {
			// Try default paths: ./nodes.yaml or ~/.config/lippycat/nodes.yaml
			if _, err := os.Stat("nodes.yaml"); err == nil {
				nodesFilePath = "nodes.yaml"
			} else {
				homeDir, err := os.UserHomeDir()
				if err == nil {
					configPath := filepath.Join(homeDir, ".config", "lippycat", "nodes.yaml")
					if _, err := os.Stat(configPath); err == nil {
						nodesFilePath = configPath
					}
				}
			}
		}

		if nodesFilePath != "" {
			initialInterfaceName = nodesFilePath
		} else {
			initialInterfaceName = ""
		}
		// Clear pcapFile and interface for remote mode
		initialPCAPFile = ""
		// Update first tab for remote mode
		uiState.Tabs.UpdateTab(0, "Remote Capture", "🌐")
		// Switch to Nodes tab when starting in remote mode
		uiState.Tabs.SetActive(1)
	}

	// Create settings view with correct initial mode
	uiState.NodesView.SetRemoteChanges(initialMode == components.CaptureModeRemote)
	uiState.SettingsView = components.NewSettingsView(interfaceName, bufferSize, promiscuous, bpfFilter, initialPCAPFile)
	uiState.SettingsView.SetTheme(theme)
	// Set the correct capture mode in settings
	uiState.SettingsView.SetCaptureMode(initialMode)
	// Set nodes file if in remote mode
	if startInRemoteMode && nodesFilePath != "" {
		uiState.SettingsView.SetNodesFile(nodesFilePath)
	}

	// Initialize statistics with bounded counters to prevent memory growth
	uiState.Statistics = &components.Statistics{
		ProtocolCounts: components.NewBoundedCounter(1000),  // Max 1000 unique protocols
		SourceCounts:   components.NewBoundedCounter(10000), // Max 10000 unique source IPs
		DestCounts:     components.NewBoundedCounter(10000), // Max 10000 unique dest IPs
		MinPacketSize:  999999,
		MaxPacketSize:  0,
	}

	// Set initial capturing state
	// For live/offline modes, capture will auto-start in tui.go
	// For remote mode, capturing will be set when nodes connect
	if initialMode == components.CaptureModeLive || initialMode == components.CaptureModeOffline {
		uiState.SetCapturing(true)
	}

	// Set up TLS decryption data getter if decryption is enabled
	configureLiveTLSDetails(&uiState.DetailsPanel)

	// Create background processor for non-critical packet processing
	bgProcessor := NewBackgroundProcessor()
	bgProcessor.BeginGeneration()

	m := Model{
		offlineController:          newOfflineController(),
		markedExports:              &markedExportOwner{},
		streamingSaves:             &streamingSaveOwner{},
		maxOfflineCalls:            maxCalls,
		packetStore:                packetStore,
		callStore:                  callStore,
		eventStore:                 eventStore,
		connectionMgr:              connectionMgr,
		uiState:                    uiState,
		statistics:                 uiState.Statistics, // Reference to same statistics
		interfaceName:              initialInterfaceName,
		bpfFilter:                  bpfFilter,
		captureMode:                initialMode,
		nodesFilePath:              nodesFilePath,
		remoteNodes:                remoteNodes,
		insecure:                   insecure,
		pcapFiles:                  pcapFiles,
		callTracker:                NewCallTracker(),
		detailsPanelUpdateInterval: 50 * time.Millisecond, // 20 Hz throttle (imperceptible to user)
		pendingRemoteEvents:        &pendingLocalEventBuffer{},
		packetListUpdateInterval:   constants.TUITickInterval, // 10 Hz throttle for packet list (prevents freeze)
		backgroundProcessor:        bgProcessor,
		metricsCollector:           sysmetrics.New(),
	}
	m.prepareViewChrome()
	return m
}

// CallTracker returns the tracker owned by this TUI session.
func (m *Model) CallTracker() *CallTracker { return m.callTracker }

// PrepareLocalCallAggregator creates the session-owned aggregator before the
// model is copied into a Bubble Tea program. The caller must attach the program
// with SetProgram and start the aggregator before capture begins.
func (m *Model) PrepareLocalCallAggregator() *LocalCallAggregator {
	switch m.captureMode {
	case components.CaptureModeLive:
		if m.liveCallAggregator == nil {
			m.liveCallAggregator = NewLocalCallAggregator(nil, m.callTracker)
		}
		return m.liveCallAggregator
	case components.CaptureModeOffline:
		if m.offlineCallAggregator == nil {
			m.offlineCallAggregator = NewLocalCallAggregator(nil, m.callTracker)
			m.offlineCallAggregator.offline = true
		}
		return m.offlineCallAggregator
	default:
		return nil
	}
}

// formatPCAPFilesDisplay formats PCAP files for display in the header.
// For single file: returns the basename (e.g., "capture.pcap")
// For multiple files: returns "file1.pcap +N more" if >2 files, or "file1.pcap, file2.pcap" if 2 files
func formatPCAPFilesDisplay(files []string) string {
	if len(files) == 0 {
		return ""
	}
	if len(files) == 1 {
		return filepath.Base(files[0])
	}
	if len(files) == 2 {
		return filepath.Base(files[0]) + ", " + filepath.Base(files[1])
	}
	return filepath.Base(files[0]) + " +" + fmt.Sprintf("%d", len(files)-1) + " more"
}

// Init initializes the model
func (m Model) Init() tea.Cmd {
	// Start system metrics collector for TUI CPU/RAM tracking
	if m.metricsCollector != nil {
		m.metricsCollector.Start(context.Background())
	}

	// Load remote nodes if in remote mode
	if m.captureMode == components.CaptureModeRemote {
		cmds := []tea.Cmd{tickCmd(), cleanupProcessorsCmd(), m.backgroundProcessor.WaitForResult()}
		if m.nodesFilePath != "" {
			cmds = append(cmds, loadNodesFile(m.nodesFilePath))
		}
		if len(m.remoteNodes) > 0 {
			cmds = append(cmds, loadProcessorAddresses(m.remoteNodes))
		}
		return tea.Batch(cmds...)
	}
	cmds := []tea.Cmd{tickCmd(), cleanupProcessorsCmd(), m.backgroundProcessor.WaitForResult()}
	if m.captureMode == components.CaptureModeOffline {
		capacity, _, _, _ := m.packetStore.GetBufferInfo()
		msg := FreezeOfflineOpen(m.pcapFiles, m.bpfFilter, capacity)
		cmds = append(cmds, func() tea.Msg { return msg })
	}
	return tea.Batch(cmds...)
}

// Shutdown cleans up resources before quitting.
// Call this before tea.Quit to ensure proper cleanup.
func (m *Model) Shutdown() {
	if err := m.closeStreamingSaves(); err != nil {
		logger.Error("Close streaming save during shutdown", "error", err)
	}
	m.markedExports.close()
	if m.packetStore != nil {
		m.packetStore.CancelFilter()
	}
	// Clear program reference FIRST to prevent goroutines from sending
	// messages to a terminated program (causes "kevent: bad file descriptor")
	ClearCurrentProgram()

	// Stop capture to prevent more packets from being processed
	globalCaptureState.StopCapture()
	if m.backgroundProcessor != nil {
		m.backgroundProcessor.Stop()
	}

	// Stop system metrics collector
	if m.metricsCollector != nil {
		m.metricsCollector.Stop()
	}
}

// Update handles messages and updates the model
func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	previousTab, previousView := m.uiState.Tabs.GetActive(), m.uiState.ViewMode
	previousLayerVisible := m.presentationLayerVisible()
	previousSession, previousRevision := m.offlineSession, m.offlineView
	explicitPresentation := false
	switch msg.(type) {
	case tea.KeyMsg, tea.WindowSizeMsg, tea.ResumeMsg:
		explicitPresentation = true
	case tea.MouseMsg:
		explicitPresentation = msg.(tea.MouseMsg).Action == tea.MouseActionPress
	}
	if explicitPresentation {
		// Explicit interaction starts from the current visible projection.
		m.refreshVisiblePresentation(time.Now(), true)
	}
	var cancelCmd tea.Cmd
	var modalCmd tea.Cmd
	modalHandled := false
	if mouse, ok := msg.(tea.MouseMsg); ok {
		if m.modalDismissMouseDown && (mouse.Action == tea.MouseActionMotion || mouse.Action == tea.MouseActionRelease) {
			if mouse.Action == tea.MouseActionRelease {
				m.modalDismissMouseDown = false
			}
			return m, nil
		}
		if mouse.Button == tea.MouseButtonLeft && mouse.Action == tea.MouseActionPress {
			// A new press also ends a gesture whose terminal omitted release.
			m.modalDismissMouseDown = false
		}
		modalCmd, modalHandled = components.HandleModalMouse(m.activeModal(), mouse, m.uiState.Width, m.uiState.Height)
		if modalHandled {
			m.modalDismissMouseDown = mouse.Button == tea.MouseButtonLeft && mouse.Action == tea.MouseActionPress
			m.textSelection = nil
			m.scrollDrag = ""
			m.captureResizeDrag = nil
		} else {
			key, hit := m.footerKeyAtMouse(mouse)
			footerEditAction := hit && (key.Type == tea.KeyEnter || key.Type == tea.KeyEsc)
			if m.uiState.Tabs.GetActive() == 3 && m.textSelectionAllowed() && !footerEditAction {
				local := mouse
				local.Y -= lipgloss.Height(m.uiState.Header.View()) + lipgloss.Height(m.uiState.Tabs.View())
				cancelCmd = m.uiState.SettingsView.CancelInputOnOutsideClick(local)
			}
			if hit {
				msg = key
			}
		}
	}
	switch msg.(type) {
	case tea.KeyMsg, tea.WindowSizeMsg, tea.ResumeMsg:
		m.textSelection = nil
		m.captureResizeDrag = nil
	}
	if _, ok := msg.(tea.KeyMsg); ok && !modalHandled {
		if modal, ok := components.VisibleModal(m.activeModal()).(components.InteractiveModal); ok {
			modalCmd, modalHandled = components.HandleModalInput(modal, msg)
		}
	}
	var updated tea.Model = m
	var cmd tea.Cmd
	if !modalHandled {
		updated, cmd = m.update(msg)
	}
	cmd = tea.Batch(modalCmd, cancelCmd, cmd)
	if next, ok := updated.(Model); ok {
		if explicitPresentation || previousTab != next.uiState.Tabs.GetActive() || previousView != next.uiState.ViewMode ||
			previousLayerVisible != next.presentationLayerVisible() || previousSession != next.offlineSession || previousRevision != next.offlineView {
			next.refreshVisiblePresentation(time.Now(), true)
		}
		if !next.textSelectionAllowed() {
			next.captureResizeDrag = nil
		}
		if next.textSelection != nil && !next.textSelectionAllowed() {
			next.textSelection = nil
		}
		next.prepareCaptureLayout()
		cmd = tea.Batch(cmd, next.syncOfflineBrowser(), next.syncOfflineEventBrowser(), next.requestOfflineRelated())
		next.prepareViewChrome()
		return next, cmd
	}
	return updated, cmd
}

func (m Model) update(msg tea.Msg) (tea.Model, tea.Cmd) {
	// Recover from any panics to prevent cryptic "kevent: bad file descriptor" errors
	defer func() {
		if r := recover(); r != nil {
			logger.Error("Panic in TUI Update", "panic", r, "msg_type", fmt.Sprintf("%T", msg))
		}
	}()

	// Lifecycle messages bypass modal/settings routing so cleanup cannot stall.
	switch value := msg.(type) {
	case SaveCompleteMsg:
		return m.handleSaveCompleteMsg(value)
	case streamingSaveFailedMsg:
		return m.handleStreamingSaveFailedMsg(value)
	case offlineEventBrowseMsg:
		return m.handleOfflineEventBrowse(value)
	case offlineEventFilterMsg:
		return m.handleOfflineEventFilter(value)
	case offlineEventFilterProgressMsg:
		if m.offlineEventFilter == value.state {
			return m, offlineEventFilterTick(value.state)
		}
		return m, nil
	case offlineMarkRangeMsg:
		return m.handleOfflineMarkRange(value)
	case components.ClearPacketMarksMsg:
		m.clearPacketMarks()
		return m, nil
	case packetFilterMsg:
		return m.handlePacketFilter(value)
	case offlineFilterMsg:
		return m.handleOfflineFilter(value)
	case offlineFilterProgressMsg:
		if m.offlineFilter == value.state {
			return m, offlineFilterTick(value.state)
		}
		return m, nil
	case offlineBrowseMsg:
		return m.handleOfflineBrowse(value)
	case OpenOfflineDatasetMsg:
		return m.openOffline(value)
	case offlineRelatedMsg:
		return m.handleOfflineRelated(value)
	case offlineBaseReadyMsg:
		return m.completeOfflineBase(value)
	case offlineAnalysisCompleteMsg:
		return m.completeOfflineAnalysis(value)
	case offlineExportCompleteMsg:
		if m.offlineSession != value.session || m.offlineExport != value.state || value.token != value.state.token {
			return m, nil
		}
		return m.handleSaveCompleteMsg(value.state.result)
	case offlineOpenCompleteMsg:
		return m.completeOffline(value)
	case offlineProgressMsg:
		if value.generation == m.offlineGeneration && (m.offlineOpening || (value.revision == m.offlineRevision() && m.offlineAnalysisState == "Analysis running")) {
			m.offlineController.mu.Lock()
			p := m.offlineController.progress
			m.offlineController.mu.Unlock()
			if m.offlineProgress.State != offline.Cancelling {
				m.offlineProgress = p
			}
			m.offlineProgress.Elapsed = time.Since(m.offlineStarted)
			return m, offlineProgressCmd(value.generation, value.revision)
		}
		return m, nil
	case offlineCleanupMsg:
		if value.generation != 0 && value.generation == m.offlineGeneration && (value.cancelled || value.quit || value.restart != nil) {
			if value.err != nil {
				// Close may already have released dataset files. Keep browsing
				// blocked and retain ownership until cleanup can be retried.
				m.offlineCleanupFailed = true
				m.offlineCleanupError = value.err.Error()
				return m, m.uiState.Toast.Show("Offline cleanup failed: "+errors.Join(value.err, value.reportErr).Error(), components.ToastError, components.ToastDurationLong)
			}
			m.offlineOpening = false
			m.offlineLeaving = false
			if value.cancelled {
				m.offlineCleanupFailed = false
				m.offlineCleanupError = ""
				m.offlineCancelledSession = nil
				var toast tea.Cmd
				if value.reportErr != nil {
					toast = m.uiState.Toast.Show("Offline cleanup failed: "+value.reportErr.Error(), components.ToastError, components.ToastDurationLong)
				}
				if m.offlineQueued != nil {
					queued := *m.offlineQueued
					m.offlineQueued = nil
					var open tea.Cmd
					m, open = m.openOffline(queued)
					return m, tea.Batch(toast, open)
				}
				return m, toast
			}
			m.offlineCleanupFailed = false
			m.offlineCleanupError = ""
			m.offlineRestart = nil
			m.offlineSession = nil
			m.uiState.DetailsPanel.SetAnalysisPending(false)
			m.offlineView = nil
			m.offlinePacketViews = nil
			m.offlineFilterOwners = nil
			m.offlineTasks = nil
			m.offlineExport = nil
			m.uiState.SaveInProgress = markedExportActive(m.markedExports.current())
			m.offlineRelatedOwner = nil
			m.offlineBrowse = nil
			m.detachOfflineEvents()
			m.offlineLastClickValid = false
			m.offlineCancelledSession = nil
			c := m.offlineController
			c.mu.Lock()
			c.closed = false
			c.storage = nil
			c.installed = nil
			c.done = nil
			c.cancel = nil
			c.mu.Unlock()
			if value.quit || m.offlineQuitRequested {
				m.uiState.Quitting = true
				return m, func() tea.Msg { m.Shutdown(); return tea.Quit() }
			}
			if m.offlineQueued != nil {
				queued := *m.offlineQueued
				m.offlineQueued = nil
				return m.openOffline(queued)
			}
			if value.restart != nil {
				return m.handleRestartCaptureMsg(*value.restart)
			}
		}
		if err := errors.Join(value.err, value.reportErr); err != nil {
			return m, m.uiState.Toast.Show("Offline cleanup failed: "+err.Error(), components.ToastError, components.ToastDurationLong)
		}
		return m, nil
	}
	if m.offlineOpening || m.offlineSession != nil {
		switch msg.(type) {
		case PacketMsg, PacketBatchMsg, CallUpdateMsg, CorrelatedCallUpdateMsg, EventBatchMsg, CaptureCompleteMsg, CaptureTelemetryMsg:
			return m, nil
		case LocalCallPacketResultMsg, DNSPacketResultMsg, HTTPPacketResultMsg, EmailPacketResultMsg:
			if m.backgroundProcessor != nil {
				return m, m.backgroundProcessor.WaitForResult()
			}
			return m, nil
		case TickMsg:
			if m.offlineOpening {
				m.offlineProgress.Elapsed = time.Since(m.offlineStarted)
			}
			if m.metricsCollector != nil {
				m.syncCallStatistics()
				metrics := m.metricsCollector.Get()
				m.uiState.StatisticsView.UpdateTUIMetrics(metrics.CPUPercent, metrics.MemoryRSSBytes)
			}
			if !m.offlineOpening {
				m.refreshVisiblePresentation(time.Now(), false)
			}
			return m, slowTickCmd()
		}
	}
	if m.offlineOpening {
		switch value := msg.(type) {
		case tea.KeyMsg:
			switch value.String() {
			case "ctrl+c", "q":
				return m.leaveOffline(nil, true)
			case "esc":
				return m.cancelOffline()
			case "enter":
				if m.offlineCleanupFailed {
					if !m.offlineLeaving {
						return m.retryOfflineCancellation()
					}
					return m.leaveOffline(nil, false)
				}
			}
			return m, nil
		case tea.MouseMsg:
			return m, nil
		}
	}

	if m.offlineEventFilter != nil {
		switch key := msg.(type) {
		case tea.KeyMsg:
			switch key.String() {
			case "esc":
				m.cancelOfflineEventFilter()
			case "q", "ctrl+c":
				return m.leaveOffline(nil, true)
			}
			return m, nil
		case tea.MouseMsg:
			return m, nil
		}
	}
	if m.offlineFilter != nil {
		switch key := msg.(type) {
		case tea.KeyMsg:
			switch key.String() {
			case "esc":
				m.offlineFilter.cancelled = true
				m.offlineFilter.owner.mu.Lock()
				m.offlineFilter.owner.cancel()
				m.offlineFilter.owner.mu.Unlock()
			case "q", "ctrl+c":
				return m.leaveOffline(nil, true)
			}
			return m, nil
		case tea.MouseMsg:
			return m, nil
		}
	}
	if key, ok := msg.(tea.KeyMsg); ok && key.String() == "esc" && m.exportRunning() {
		m.cancelOfflineExport()
		return m, nil
	}

	// If settings tab is active and editing interface, pass messages to settings
	// (this is needed for list filtering to work properly)
	// Handle toast messages FIRST (even when modals are active)
	// This ensures toast auto-dismiss timer continues working
	var toastCmd tea.Cmd
	if m.uiState.Toast.IsActive() {
		mouse, isMouse := msg.(tea.MouseMsg)
		if isMouse {
			_, rect := m.toastOverlay()
			if rect.contains(mouse.X, mouse.Y) {
				m.scrollDrag = ""
				if mouse.Button == tea.MouseButtonLeft && mouse.Action == tea.MouseActionPress {
					return m, m.uiState.Toast.Dismiss()
				}
				return m, nil
			}
		} else {
			toastCmd = m.uiState.Toast.Update(msg)
		}
	}

	// BUT: Don't intercept PacketMsg, TickMsg, or RestartCaptureMsg - those need to be handled by the main model
	if m.uiState.Tabs.GetActive() == 3 &&
		m.uiState.SettingsView.IsEditingInterface() &&
		!m.uiState.ConfirmDialog.IsActive() {
		switch msg.(type) {
		case PacketMsg, TickMsg, components.RestartCaptureMsg,
			DNSPacketResultMsg, HTTPPacketResultMsg, EmailPacketResultMsg,
			LocalCallPacketResultMsg, backgroundProcessorStoppedMsg:
			// Let these fall through to normal handling
		default:
			// Handle quit/suspend keys
			if keyMsg, ok := msg.(tea.KeyMsg); ok {
				switch keyMsg.String() {
				case "q", "ctrl+c":
					return m.requestQuitConfirmation()
				case "ctrl+z":
					// Suspend the process
					return m, tea.Suspend
				}
			}
			// Pass all other messages to settings view, but batch with toast command
			cmd := m.uiState.SettingsView.Update(msg)
			return m, tea.Batch(toastCmd, cmd)
		}
	}

	// Handle modals BEFORE type switch so they can receive ALL message types
	// (including internal messages from Init() commands like readDirMsg)

	// Protocol selector modal
	if m.uiState.ProtocolSelector.IsActive() {
		// Only intercept user input (KeyMsg, MouseMsg), let internal messages pass through
		switch msg.(type) {
		case tea.KeyMsg, tea.MouseMsg:
			cmd := m.uiState.ProtocolSelector.Update(msg)
			return m, tea.Batch(toastCmd, cmd)
		}
		// Fall through for internal messages (TickMsg, PacketBatchMsg, etc.)
	}

	// Hunter selector modal
	if m.uiState.HunterSelector.IsActive() {
		// Only intercept user input (KeyMsg, MouseMsg), let internal messages pass through
		switch msg.(type) {
		case tea.KeyMsg, tea.MouseMsg:
			cmd := m.uiState.HunterSelector.Update(msg)
			return m, tea.Batch(toastCmd, cmd)
		}
		// Fall through for internal messages (HuntersLoadedMsg, LoadHuntersFromProcessorMsg, etc.)
	}

	// Filter manager modal
	if m.uiState.FilterManager.IsActive() {
		// Only intercept user input (KeyMsg, MouseMsg), let internal messages pass through
		switch msg.(type) {
		case tea.KeyMsg, tea.MouseMsg, components.ConfirmDialogResult:
			cmd := m.uiState.FilterManager.Update(msg)
			return m, tea.Batch(toastCmd, cmd)
		}
		// Fall through for internal messages (FiltersLoadedMsg, FilterOperationMsg, etc.)
	}

	// Settings file dialog modal (for opening PCAP files)
	if m.uiState.SettingsView.IsFileDialogActive() {
		switch msg.(type) {
		case tea.KeyMsg, tea.MouseMsg:
			cmd := m.uiState.SettingsView.Update(msg)
			return m, tea.Batch(toastCmd, cmd)
		}
		// Fall through for internal messages (TickMsg, etc.)
	}

	// File dialog modal (for saving packets)
	if m.uiState.FileDialog.IsActive() {
		switch msg.(type) {
		case tea.KeyMsg, tea.MouseMsg:
			cmd := m.uiState.FileDialog.Update(msg)
			return m, tea.Batch(toastCmd, cmd)
		}
		// Fall through for internal messages (TickMsg, etc.)
	}

	// Confirm dialog modal
	if m.uiState.ConfirmDialog.IsActive() {
		switch msg.(type) {
		case tea.KeyMsg, tea.MouseMsg:
			cmd := m.uiState.ConfirmDialog.Update(msg)
			return m, tea.Batch(toastCmd, cmd)
		}
		// Fall through for internal messages (TickMsg, etc.)
	}

	// Add node modal
	if m.uiState.NodesView.IsModalOpen() {
		switch msg.(type) {
		case tea.KeyMsg, tea.MouseMsg:
			cmd := m.uiState.NodesView.Update(msg)
			return m, tea.Batch(toastCmd, cmd)
		}
		// Fall through for internal messages (TickMsg, etc.)
	}

	// Route messages to appropriate handlers
	switch msg := msg.(type) {
	case tea.MouseMsg:
		return m.handleTextSelectionMouse(msg)
	case textCopiedMsg:
		if msg.err != nil {
			return m, m.uiState.Toast.Show("Copy failed: "+msg.err.Error(), components.ToastError, components.ToastDurationLong)
		}
		return m, m.uiState.Toast.Show("Text copied", components.ToastSuccess, components.ToastDurationShort)
	case tea.KeyMsg:
		return m.handleKeyboard(msg)
	case tea.WindowSizeMsg:
		return m.handleWindowSizeMsg(msg)
	case tea.ResumeMsg:
		return m.handleResumeMsg(msg)
	case TickMsg:
		return m.handleTickMsg(msg)
	case PacketBatchMsg:
		return m.handlePacketBatchMsg(msg)
	case EventBatchMsg:
		return m.handleEventBatchMsg(msg)
	case CallUpdateMsg:
		return m.handleCallUpdateMsg(msg)
	case CorrelatedCallUpdateMsg:
		return m.handleCorrelatedCallUpdateMsg(msg)
	case PacketMsg:
		return m.handlePacketMsg(msg)
	case DNSPacketResultMsg:
		return m.handleDNSPacketResultMsg(msg)
	case HTTPPacketResultMsg:
		return m.handleHTTPPacketResultMsg(msg)
	case EmailPacketResultMsg:
		return m.handleEmailPacketResultMsg(msg)
	case LocalCallPacketResultMsg:
		return m.handleLocalCallPacketResultMsg(msg)
	case backgroundProcessorStoppedMsg:
		return m, nil
	case ForwardingCountersMsg:
		return m.handleForwardingCountersMsg(msg)
	case ProtocolDiagnosticsMsg:
		return m.handleProtocolDiagnosticsMsg(msg)
	case PacketWorkCountersMsg:
		return m.handlePacketWorkCountersMsg(msg)
	case RawPacketReceiverCountersMsg:
		return m.handleRawPacketReceiverCountersMsg(msg)
	case PacketBatchReportsMsg:
		return m.handlePacketBatchReportsMsg(msg)
	case MediaAdmissionStatusMsg:
		m.uiState.NodesView.UpdateMediaAdmission(msg.ProcessorAddr, msg.Status)
		return m, nil
	case HunterStatusMsg:
		return m.handleHunterStatusMsg(msg)
	case components.UpdateNodesHighlightingMsg:
		m.uiState.NodesView.SetHighlightMode(msg.Mode)
		saveNodesHighlightingPreference(msg.Mode)
		return m, nil
	case components.UpdateBufferSizeMsg:
		return m.handleUpdateBufferSizeMsg(msg)
	case components.UpdateEventBufferSizeMsg:
		return m.handleUpdateEventBufferSizeMsg(msg)
	case components.RestartCaptureMsg:
		return m.handleRestartCaptureMsg(msg)
	case components.AddNodeMsg:
		return m.handleAddNodeMsg(msg)
	case components.LoadNodesMsg:
		return m.handleLoadNodesMsg(msg)
	case NodesLoadedMsg:
		return m.handleNodesLoadedMsg(msg)
	case NodesLoadFailedMsg:
		return m.handleNodesLoadFailedMsg(msg)
	case components.ProtocolSelectedMsg:
		return m.handleProtocolSelectedMsg(msg)
	case components.FileSelectedMsg:
		return m.handleFileSelectedMsg(msg)
	case components.ConfirmDialogResult:
		return m.handleConfirmDialogResult(msg)
	case components.FilterOperationResultMsg:
		return m.handleFilterOperationResultMsg(msg)
	case components.HelpContentLoadedMsg:
		m.uiState.HelpView.HandleContentLoaded(msg)
		return m, nil
	case ProcessorReconnectMsg:
		return m.handleProcessorReconnectMsg(msg)
	case ProcessorConnectedMsg:
		return m.handleProcessorConnectedMsg(msg)
	case ProcessorDisconnectedMsg:
		return m.handleProcessorDisconnectedMsg(msg)
	case TopologyReceivedMsg:
		return m.handleTopologyReceivedMsg(msg)
	case TopologyUpdateMsg:
		return m.handleTopologyUpdateMsg(msg)
	case CleanupOldProcessorsMsg:
		return m.handleCleanupOldProcessorsMsg(msg)
	case components.HunterSelectionConfirmedMsg:
		return m.handleHunterSelectionConfirmedMsg(msg)
	case components.LoadHuntersFromProcessorMsg:
		return m.handleLoadHuntersFromProcessorMsg(msg)
	case components.HuntersLoadedMsg:
		return m.handleHuntersLoadedMsg(msg)
	case components.FiltersLoadedMsg:
		return m.handleFiltersLoadedMsg(msg)
	case components.FilterOperationMsg:
		return m.handleFilterOperationMsg(msg)
	case CaptureCompleteMsg:
		return m.handleCaptureCompleteMsg(msg)
	case CaptureTelemetryMsg:
		stats := m.uiState.StatisticsView.GetDropStats()
		stats.SetKernelStats(msg.PacketsReceived, msg.KernelDrops+msg.InterfaceDrops)
		stats.SetBufferDropStages(msg.PacketBufferRegularDrops, msg.PacketBufferSIPDrops)
		stats.SetCaptureBufferPressure(msg.PacketBufferSIPDemotions,
			msg.PacketBufferRegularLength, msg.PacketBufferRegularCap,
			msg.PacketBufferSIPLength, msg.PacketBufferSIPCap,
			msg.PacketBufferOutputLength, msg.PacketBufferOutputCap)
		stats.SetIPv4Defrag(msg.IPv4Defrag)
		stats.SetIPv6Defrag(msg.IPv6Defrag)
		return m, nil
	}

	// Return toast command if active
	if toastCmd != nil {
		return m, toastCmd
	}
	return m, nil
}

// handleMouse handles mouse click and scroll events

// View renders the TUI
// View is implemented in view_renderer.go
// handleFilterInput is implemented in filter_operations.go
// saveThemePreference is implemented in preferences.go
// loadFilterHistory is implemented in preferences.go
// saveFilterHistory is implemented in preferences.go
// handleOpenFilterManager is implemented in filter_operations.go
// loadFiltersFromProcessor is implemented in filter_operations.go
// executeFilterOperation is implemented in filter_operations.go

// determineSaveMode determines whether to use one-shot or streaming save

// mapCallState converts string state to components.CallState
// Uses case-insensitive matching to handle different state string formats
func mapCallState(state string) components.CallState {
	switch strings.ToUpper(state) {
	case "NEW":
		return components.CallStateNew
	case "TRYING":
		return components.CallStateTrying
	case "RINGING":
		return components.CallStateRinging
	case "PROGRESS":
		return components.CallStateProgress
	case "ACTIVE":
		return components.CallStateActive
	case "ENDING", "ENDED":
		return components.CallStateEnded
	case "FAILED":
		return components.CallStateFailed
	case "CANCELLED":
		return components.CallStateCancelled
	case "BUSY":
		return components.CallStateBusy
	case "RTP-ONLY":
		return components.CallStateRTPOnly
	case "SMS", "MESSAGE":
		return components.CallStateMessage
	default:
		// Log unexpected state values for debugging
		if state != "" {
			logger.Debug("Unknown call state, defaulting to Trying", "state", state)
		}
		return components.CallStateTrying
	}
}
