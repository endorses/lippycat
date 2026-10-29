//go:build tui || all

package components

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/charmbracelet/bubbles/viewport"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/endorses/lippycat/internal/pkg/tui/components/nodesview"
	"github.com/endorses/lippycat/internal/pkg/tui/themes"
	"github.com/endorses/lippycat/internal/pkg/types"
)

// CallsTableMinWidth fits the ten minimum columns (50 cells), nine separators,
// and the table border and padding (six cells).
const CallsTableMinWidth = 65

// ExtractSIPURI extracts the SIP URI from a header value, removing display names and parameters
// Example: "Alicent <sip:alicent@domain.com>;tag=123" -> "sip:alicent@domain.com"
// Example: "<sip:robb@example.org>;tag=456" -> "sip:robb@example.org"
// Example: "sip:robb@example.org;tag=456" -> "sip:robb@example.org"
func ExtractSIPURI(header string) string {
	// Find the URI between < and > if present
	start := strings.Index(header, "<")
	if start != -1 {
		end := strings.Index(header[start:], ">")
		if end != -1 {
			return header[start+1 : start+end]
		}
	}

	// No angle brackets, find sip: or sips: prefix
	sipStart := strings.Index(header, "sip:")
	if sipStart == -1 {
		sipStart = strings.Index(header, "sips:")
		if sipStart == -1 {
			return header // Return original if no SIP URI found
		}
	}

	// Find the end of the URI (space, semicolon, or newline)
	uri := header[sipStart:]
	for i, ch := range uri {
		if ch == ' ' || ch == ';' || ch == '\r' || ch == '\n' || ch == '>' {
			return uri[:i]
		}
	}

	return uri
}

// CallState represents the state of a VoIP call
// NOTE: These values must match voip.CallState in internal/pkg/voip/call_aggregator.go
type CallState int

const (
	CallStateNew       CallState = iota // Initial state (not displayed)
	CallStateTrying                     // INVITE sent, waiting for response
	CallStateRinging                    // 180 Ringing - phone is actually ringing
	CallStateProgress                   // 183 Session Progress - early media established
	CallStateActive                     // Call answered and active
	CallStateEnded                      // Call ended (BYE received or RTP timed out)
	CallStateFailed                     // Actual failure (4xx/5xx errors except 486)
	CallStateCancelled                  // INVITE cancelled before answer (CANCEL method)
	CallStateBusy                       // Callee busy (486 Busy Here)
	CallStateRTPOnly                    // RTP stream detected without SIP signaling
	CallStateMessage                    // Standalone SIP MESSAGE transaction (SMS/pager mode) — no dialog, no duration
)

func (cs CallState) String() string {
	switch cs {
	case CallStateNew:
		return "New"
	case CallStateTrying:
		return "Trying"
	case CallStateRinging:
		return "Ringing"
	case CallStateProgress:
		return "Progress"
	case CallStateActive:
		return "Active"
	case CallStateEnded:
		return "Ended"
	case CallStateFailed:
		return "Failed"
	case CallStateCancelled:
		return "Cancelled"
	case CallStateBusy:
		return "Busy"
	case CallStateRTPOnly:
		return "RTP-only"
	case CallStateMessage:
		return "SMS"
	default:
		return "Unknown"
	}
}

// SIPReasonPhrase returns the official reason phrase for a SIP response code.
// Based on RFC 3261 and common extensions.
func SIPReasonPhrase(code uint32) string {
	switch code {
	// 1xx Provisional
	case 100:
		return "Trying"
	case 180:
		return "Ringing"
	case 181:
		return "Call Is Being Forwarded"
	case 182:
		return "Queued"
	case 183:
		return "Session Progress"
	case 199:
		return "Early Dialog Terminated"

	// 2xx Success
	case 200:
		return "OK"
	case 202:
		return "Accepted"
	case 204:
		return "No Notification"

	// 3xx Redirection
	case 300:
		return "Multiple Choices"
	case 301:
		return "Moved Permanently"
	case 302:
		return "Moved Temporarily"
	case 305:
		return "Use Proxy"
	case 380:
		return "Alternative Service"

	// 4xx Client Failure
	case 400:
		return "Bad Request"
	case 401:
		return "Unauthorized"
	case 402:
		return "Payment Required"
	case 403:
		return "Forbidden"
	case 404:
		return "Not Found"
	case 405:
		return "Method Not Allowed"
	case 406:
		return "Not Acceptable"
	case 407:
		return "Proxy Authentication Required"
	case 408:
		return "Request Timeout"
	case 409:
		return "Conflict"
	case 410:
		return "Gone"
	case 412:
		return "Conditional Request Failed"
	case 413:
		return "Request Entity Too Large"
	case 414:
		return "Request-URI Too Long"
	case 415:
		return "Unsupported Media Type"
	case 416:
		return "Unsupported URI Scheme"
	case 417:
		return "Unknown Resource-Priority"
	case 420:
		return "Bad Extension"
	case 421:
		return "Extension Required"
	case 422:
		return "Session Interval Too Small"
	case 423:
		return "Interval Too Brief"
	case 424:
		return "Bad Location Information"
	case 428:
		return "Use Identity Header"
	case 429:
		return "Provide Referrer Identity"
	case 430:
		return "Flow Failed"
	case 433:
		return "Anonymity Disallowed"
	case 436:
		return "Bad Identity-Info"
	case 437:
		return "Unsupported Certificate"
	case 438:
		return "Invalid Identity Header"
	case 439:
		return "First Hop Lacks Outbound Support"
	case 440:
		return "Max-Breadth Exceeded"
	case 469:
		return "Bad Info Package"
	case 470:
		return "Consent Needed"
	case 480:
		return "Temporarily Unavailable"
	case 481:
		return "Call/Transaction Does Not Exist"
	case 482:
		return "Loop Detected"
	case 483:
		return "Too Many Hops"
	case 484:
		return "Address Incomplete"
	case 485:
		return "Ambiguous"
	case 486:
		return "Busy Here"
	case 487:
		return "Request Terminated"
	case 488:
		return "Not Acceptable Here"
	case 489:
		return "Bad Event"
	case 491:
		return "Request Pending"
	case 493:
		return "Undecipherable"
	case 494:
		return "Security Agreement Required"

	// 5xx Server Failure
	case 500:
		return "Server Internal Error"
	case 501:
		return "Not Implemented"
	case 502:
		return "Bad Gateway"
	case 503:
		return "Service Unavailable"
	case 504:
		return "Server Time-out"
	case 505:
		return "Version Not Supported"
	case 513:
		return "Message Too Large"
	case 555:
		return "Push Notification Service Not Supported"
	case 580:
		return "Precondition Failure"

	// 6xx Global Failure
	case 600:
		return "Busy Everywhere"
	case 603:
		return "Decline"
	case 604:
		return "Does Not Exist Anywhere"
	case 606:
		return "Not Acceptable"
	case 607:
		return "Unwanted"
	case 608:
		return "Rejected"

	default:
		return ""
	}
}

// Call represents a tracked VoIP call
type Call struct {
	SMS              []types.SMSRecord
	CallID           string
	From             string
	To               string
	FromURI          string // Pre-parsed SIP URI for display (cached result of ExtractSIPURI(From))
	ToURI            string // Pre-parsed SIP URI for display (cached result of ExtractSIPURI(To))
	State            CallState
	LastResponseCode uint32 // Last SIP response code (for failed/busy calls, e.g., 401, 486, 503)
	StartTime        time.Time
	EndTime          time.Time
	Duration         time.Duration
	Codec            string
	PacketCount      int
	PacketLoss       float64
	Jitter           float64
	MOS              float64  // Mean Opinion Score
	NodeID           string   // Which hunter/processor captured this
	SDPEndpoints     []string // RTP endpoints from SDP (IP:port) for debugging correlation
}

// GetStringField returns a string field value by name for filtering.
// Returns empty string if field doesn't exist.
func (c Call) GetStringField(name string) string {
	switch name {
	case "callid", "call_id":
		return c.CallID
	case "from":
		// Use cached URI if available, otherwise parse
		if c.FromURI != "" {
			return c.FromURI
		}
		return ExtractSIPURI(c.From)
	case "to":
		// Use cached URI if available, otherwise parse
		if c.ToURI != "" {
			return c.ToURI
		}
		return ExtractSIPURI(c.To)
	case "user":
		// Search both from and to for user matching
		// Use cached URIs if available
		fromURI := c.FromURI
		if fromURI == "" {
			fromURI = ExtractSIPURI(c.From)
		}
		toURI := c.ToURI
		if toURI == "" {
			toURI = ExtractSIPURI(c.To)
		}
		return fromURI + " " + toURI
	case "state":
		// Return error code format for failed calls (matches display: "E:404")
		if c.State == CallStateFailed && c.LastResponseCode > 0 {
			return fmt.Sprintf("E:%d", c.LastResponseCode)
		}
		return c.State.String()
	case "codec":
		return c.Codec
	case "node", "nodeid":
		return c.NodeID
	}
	return ""
}

// GetNumericField returns a numeric field value by name for filtering.
// Returns 0 if field doesn't exist or isn't numeric.
func (c Call) GetNumericField(name string) float64 {
	switch name {
	case "duration":
		// Return duration in seconds
		if c.State == CallStateActive || c.State == CallStateRTPOnly {
			return time.Since(c.StartTime).Seconds()
		}
		return c.Duration.Seconds()
	case "mos":
		return c.MOS
	case "jitter":
		return c.Jitter
	case "loss", "packetloss":
		return c.PacketLoss
	case "packets", "packetcount":
		return float64(c.PacketCount)
	}
	return 0
}

// HasField returns true if the call has the named field.
func (c Call) HasField(name string) bool {
	switch name {
	case "callid", "call_id", "from", "to", "user", "state", "codec", "node", "nodeid":
		return true
	case "duration", "mos", "jitter", "loss", "packetloss", "packets", "packetcount":
		return true
	}
	return false
}

// RecordType returns "call" for Call records.
func (c Call) RecordType() string {
	return "call"
}

// CallsView displays active VoIP calls
type CallsView struct {
	calls            []Call
	callIndex        map[string]int // callID -> index in calls slice for O(1) lookup
	selected         int
	offset           int
	width            int
	height           int
	theme            themes.Theme
	showDetails      bool
	autoScroll       bool                       // Whether to auto-scroll to bottom when new calls arrive
	correlatedCalls  map[string]*CorrelatedCall // Map from Call-ID to correlated call data
	correlatedCallMu sync.RWMutex               // Protect concurrent access to correlatedCalls

	// Details viewport for scrollable content
	detailsViewport            viewport.Model
	detailsViewportReady       bool
	lastSelectedCallID         string // Track which call details are rendered
	detailsDirty               bool
	detailsPrepared            bool
	detailsCompact             bool
	detailsDurationSecond      int64
	correlationRevision        uint64 // Protected by correlatedCallMu
	detailsCorrelationRevision uint64
	inspecting                 bool
	resumeFollowing            bool
	inspectedCall              *Call
}

// CorrelatedCall represents a correlated call with multiple legs
type CorrelatedCall struct {
	CorrelationID string
	TagPair       [2]string
	FromUser      string
	ToUser        string
	Legs          []CallLeg
	StartTime     time.Time
	LastSeen      time.Time
	State         string
}

// CallLeg represents one leg of a multi-hop call
type CallLeg struct {
	CallID       string
	HunterID     string
	SrcIP        string
	DstIP        string
	Method       string
	ResponseCode uint32
	PacketCount  int
	StartTime    time.Time
	LastSeen     time.Time
}

// NewCallsView creates a new calls view
func NewCallsView() CallsView {
	return CallsView{
		calls:           make([]Call, 0),
		callIndex:       make(map[string]int),
		selected:        0,
		offset:          0,
		showDetails:     false,
		autoScroll:      true, // Start with auto-scroll enabled
		theme:           themes.Solarized(),
		correlatedCalls: make(map[string]*CorrelatedCall),
	}
}

// SetTheme sets the color theme
func (cv *CallsView) SetTheme(theme themes.Theme) {
	if cv.theme != theme {
		cv.detailsDirty = true
	}
	cv.theme = theme
}

// SetSize sets the dimensions
func (cv *CallsView) SetSize(width, height int) {
	cv.width = width
	cv.height = height
}

// SetCalls updates the call list
func (cv *CallsView) SetCalls(calls []Call) {
	cv.detailsDirty = true
	oldLen := len(cv.calls)
	wasAtTop := (oldLen == 0) || (cv.selected == 0)
	wasAtBottom := (oldLen == 0) || (cv.selected >= oldLen-1)

	// Remember the selected call ID before updating the list
	// This allows us to maintain selection when calls are removed/reordered
	var selectedCallID string
	if cv.selected >= 0 && cv.selected < oldLen {
		selectedCallID = cv.calls[cv.selected].CallID
	}

	// Calls are pre-sorted by upstream (CallStore/CallAggregator) by StartTime then CallID
	cv.calls = calls

	// Build callID -> index map for O(1) lookup
	cv.callIndex = make(map[string]int, len(calls))
	for i, call := range calls {
		cv.callIndex[call.CallID] = i
	}

	// Try to maintain selection on the same call by ID using O(1) map lookup
	newIndex := -1
	if selectedCallID != "" {
		if idx, ok := cv.callIndex[selectedCallID]; ok {
			newIndex = idx
		}
	}

	if len(cv.calls) == 0 {
		// Empty list
		cv.selected = 0
		cv.offset = 0
		return
	}

	if newIndex >= 0 {
		// Previously selected call still exists - keep it selected
		cv.selected = newIndex

		// Handle top-of-list behavior: if user was at top and a new call took the top spot,
		// keep selection at top (follow new oldest calls)
		// Note: We don't check len(cv.calls) > oldLen because at max capacity
		// with LRU eviction, the list size stays constant even as new calls arrive.
		if !cv.inspecting && wasAtTop && cv.selected > 0 {
			// User was at top, but their call moved down (new call inserted at top)
			// Stay at top to follow new calls
			cv.selected = 0
		}

		// Handle bottom auto-scroll behavior when the selected call is found
		if cv.autoScroll && cv.selected == len(cv.calls)-1 {
			// Already at bottom with autoScroll enabled - stay there
		} else if cv.selected != len(cv.calls)-1 {
			// Selected call is no longer at the bottom (new calls arrived after it)
			if !cv.inspecting && cv.autoScroll && wasAtBottom {
				// Auto-scroll was enabled and user was at the bottom
				// Move selection to the new bottom to follow new calls.
				// Note: We don't check len(cv.calls) > oldLen because at max capacity
				// with LRU eviction, the list size stays constant even as new calls arrive.
				cv.selected = len(cv.calls) - 1
			}
			// If autoScroll was off or user wasn't at bottom:
			// keep selection on the same call (no change needed)
		}
		// Note: if autoScroll is false and selected is at bottom, no special handling needed
	} else {
		// Selected call was removed from the filtered list
		if !cv.inspecting && cv.autoScroll && wasAtBottom {
			// Was auto-scrolling at bottom - go to new bottom
			cv.selected = len(cv.calls) - 1
		} else {
			// Keep selection at same index position (or clamp to end)
			// This provides better UX when a call in the middle is removed
			if cv.selected >= len(cv.calls) {
				cv.selected = len(cv.calls) - 1
			}
			// The call they were watching is gone - disable auto-scroll so they
			// can re-orient. Without this, subsequent updates could unexpectedly
			// jump the selection to the bottom.
			cv.autoScroll = false
		}
	}

	cv.adjustOffset()

	if cv.selected < 0 {
		cv.selected = 0
	}
}

// GetSelected returns the currently selected call
func (cv *CallsView) GetSelected() *Call {
	if cv.selected >= 0 && cv.selected < len(cv.calls) {
		return &cv.calls[cv.selected]
	}
	return nil
}

// SelectNext moves selection down
func (cv *CallsView) SelectNext() {
	if cv.selected < len(cv.calls)-1 {
		cv.selected++
		cv.adjustOffset()
		// Re-enable auto-scroll if we reached the bottom
		if cv.selected == len(cv.calls)-1 {
			cv.autoScroll = true
		} else {
			cv.autoScroll = false
		}
	}
}

// SelectPrevious moves selection up
func (cv *CallsView) SelectPrevious() {
	if cv.selected > 0 {
		cv.selected--
		cv.adjustOffset()
		// Disable auto-scroll when user manually navigates up
		cv.autoScroll = false
	}
}

// ToggleDetails toggles the details panel
func (cv *CallsView) ToggleDetails() {
	cv.showDetails = !cv.showDetails
}

// IsShowingDetails returns whether the details panel is visible
func (cv *CallsView) IsShowingDetails() bool {
	return cv.showDetails
}

// GotoTop moves to the first call
func (cv *CallsView) GotoTop() {
	if len(cv.calls) > 0 {
		cv.selected = 0
		cv.offset = 0
		// Disable auto-scroll when jumping to top
		cv.autoScroll = false
	}
}

// GotoBottom moves to the last call
func (cv *CallsView) GotoBottom() {
	if len(cv.calls) > 0 {
		cv.selected = len(cv.calls) - 1
		cv.adjustOffset()
		// Re-enable auto-scroll when going to bottom
		cv.autoScroll = true
	}
}

// IsAutoScrolling returns whether auto-scroll is enabled
func (cv *CallsView) IsAutoScrolling() bool {
	return cv.autoScroll
}

// ScrollDetailsUp scrolls the details viewport up
func (cv *CallsView) ScrollDetailsUp() {
	if cv.detailsViewportReady {
		cv.detailsViewport.LineUp(1)
	}
}

// ScrollDetailsDown scrolls the details viewport down
func (cv *CallsView) ScrollDetailsDown() {
	if cv.detailsViewportReady {
		cv.detailsViewport.LineDown(1)
	}
}

// ScrollDetailsPageUp scrolls the details viewport up by a page
func (cv *CallsView) ScrollDetailsPageUp() {
	if cv.detailsViewportReady {
		cv.detailsViewport.ViewUp()
	}
}

// ScrollDetailsPageDown scrolls the details viewport down by a page
func (cv *CallsView) ScrollDetailsPageDown() {
	if cv.detailsViewportReady {
		cv.detailsViewport.ViewDown()
	}
}

// ScrollDetailsToTop scrolls the details viewport to the top
func (cv *CallsView) ScrollDetailsToTop() {
	if cv.detailsViewportReady {
		cv.detailsViewport.GotoTop()
	}
}

// ScrollDetailsToBottom scrolls the details viewport to the bottom
func (cv *CallsView) ScrollDetailsToBottom() {
	if cv.detailsViewportReady {
		cv.detailsViewport.GotoBottom()
	}
}

// GetOffset returns the current scroll offset
func (cv *CallsView) GetOffset() int {
	return cv.offset
}

func (cv *CallsView) TableScrollState(height int) (total, visible, offset int) {
	return len(cv.calls), max(1, height-5), cv.offset
}

func (cv *CallsView) DetailsScrollState() (total, visible, offset int) {
	if !cv.detailsViewportReady {
		return 0, 0, 0
	}
	return cv.detailsViewport.TotalLineCount(), cv.detailsViewport.Height, cv.detailsViewport.YOffset
}

func (cv *CallsView) SetDetailsScrollOffset(offset int) {
	if cv.detailsViewportReady {
		cv.detailsViewport.SetYOffset(offset)
	}
}

// SetTableScrollOffset scrolls the table and places selection at its first row.
func (cv *CallsView) SetTableScrollOffset(offset, height int) {
	if len(cv.calls) == 0 {
		return
	}
	visible := max(1, height-5)
	cv.offset = min(max(0, offset), max(0, len(cv.calls)-visible))
	cv.selected = cv.offset
	cv.autoScroll = false
}

// GetCalls returns the current call list
func (cv *CallsView) GetCalls() []Call {
	return cv.calls
}

// SetSelected sets the selected call index directly (for mouse clicks)
func (cv *CallsView) SetSelected(index int) {
	if index < 0 {
		index = 0
	}
	if index >= len(cv.calls) {
		index = len(cv.calls) - 1
	}
	if index < 0 {
		index = 0
	}
	cv.selected = index
	cv.adjustOffset()
	// Disable auto-scroll when manually selecting
	cv.autoScroll = false
	// Re-enable auto-scroll if we're at the bottom
	if len(cv.calls) > 0 && cv.selected == len(cv.calls)-1 {
		cv.autoScroll = true
	}
}

// ClearCorrelatedCalls removes correlation state when a new capture is installed.
func (cv *CallsView) ClearCorrelatedCalls() {
	cv.correlatedCallMu.Lock()
	clear(cv.correlatedCalls)
	cv.correlationRevision++
	cv.correlatedCallMu.Unlock()
}

// SetCorrelatedCalls updates the correlated calls data
func (cv *CallsView) SetCorrelatedCalls(correlatedCallsInfo []types.CorrelatedCallInfo) {
	cv.correlatedCallMu.Lock()
	defer cv.correlatedCallMu.Unlock()
	if len(correlatedCallsInfo) > 0 {
		cv.correlationRevision++
	}

	// Import types package at the top of the file
	// Convert types.CorrelatedCallInfo to internal CorrelatedCall
	for _, info := range correlatedCallsInfo {
		cc := &CorrelatedCall{
			CorrelationID: info.CorrelationID,
			TagPair:       info.TagPair,
			FromUser:      info.FromUser,
			ToUser:        info.ToUser,
			StartTime:     info.StartTime,
			LastSeen:      info.LastSeen,
			State:         info.State,
			Legs:          make([]CallLeg, len(info.Legs)),
		}

		// Convert legs
		for i, leg := range info.Legs {
			cc.Legs[i] = CallLeg{
				CallID:       leg.CallID,
				HunterID:     leg.HunterID,
				SrcIP:        leg.SrcIP,
				DstIP:        leg.DstIP,
				Method:       leg.Method,
				ResponseCode: leg.ResponseCode,
				PacketCount:  leg.PacketCount,
				StartTime:    leg.StartTime,
				LastSeen:     leg.LastSeen,
			}

			// Index by Call-ID for quick lookup
			cv.correlatedCalls[leg.CallID] = cc
		}
	}
}

// Update handles messages
func (cv *CallsView) Update(msg tea.Msg) tea.Cmd {
	switch msg := msg.(type) {
	case tea.KeyMsg:
		switch msg.String() {
		case "up", "k":
			cv.SelectPrevious()
		case "down", "j":
			cv.SelectNext()
		case "d":
			cv.ToggleDetails()
		case "home", "g":
			cv.GotoTop()
		case "end", "G":
			cv.GotoBottom()
		case "pgup":
			cv.PageUp()
		case "pgdown":
			cv.PageDown()
		}
	}
	return nil
}

// adjustOffset ensures the selected call is visible
func (cv *CallsView) adjustOffset() {
	contentHeight := cv.height - 3
	visibleLines := contentHeight - 2 // Subtract header lines
	if visibleLines < 1 {
		visibleLines = 1
	}

	// Scroll up if there's blank space at the bottom (list shrunk)
	// This ensures we don't show empty space when calls are removed
	maxOffset := len(cv.calls) - visibleLines
	if maxOffset < 0 {
		maxOffset = 0
	}
	if cv.offset > maxOffset {
		cv.offset = maxOffset
	}

	// Cursor above visible area
	if cv.selected < cv.offset {
		cv.offset = cv.selected
	}

	// Cursor below visible area
	if cv.selected >= cv.offset+visibleLines {
		cv.offset = cv.selected - visibleLines + 1
	}

	// Ensure offset is valid
	if cv.offset < 0 {
		cv.offset = 0
	}
}

// PageUp moves up one page
func (cv *CallsView) PageUp() {
	contentHeight := cv.height - 3
	pageSize := contentHeight - 2
	if pageSize < 1 {
		pageSize = 1
	}

	cv.selected -= pageSize
	if cv.selected < 0 {
		cv.selected = 0
	}
	cv.adjustOffset()
	// Disable auto-scroll when paging up
	cv.autoScroll = false
}

// PageDown moves down one page
func (cv *CallsView) PageDown() {
	contentHeight := cv.height - 3
	pageSize := contentHeight - 2
	if pageSize < 1 {
		pageSize = 1
	}

	cv.selected += pageSize
	if cv.selected >= len(cv.calls) {
		cv.selected = len(cv.calls) - 1
	}
	if cv.selected < 0 {
		cv.selected = 0
	}
	cv.adjustOffset()
	// Re-enable auto-scroll if we reached the bottom
	if cv.selected == len(cv.calls)-1 {
		cv.autoScroll = true
	} else {
		cv.autoScroll = false
	}
}

// View renders the calls view (full width, unfocused)
func (cv *CallsView) View() string {
	if len(cv.calls) == 0 {
		return cv.renderEmpty()
	}

	// Full width table (unfocused when no details panel)
	return cv.RenderTable(cv.width, cv.height, false)
}

// RenderTable renders just the calls table with specified width and height
func (cv *CallsView) RenderTable(width, height int, focused bool) string {
	if len(cv.calls) == 0 {
		style := lipgloss.NewStyle().
			Foreground(cv.theme.StatusBarFg).
			Italic(true).
			Width(width).
			Height(height).
			Align(lipgloss.Center, lipgloss.Center)

		return style.Render("No active VoIP calls")
	}

	return cv.renderTableWithSize(width, height, focused)
}

// SetInspecting keeps the selected call stable while the list is hidden and
// restores its prior following preference when the list becomes visible again.
func (cv *CallsView) SetInspecting(inspecting bool) {
	if cv.inspecting == inspecting {
		return
	}
	if inspecting {
		cv.resumeFollowing = cv.autoScroll
		cv.autoScroll = false
		if call := cv.GetSelected(); call != nil {
			copy := *call
			cv.inspectedCall = &copy
		}
	}
	cv.inspecting = inspecting
	if !inspecting {
		cv.inspectedCall = nil
		cv.autoScroll = cv.resumeFollowing
		cv.resumeFollowing = false
		if cv.autoScroll {
			cv.GotoBottom()
		}
	}
}

func (cv *CallsView) detailCall() *Call {
	if cv.inspecting && cv.inspectedCall != nil {
		// Refresh a retained call's metrics without replacing an evicted selection.
		if i, ok := cv.callIndex[cv.inspectedCall.CallID]; ok {
			return &cv.calls[i]
		}
		return cv.inspectedCall
	}
	return cv.GetSelected()
}

// PrepareDetails commits detail sizing and content before rendering/input.
// Hidden panes retain their scroll state; only selecting another call resets it.
func (cv *CallsView) PrepareDetails(width, height int) {
	cv.prepareDetailsAt(width, height, time.Now())
}

func (cv *CallsView) prepareDetailsAt(width, height int, now time.Time) {
	if width <= 0 || height <= 0 {
		return
	}
	_, _, cw, ch := DetailPaneGeometry(width, height)
	widthChanged := cv.detailsViewport.Width != cw
	if !cv.detailsViewportReady {
		cv.detailsViewport = viewport.New(cw, ch)
		cv.detailsViewportReady = true
	}
	offset := cv.detailsViewport.YOffset
	cv.detailsViewport.Width, cv.detailsViewport.Height = cw, ch
	call := cv.detailCall()
	if call == nil {
		if cv.detailsPrepared {
			cv.detailsViewport.SetContent("")
		}
		cv.lastSelectedCallID = ""
		cv.detailsPrepared = false
		return
	}
	duration := call.Duration
	if call.State == CallStateActive || call.State == CallStateRTPOnly {
		duration = now.Sub(call.StartTime)
	}
	durationSecond := int64(duration / time.Second)
	compact := height < 12
	cv.correlatedCallMu.RLock()
	correlationRevision := cv.correlationRevision
	cv.correlatedCallMu.RUnlock()
	if cv.detailsPrepared && !cv.detailsDirty && !widthChanged &&
		call.CallID == cv.lastSelectedCallID && compact == cv.detailsCompact &&
		durationSecond == cv.detailsDurationSecond && correlationRevision == cv.detailsCorrelationRevision {
		// Height changes only need to clamp the existing viewport offset.
		cv.detailsViewport.SetYOffset(offset)
		return
	}
	cv.detailsViewport.SetContent(wrapDetailContent(cv.renderCallDetailsContent(call, cw, duration), cw, compact))
	if call.CallID != cv.lastSelectedCallID {
		offset = 0
	}
	cv.lastSelectedCallID = call.CallID
	cv.detailsPrepared = true
	cv.detailsDirty = false
	cv.detailsCompact = compact
	cv.detailsDurationSecond = durationSecond
	cv.detailsCorrelationRevision = correlationRevision
	cv.detailsViewport.SetYOffset(offset)
	if cv.inspecting {
		copy := *call
		cv.inspectedCall = &copy
	}
}

// RenderDetails is read-only; PrepareDetails owns viewport state.
func (cv *CallsView) RenderDetails(width, height int, focused bool) string {
	content := cv.detailsViewport.View()
	if cv.detailCall() == nil {
		_, _, cw, _ := DetailPaneGeometry(width, height)
		content = wrapDetailContent("Select a call to view details", cw, false)
	}
	return renderDetailPane(content, width, height, focused, cv.theme)
}

// renderEmpty shows a message when no calls are present
func (cv *CallsView) renderEmpty() string {
	style := lipgloss.NewStyle().
		Foreground(cv.theme.StatusBarFg).
		Italic(true).
		Width(cv.width).
		Height(cv.height).
		Align(lipgloss.Center, lipgloss.Center)

	return style.Render("No active VoIP calls")
}

// renderTableWithSize shows the calls table with specified dimensions
func (cv *CallsView) renderTableWithSize(width, height int, focused bool) string {
	// Calculate available width for content
	// borderWidth = width - 2, lipgloss Width() includes padding, so content = borderWidth - 4 = width - 6
	availableWidth := width - 6

	const spaceBetweenColumns = 9 // 10 columns = 9 spaces

	var callIDWidth, startTimeWidth, endTimeWidth, fromWidth, toWidth, stateWidth, durationWidth, codecWidth, qualityWidth, nodeWidth int

	// Calculate remaining width after spaces
	contentWidth := availableWidth - spaceBetweenColumns

	if contentWidth < 80 {
		// Very narrow - use minimal fixed widths, give rest to CallID
		// Duration needs 7 chars for "114h12m"
		startTimeWidth = 6
		endTimeWidth = 5
		fromWidth = 5
		toWidth = 5
		stateWidth = 6
		durationWidth = 7
		codecWidth = 3
		qualityWidth = 3
		nodeWidth = 4
		fixedCols := startTimeWidth + endTimeWidth + fromWidth + toWidth + stateWidth + durationWidth + codecWidth + qualityWidth + nodeWidth
		callIDWidth = contentWidth - fixedCols
		if callIDWidth < 6 {
			callIDWidth = 6
		}
	} else if contentWidth < 120 {
		// Medium width - balanced columns
		// Duration needs 7 chars for "114h12m"
		startTimeWidth = 8
		endTimeWidth = 6
		fromWidth = 7
		toWidth = 7
		stateWidth = 7
		durationWidth = 7
		codecWidth = 4
		qualityWidth = 3
		nodeWidth = 6
		fixedCols := startTimeWidth + endTimeWidth + fromWidth + toWidth + stateWidth + durationWidth + codecWidth + qualityWidth + nodeWidth
		callIDWidth = contentWidth - fixedCols
		if callIDWidth < 8 {
			callIDWidth = 8
		}
		if callIDWidth > 18 {
			callIDWidth = 18
			// Redistribute excess to from/to
			excess := contentWidth - fixedCols - 18
			fromWidth += excess / 2
			toWidth += excess - excess/2
		}
	} else {
		// Wide terminal - generous columns
		startTimeWidth = 12
		endTimeWidth = 12
		stateWidth = 8
		durationWidth = 7
		codecWidth = 6
		qualityWidth = 5
		nodeWidth = 12

		// Flexible columns get remaining space
		fixedCols := startTimeWidth + endTimeWidth + stateWidth + durationWidth + codecWidth + qualityWidth + nodeWidth
		flexibleSpace := contentWidth - fixedCols

		// Distribute: 40% callID, 25% from, 25% to, rest to node
		callIDWidth = flexibleSpace * 40 / 100
		fromWidth = flexibleSpace * 25 / 100
		toWidth = flexibleSpace * 25 / 100
		nodeWidth += flexibleSpace - callIDWidth - fromWidth - toWidth
	}

	// Header style - match packet list style (bold, reversed)
	headerStyle := lipgloss.NewStyle().
		Bold(true).
		Foreground(cv.theme.HeaderBg).
		Reverse(true).
		Inline(true)

	rowStyle := lipgloss.NewStyle().
		Foreground(cv.theme.Foreground).
		Inline(true)

	selectedStyle := lipgloss.NewStyle().
		Foreground(cv.theme.SelectionBg).
		Reverse(true).
		Bold(true).
		Inline(true)

	// Build header - match packet list format
	header := fmt.Sprintf("%-*s %-*s %-*s %-*s %-*s %-*s %-*s %-*s %-*s %-*s",
		callIDWidth, truncateCallsView("Call ID", callIDWidth),
		fromWidth, truncateCallsView("From", fromWidth),
		toWidth, truncateCallsView("To", toWidth),
		startTimeWidth, truncateCallsView("Start", startTimeWidth),
		endTimeWidth, truncateCallsView("End", endTimeWidth),
		stateWidth, truncateCallsView("State", stateWidth),
		durationWidth, truncateCallsView("Duration", durationWidth),
		codecWidth, truncateCallsView("Codec", codecWidth),
		qualityWidth, truncateCallsView("Quality", qualityWidth),
		nodeWidth, truncateCallsView("Origin", nodeWidth))

	// Border width depends on whether we're in split view or full width
	// Full width: width - 2
	// Split view: use passed width directly (already accounts for split)
	borderWidth := width - 2

	// Focus styling
	borderColor := cv.theme.BorderColor
	borderType := lipgloss.RoundedBorder()
	if focused {
		borderColor = cv.theme.SelectionBg  // Cyan when focused
		borderType = lipgloss.ThickBorder() // Heavy box characters when focused
	}

	borderStyle := lipgloss.NewStyle().
		BorderForeground(borderColor).
		Border(borderType).
		Padding(1, 2).
		Width(borderWidth)

	var content strings.Builder
	content.WriteString(headerStyle.Render(header))
	content.WriteString("\n")

	// Build rows
	contentHeight := height - 3       // Account for border overhead
	visibleLines := contentHeight - 2 // Subtract header lines
	if visibleLines < 1 {
		visibleLines = 1
	}

	visibleStart := cv.offset
	visibleEnd := cv.offset + visibleLines
	if visibleEnd > len(cv.calls) {
		visibleEnd = len(cv.calls)
	}

	for i := visibleStart; i < visibleEnd; i++ {
		call := cv.calls[i]

		// Calculate duration
		duration := call.Duration
		if call.State == CallStateActive || call.State == CallStateRTPOnly {
			duration = time.Since(call.StartTime)
		}

		// Format timestamps (time only for table, full timestamp in details panel)
		startTime := call.StartTime.Format("15:04:05.000")
		endTime := "N/A"
		if !call.EndTime.IsZero() {
			endTime = call.EndTime.Format("15:04:05.000")
		} else if call.State == CallStateActive {
			endTime = "Active"
		}

		// Format quality (MOS score)
		quality := fmt.Sprintf("%.1f", call.MOS)
		if call.MOS == 0 {
			quality = "N/A"
		}

		// State string - show error code for failed calls (e.g., "E:401", "E:503")
		state := call.State.String()
		if call.State == CallStateFailed && call.LastResponseCode > 0 {
			state = fmt.Sprintf("E:%d", call.LastResponseCode)
		}

		// Use cached SIP URIs if available, otherwise extract them
		fromURI := call.FromURI
		if fromURI == "" {
			fromURI = ExtractSIPURI(call.From)
		}
		toURI := call.ToURI
		if toURI == "" {
			toURI = ExtractSIPURI(call.To)
		}

		row := fmt.Sprintf("%-*s %-*s %-*s %-*s %-*s %-*s %-*s %-*s %-*s %-*s",
			callIDWidth, truncateCallsView(call.CallID, callIDWidth),
			fromWidth, truncateCallsView(fromURI, fromWidth),
			toWidth, truncateCallsView(toURI, toWidth),
			startTimeWidth, truncateCallsView(startTime, startTimeWidth),
			endTimeWidth, truncateCallsView(endTime, endTimeWidth),
			stateWidth, truncateCallsView(state, stateWidth),
			durationWidth, nodesview.FormatDuration(int64(duration)),
			codecWidth, truncateCallsView(call.Codec, codecWidth),
			qualityWidth, quality,
			nodeWidth, truncateCallsView(call.NodeID, nodeWidth))

		if i == cv.selected {
			content.WriteString(selectedStyle.Render(row))
		} else {
			// Color by state
			style := rowStyle
			switch call.State {
			case CallStateTrying, CallStateRinging, CallStateProgress:
				style = style.Foreground(cv.theme.TCPColor) // Cyan - pre-answer states
			case CallStateActive:
				style = style.Foreground(cv.theme.InfoColor) // Blue - active call
			case CallStateRTPOnly:
				style = style.Foreground(cv.theme.SuccessColor) // Green - RTP only
			case CallStateFailed:
				style = style.Foreground(cv.theme.ErrorColor) // Red - actual errors
			case CallStateCancelled:
				style = style.Foreground(cv.theme.DNSColor) // Yellow - cancelled before answer
			case CallStateBusy:
				style = style.Foreground(cv.theme.WarningColor) // Orange - callee busy
			case CallStateEnded:
				style = style.Foreground(cv.theme.FilterColor) // Violet - ended normally
			case CallStateMessage:
				style = style.Foreground(cv.theme.FilterColor) // Violet - completed SMS/MESSAGE transaction
			}
			content.WriteString(style.Render(row))
		}

		if i < visibleEnd-1 {
			content.WriteString("\n")
		}
	}

	// Pad remaining space to maintain consistent height
	linesRendered := visibleEnd - visibleStart
	for i := linesRendered; i < visibleLines; i++ {
		if i > 0 || linesRendered > 0 {
			content.WriteString("\n")
		}
	}

	return borderStyle.Height(contentHeight).Render(content.String())
}

// sanitizeCallString removes problematic characters that can break terminal rendering
func sanitizeCallString(s string) string {
	// Fast path: check if sanitization is needed
	needsSanitization := false
	for _, r := range s {
		if (r < 32 && r != '\t') || r == 127 || r == 0xFFFD {
			needsSanitization = true
			break
		}
	}

	if !needsSanitization {
		return s // Return original string, no allocation
	}

	// Slow path: sanitize the string
	runes := []rune(s)
	for i, r := range runes {
		if r < 32 && r != '\t' {
			runes[i] = ' '
		} else if r == 127 {
			runes[i] = ' '
		} else if r == 0xFFFD {
			runes[i] = '?'
		}
	}
	return string(runes)
}

// truncateCallsView truncates a string to fit width with ellipsis if needed
func truncateCallsView(s string, width int) string {
	// Sanitize first to remove newlines and control characters
	s = sanitizeCallString(s)

	if len(s) <= width {
		return s
	}
	if width <= 3 {
		return s[:width]
	}
	return s[:width-3] + "..."
}

// renderCallDetailsContent generates call details content for the viewport
func (cv *CallsView) renderCallDetailsContent(selectedCall *Call, width int, duration time.Duration) string {
	// Look up correlated call data
	cv.correlatedCallMu.RLock()
	correlatedCall, hasCorrelation := cv.correlatedCalls[selectedCall.CallID]
	cv.correlatedCallMu.RUnlock()

	// Title style
	titleStyle := lipgloss.NewStyle().
		Bold(true).
		Foreground(cv.theme.InfoColor)

	// Section header style
	sectionHeaderStyle := lipgloss.NewStyle().
		Bold(true).
		Foreground(cv.theme.SuccessColor)

	// Build details content
	var content strings.Builder

	// Call Details section
	content.WriteString(titleStyle.Render("📞 Call Details"))
	content.WriteString("\n")
	content.WriteString(fmt.Sprintf("Call-ID: %s\n", selectedCall.CallID))
	// Use cached URIs if available
	fromURI := selectedCall.FromURI
	if fromURI == "" {
		fromURI = ExtractSIPURI(selectedCall.From)
	}
	toURI := selectedCall.ToURI
	if toURI == "" {
		toURI = ExtractSIPURI(selectedCall.To)
	}
	content.WriteString(fmt.Sprintf("From: %s\n", fromURI))
	content.WriteString(fmt.Sprintf("To: %s\n", toURI))

	// Show origin (interface, node, or file)
	if selectedCall.NodeID != "" {
		content.WriteString(fmt.Sprintf("Origin: %s\n", selectedCall.NodeID))
	}

	// Show state with error code and reason phrase for failed/busy calls
	if selectedCall.LastResponseCode > 0 {
		reason := SIPReasonPhrase(selectedCall.LastResponseCode)
		if reason != "" {
			content.WriteString(fmt.Sprintf("State: %s (SIP %d %s)\n", selectedCall.State.String(), selectedCall.LastResponseCode, reason))
		} else {
			content.WriteString(fmt.Sprintf("State: %s (SIP %d)\n", selectedCall.State.String(), selectedCall.LastResponseCode))
		}
	} else {
		content.WriteString(fmt.Sprintf("State: %s\n", selectedCall.State.String()))
	}

	// Show start time
	if !selectedCall.StartTime.IsZero() {
		content.WriteString(fmt.Sprintf("Started: %s\n", selectedCall.StartTime.Format("2006-01-02 15:04:05.000")))
	}

	// Show end time if available
	if !selectedCall.EndTime.IsZero() {
		content.WriteString(fmt.Sprintf("Ended: %s\n", selectedCall.EndTime.Format("2006-01-02 15:04:05.000")))
	}

	content.WriteString(fmt.Sprintf("Duration: %s\n", nodesview.FormatDuration(int64(duration))))

	if selectedCall.Codec != "" {
		content.WriteString(fmt.Sprintf("Codec: %s\n", selectedCall.Codec))
	}
	if selectedCall.MOS > 0 {
		content.WriteString(fmt.Sprintf("Quality (MOS): %.1f\n", selectedCall.MOS))
	}

	content.WriteString(renderSMSDetails(selectedCall, sectionHeaderStyle))

	// SDP Endpoints section (for debugging RTP correlation)
	content.WriteString("\n")
	content.WriteString(sectionHeaderStyle.Render("SDP RTP Endpoints:"))
	content.WriteString("\n")
	if len(selectedCall.SDPEndpoints) > 0 {
		for _, endpoint := range selectedCall.SDPEndpoints {
			content.WriteString(fmt.Sprintf("  • %s\n", endpoint))
		}
	} else {
		content.WriteString("  (none registered)\n")
	}

	// Correlation section (if available)
	if hasCorrelation && correlatedCall != nil && len(correlatedCall.Legs) > 1 {
		content.WriteString("\n")
		content.WriteString(sectionHeaderStyle.Render(fmt.Sprintf("Correlation (%d legs across B2BUA hops):", len(correlatedCall.Legs))))
		content.WriteString("\n\n")

		// Sort legs by start time for chronological display
		legs := make([]CallLeg, len(correlatedCall.Legs))
		copy(legs, correlatedCall.Legs)
		sort.Slice(legs, func(i, j int) bool {
			return legs[i].StartTime.Before(legs[j].StartTime)
		})

		// Render each leg
		for i, leg := range legs {
			legStyle := lipgloss.NewStyle().
				Border(lipgloss.RoundedBorder()).
				BorderForeground(cv.theme.BorderColor).
				Padding(0, 1).
				MarginBottom(1).
				Width(max(1, width-2))

			var legContent strings.Builder
			legContent.WriteString(fmt.Sprintf("Leg %d: %s\n", i+1, leg.HunterID))
			legContent.WriteString(fmt.Sprintf("  Call-ID: %s\n", leg.CallID))
			legContent.WriteString(fmt.Sprintf("  Route: %s → %s\n", leg.SrcIP, leg.DstIP))
			legContent.WriteString(fmt.Sprintf("  Packets: %d\n", leg.PacketCount))

			// Calculate timing delta from first leg
			if i == 0 {
				legContent.WriteString(fmt.Sprintf("  Started: %s\n", leg.StartTime.Format("2006-01-02 15:04:05.000")))
			} else {
				delta := leg.StartTime.Sub(legs[0].StartTime)
				legContent.WriteString(fmt.Sprintf("  Started: %s (+%s)\n",
					leg.StartTime.Format("2006-01-02 15:04:05.000"),
					formatMilliseconds(delta)))
			}

			if leg.Method != "" {
				legContent.WriteString(fmt.Sprintf("  Method: %s\n", leg.Method))
			}
			if leg.ResponseCode > 0 {
				reason := SIPReasonPhrase(leg.ResponseCode)
				if reason != "" {
					legContent.WriteString(fmt.Sprintf("  Response: %d %s\n", leg.ResponseCode, reason))
				} else {
					legContent.WriteString(fmt.Sprintf("  Response: %d\n", leg.ResponseCode))
				}
			}

			if width >= 30 {
				content.WriteString(legStyle.Render(wrapDetailContent(legContent.String(), max(1, width-4), false)))
			} else {
				content.WriteString(wrapDetailContent(legContent.String(), width, true))
			}
			// End the margin line so the next card starts at the left edge.
			content.WriteString("\n")
		}

		// Add hint about graph view (for future implementation)
		hintStyle := lipgloss.NewStyle().
			Foreground(cv.theme.StatusBarFg).
			Italic(true)
		content.WriteString("\n")
		content.WriteString(hintStyle.Render("Press 'g' to view call topology graph on Nodes tab (coming soon)"))
	} else if hasCorrelation && correlatedCall != nil {
		content.WriteString("\n")
		content.WriteString(sectionHeaderStyle.Render("Correlation:"))
		content.WriteString("\n")
		content.WriteString("Single leg call (no B2BUA hops detected)\n")
	}

	return content.String()
}

// formatMilliseconds formats a duration as milliseconds with unit
func formatMilliseconds(d time.Duration) string {
	ms := d.Milliseconds()
	if ms < 1000 {
		return fmt.Sprintf("%dms", ms)
	}
	return fmt.Sprintf("%.3fs", float64(ms)/1000.0)
}

// Note: TruncateString() and FormatDuration() helper functions are now
// imported from cmd/tui/components/nodesview package
