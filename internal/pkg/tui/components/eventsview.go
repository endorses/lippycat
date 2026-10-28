//go:build tui || all

package components

import (
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/charmbracelet/bubbles/viewport"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
	"github.com/endorses/lippycat/internal/pkg/eventquery"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/logschema"
	"github.com/endorses/lippycat/internal/pkg/tui/themes"
)

const (
	maxEventFieldRunes = 512
	maxEventListItems  = 64
	eventTimeWidth     = 12
	eventKindWidth     = 13
	eventOriginWidth   = 16
	// 21 fits a maximum-length IPv4 address:port endpoint.
	eventEndpointWidth    = 21
	eventKindMinWidth     = 4
	eventOriginMinWidth   = 5
	eventEndpointMinWidth = 12
	eventInfoMinWidth     = 10
)

// EventItem is the immutable presentation record retained by EventStore.
type EventItem struct {
	Event           events.Event
	ArrivalSequence uint64
	ArrivedAt       time.Time
}

// eventIDPositions tracks the first and last retained occurrence of a stable ID.
// Absolute positions survive front trims and backing-slice compaction.
type eventIDPositions struct{ first, last uint64 }

// EventsView renders a protocol-neutral event timeline and detail panel.
type EventsView struct {
	virtual                 bool
	virtualTotal            uint64
	virtualCursor           uint64
	virtualOffset           uint64
	virtualWindowStart      uint64
	virtualItems            []EventItem
	virtualDetail           *EventItem
	items                   []EventItem
	itemStorage             []EventItem
	itemBase                uint64
	positions               map[string]eventIDPositions
	nextDuplicate           map[uint64]uint64
	selectedID              string
	offset                  int
	width, height           int
	theme                   themes.Theme
	offlinePacketNavigation bool
	relatedPacketsKnown     bool
	relatedPacketsAvailable bool
	detailsViewport         viewport.Model
	detailsViewportReady    bool
	detailsSelectedID       string
	inspecting              bool
	inspectedEvent          *EventItem
	timelineCache           eventTimelineCache
	timelineGeneration      uint64
}

func NewEventsView() *EventsView { return &EventsView{theme: themes.Solarized()} }

func (v *EventsView) SetTheme(theme themes.Theme) {
	v.theme = theme
	v.detailsSelectedID = ""
}
func (v *EventsView) SetSize(width, height int) {
	if v.width == width && v.height == height {
		return
	}
	v.width, v.height = width, height
	if v.virtual {
		v.virtualOffset = v.virtualTimelineOffset(height, true)
		return
	}
	v.offset = v.timelineOffset(height, v.indexByID(v.selectedID))
}

// PrepareLayout prepares presentation state during Update, after event selection,
// availability, and pane dimensions have been applied. Rendering never rebuilds
// the detail projection or changes the timeline's hit-testing offset.
// Zero detail dimensions leave the hidden detail pane and its scroll cache alone.
func (v *EventsView) PrepareLayout(timelineWidth, timelineHeight, detailsWidth, detailsHeight int) {
	v.SetSize(timelineWidth, timelineHeight)
	v.prepareTimeline()
	v.PrepareDetails(detailsWidth, detailsHeight)
}

// PrepareDetails sizes details without changing a hidden timeline's geometry.
func (v *EventsView) PrepareDetails(detailsWidth, detailsHeight int) {
	if detailsWidth <= 0 || detailsHeight <= 0 {
		return
	}
	_, _, contentWidth, contentHeight := DetailPaneGeometry(detailsWidth, detailsHeight)
	widthChanged := v.detailsViewport.Width != contentWidth
	oldOffset := v.detailsViewport.YOffset
	if !v.detailsViewportReady {
		v.detailsViewport = viewport.New(contentWidth, contentHeight)
		v.detailsViewportReady = true
	} else {
		v.detailsViewport.Width = contentWidth
		v.detailsViewport.Height = contentHeight
	}
	item, found := v.DetailSelection()
	selectedID := ""
	if found {
		selectedID = v.detailSelectionKey(item)
	}
	if v.detailsSelectedID == selectedID && found && !widthChanged {
		v.detailsViewport.SetYOffset(v.detailsViewport.YOffset)
		return
	}
	if !found {
		v.detailsSelectedID = ""
		v.detailsViewport.SetContent("")
		v.detailsViewport.GotoTop()
		return
	}
	selectionChanged := v.detailsSelectedID != selectedID
	v.detailsSelectedID = selectedID
	v.detailsViewport.SetContent(v.renderEventDetailsContent(item, contentWidth))
	if selectionChanged {
		v.detailsViewport.GotoTop()
	} else {
		v.detailsViewport.SetYOffset(oldOffset)
	}

}

func (v *EventsView) timelineOffset(height, selected int) int {
	visibleRows := max(0, max(1, height-4)-1)
	if visibleRows == 0 || len(v.items) == 0 {
		return 0
	}
	selected = max(0, selected)
	offset := min(max(0, v.offset), max(0, len(v.items)-visibleRows))
	if selected < offset {
		offset = selected
	} else if selected >= offset+visibleRows {
		offset = selected - visibleRows + 1
	}
	return offset
}

func (v *EventsView) SetEvents(items []EventItem) {
	if v.virtual {
		v.virtual, v.virtualItems, v.virtualDetail = false, nil, nil
		v.virtualTotal, v.virtualCursor, v.virtualOffset, v.virtualWindowStart = 0, 0, 0, 0
		v.inspecting, v.inspectedEvent = false, nil
		v.detailsSelectedID = ""
	}
	v.timelineGeneration++
	oldSelected := v.indexByID(v.selectedID)
	oldStorage := v.itemStorage
	v.itemStorage = append(v.itemStorage[:0], items...)
	if len(oldStorage) > len(items) {
		clear(oldStorage[len(items):])
	}
	v.items = v.itemStorage
	v.itemBase = 0
	clear(v.positions)
	clear(v.nextDuplicate)
	v.indexAppended(0)
	newSelected := v.indexByID(v.selectedID)
	if oldSelected >= 0 && newSelected >= 0 {
		v.offset += newSelected - oldSelected
	}
	if newSelected >= 0 {
		v.offset = v.timelineOffset(v.height, newSelected)
		return
	}
	if !v.inspecting {
		v.detailsSelectedID = ""
	}
	if len(v.items) == 0 {
		v.selectedID = ""
		v.offset = 0
		return
	}
	v.selectedID = v.items[0].Event.Envelope().EventID
	v.offset = v.timelineOffset(v.height, 0)
}

// EnableVirtualEvents releases live rows and starts an unloaded logical list.
// Window and detail records are borrowed from their owner until replaced or
// cleared. The owner remains responsible for their cache leases and lifetime.
func (v *EventsView) EnableVirtualEvents(total uint64) {
	clear(v.itemStorage)
	v.items, v.itemStorage, v.positions, v.nextDuplicate = nil, nil, nil, nil
	v.selectedID, v.itemBase, v.offset = "", 0, 0
	v.virtual, v.virtualTotal = true, total
	v.virtualCursor, v.virtualOffset, v.virtualWindowStart = 0, 0, 0
	v.virtualItems, v.virtualDetail, v.inspectedEvent = nil, nil, nil
	v.inspecting, v.detailsSelectedID = false, ""
	v.timelineGeneration++
	v.timelineCache = eventTimelineCache{}
}

// SetVirtualWindow borrows a contiguous page at a zero-based logical row. It
// neither copies the page nor changes selection to a repeated event identity.
func (v *EventsView) SetVirtualWindow(total, row uint64, items []EventItem) {
	if !v.virtual {
		v.EnableVirtualEvents(total)
	}
	v.virtualTotal = total
	row = min(row, total)
	if uint64(len(items)) > total-row {
		items = items[:int(total-row)]
	}
	if len(items) == 0 {
		items = nil
	}
	v.virtualWindowStart, v.virtualItems = row, items
	if total == 0 || v.virtualCursor >= total {
		cursor := uint64(0)
		if total != 0 {
			cursor = total - 1
		}
		if v.virtualCursor != cursor || total == 0 {
			v.virtualDetail, v.detailsSelectedID = nil, ""
		}
		v.virtualCursor = cursor
	}
	if selected, ok := v.virtualItemAt(v.virtualCursor); ok && v.virtualDetail != nil && selected.ArrivalSequence != v.virtualDetail.ArrivalSequence {
		v.virtualDetail, v.detailsSelectedID = nil, ""
	}
	v.virtualOffset = v.virtualTimelineOffset(v.height, false)
	v.timelineGeneration++
}

// SetVirtualDetail borrows one separately leased record for detail inspection.
// A nil record clears the previous lease immediately while a new row loads.
func (v *EventsView) SetVirtualDetail(item *EventItem) {
	if !v.virtual {
		return
	}
	if item == nil || v.virtualDetail == nil || item.ArrivalSequence != v.virtualDetail.ArrivalSequence {
		v.detailsSelectedID = ""
	}
	v.virtualDetail, v.inspectedEvent = item, nil
}

func (v *EventsView) IsVirtual() bool  { return v.virtual }
func (v *EventsView) VisibleRows() int { return max(0, v.height-5) }
func (v *EventsView) LogicalCursor() uint64 {
	if v.virtual {
		return v.virtualCursor
	}
	return uint64(max(0, v.indexByID(v.selectedID)))
}
func (v *EventsView) LogicalOffset() uint64 {
	if v.virtual {
		return v.virtualOffset
	}
	return uint64(max(0, v.offset))
}

func (v *EventsView) SetLogicalCursor(row uint64) {
	if !v.virtual {
		if row < uint64(len(v.items)) && v.items[int(row)].Event != nil {
			v.SetSelectedID(v.items[int(row)].Event.Envelope().EventID)
		}
		return
	}
	if v.virtualTotal == 0 {
		row = 0
	} else {
		row = min(row, v.virtualTotal-1)
	}
	if row != v.virtualCursor {
		v.virtualDetail, v.detailsSelectedID = nil, ""
	}
	v.virtualCursor = row
	v.virtualOffset = v.virtualTimelineOffset(v.height, true)
}

func (v *EventsView) SetLogicalOffset(row uint64) {
	if !v.virtual {
		v.SetTimelineScrollOffset(eventIndexInt(row), v.height)
		return
	}
	v.virtualOffset = row
	v.virtualOffset = v.virtualTimelineOffset(v.height, false)
	v.prepareTimeline()
}

func (v *EventsView) virtualTimelineOffset(height int, followCursor bool) uint64 {
	visible := uint64(max(0, height-5))
	if visible == 0 || v.virtualTotal == 0 {
		return 0
	}
	last := uint64(0)
	if v.virtualTotal > visible {
		last = v.virtualTotal - visible
	}
	offset := min(v.virtualOffset, last)
	if followCursor {
		if v.virtualCursor < offset {
			offset = v.virtualCursor
		} else if v.virtualCursor-offset >= visible {
			offset = v.virtualCursor - visible + 1
		}
	}
	return offset
}

func (v *EventsView) virtualItemAt(row uint64) (*EventItem, bool) {
	if row < v.virtualWindowStart || row >= v.virtualTotal || row-v.virtualWindowStart >= uint64(len(v.virtualItems)) {
		return nil, false
	}
	item := &v.virtualItems[int(row-v.virtualWindowStart)]
	return item, item.Event != nil
}

func (v *EventsView) detailSelectionKey(item EventItem) string {
	if v.virtual {
		return fmt.Sprintf("arrival:%d", item.ArrivalSequence)
	}
	return item.Event.Envelope().EventID
}

// PCAP packet views use the local display clock. Persisted events retain UTC
// instants, and only the offline presentation adopts that same local clock.
func (v *EventsView) displayEventTimestamp(timestamp time.Time) time.Time {
	if v.virtual {
		return timestamp.Local()
	}
	return timestamp
}

// eventIndexInt is only for legacy UI adapters. Logical APIs retain uint64.
func eventIndexInt(value uint64) int {
	return int(min(value, uint64(^uint(0)>>1)))
}

func (v *EventsView) LogicalTimelineScrollState(height int) (total, visible, offset uint64) {
	if v.virtual {
		return v.virtualTotal, uint64(max(0, height-5)), v.virtualRenderOffset(height)
	}
	return uint64(len(v.items)), uint64(max(0, height-5)), uint64(max(0, v.offset))
}

// LogicalIndexAtVisibleRow targets logical rows even before their page loads.
func (v *EventsView) LogicalIndexAtVisibleRow(row int) (uint64, bool) {
	if row < 0 || row >= v.VisibleRows() {
		return 0, false
	}
	offset := v.LogicalOffset()
	total := uint64(len(v.items))
	if v.virtual {
		total = v.virtualTotal
	}
	if offset >= total || uint64(row) >= total-offset {
		return 0, false
	}
	return offset + uint64(row), true
}

// AppendEvents copies new rows without rebuilding the retained projection.
// Selection remains pinned until the owner applies its selected stable ID.
func (v *EventsView) AppendEvents(items []EventItem) {
	if v.virtual || len(items) == 0 {
		return
	}
	oldCount := len(v.items)
	start := len(v.itemStorage) - oldCount
	if len(v.itemStorage)+len(items) > cap(v.itemStorage) {
		// Compact only after at least as many rows have been trimmed as remain.
		// Otherwise grow geometrically, keeping append/trim amortized O(delta).
		if start >= oldCount && oldCount+len(items) <= cap(v.itemStorage) {
			copy(v.itemStorage, v.items)
			clear(v.itemStorage[oldCount:])
			v.itemStorage = v.itemStorage[:oldCount]
		} else {
			storage := make([]EventItem, oldCount, max(2*cap(v.itemStorage), oldCount+len(items)))
			copy(storage, v.items)
			v.itemStorage = storage
		}
		start = 0
	}
	v.itemStorage = append(v.itemStorage, items...)
	v.items = v.itemStorage[start:]
	v.indexAppended(oldCount)
	if oldCount == 0 {
		v.selectedID = v.items[0].Event.Envelope().EventID
	}
	v.offset = v.timelineOffset(v.height, v.indexByID(v.selectedID))
}

// TrimOldEvents removes a visible prefix, releasing event references immediately.
// Logical positions are derived from a moving base; surviving IDs are not reindexed.
// For a combined delta, append before trimming to retain the original selection
// as the viewport anchor if the same stable ID is evicted and reintroduced.
func (v *EventsView) TrimOldEvents(count int) {
	if v.virtual {
		return
	}
	count = min(max(count, 0), len(v.items))
	if count == 0 {
		return
	}
	oldSelected := v.indexByID(v.selectedID)
	for i, item := range v.items[:count] {
		if item.Event == nil {
			continue
		}
		id := item.Event.Envelope().EventID
		position := v.itemBase + uint64(i)
		entry := v.positions[id]
		if entry.first == entry.last {
			delete(v.positions, id)
		} else {
			entry.first = v.nextDuplicate[position]
			delete(v.nextDuplicate, position)
			v.positions[id] = entry
		}
	}
	clear(v.items[:count])
	v.items = v.items[count:]
	v.itemBase += uint64(count)
	newSelected := v.indexByID(v.selectedID)
	if oldSelected >= 0 && newSelected >= 0 {
		v.offset += newSelected - oldSelected
	} else {
		// PrepareLayout invalidates details using the final selected ID after
		// trim, append, and owner selection have all been applied. The same
		// immutable ID can be evicted and reintroduced in one delta.
		if len(v.items) == 0 {
			v.selectedID = ""
			v.offset = 0
			return
		}
		v.selectedID = v.items[0].Event.Envelope().EventID
		newSelected = 0
	}
	v.offset = v.timelineOffset(v.height, newSelected)
}

func (v *EventsView) indexAppended(start int) {
	if v.positions == nil {
		v.positions = make(map[string]eventIDPositions, len(v.items))
	}
	for i := start; i < len(v.items); i++ {
		if v.items[i].Event == nil {
			continue
		}
		id := v.items[i].Event.Envelope().EventID
		position := v.itemBase + uint64(i)
		entry, exists := v.positions[id]
		if !exists {
			v.positions[id] = eventIDPositions{first: position, last: position}
			continue
		}
		if v.nextDuplicate == nil {
			v.nextDuplicate = make(map[uint64]uint64)
		}
		v.nextDuplicate[entry.last] = position
		entry.last = position
		v.positions[id] = entry
	}
}

// Selected returns the first retained row with the selected stable ID.
func (v *EventsView) Selected() (EventItem, bool) {
	if v.virtual {
		if item, ok := v.virtualItemAt(v.virtualCursor); ok {
			return *item, true
		}
		return EventItem{}, false
	}
	if i := v.indexByID(v.selectedID); i >= 0 {
		return v.items[i], true
	}
	return EventItem{}, false
}

func (v *EventsView) SetSelectedID(id string) {
	if v.virtual {
		return // Virtual selection belongs to an arrival row, never an event ID.
	}
	if selected := v.indexByID(id); selected >= 0 {
		v.selectedID = id
		v.offset = v.timelineOffset(v.height, selected)
	}
}

func (v *EventsView) SelectedID() string {
	if v.virtual {
		if item, ok := v.Selected(); ok {
			return item.Event.Envelope().EventID
		}
		return ""
	}
	return v.selectedID
}

func (v *EventsView) TimelineScrollState(height int) (total, visible, offset int) {
	if v.virtual {
		t, h, o := v.LogicalTimelineScrollState(height)
		return eventIndexInt(t), eventIndexInt(h), eventIndexInt(o)
	}
	return len(v.items), max(0, height-5), v.offset
}

func (v *EventsView) DetailsScrollState() (total, visible, offset int) {
	if !v.detailsViewportReady {
		return 0, 0, 0
	}
	return v.detailsViewport.TotalLineCount(), v.detailsViewport.Height, v.detailsViewport.YOffset
}

func (v *EventsView) SetDetailsScrollOffset(offset int) {
	if v.detailsViewportReady {
		v.detailsViewport.SetYOffset(offset)
	}
}

// EventIDAtIndex returns a stable selection target for scrollbar navigation.
func (v *EventsView) EventIDAtIndex(index int) (string, bool) {
	if v.virtual {
		if index >= 0 {
			if item, ok := v.virtualItemAt(uint64(index)); ok {
				return item.Event.Envelope().EventID, true
			}
		}
		return "", false
	}
	if index < 0 || index >= len(v.items) || v.items[index].Event == nil {
		return "", false
	}
	return v.items[index].Event.Envelope().EventID, true
}

func (v *EventsView) SetTimelineScrollOffset(offset, height int) {
	if v.virtual {
		v.virtualOffset = uint64(max(0, offset))
		v.virtualOffset = v.virtualTimelineOffset(height, false)
		v.prepareTimeline()
		return
	}
	visible := max(0, height-5)
	v.offset = min(max(0, offset), max(0, len(v.items)-visible))
	v.prepareTimeline()
}

// EventIDAtVisibleRow returns the event at a zero-based data row in the
// currently rendered viewport.
func (v *EventsView) EventIDAtVisibleRow(row int) (string, bool) {
	if v.virtual {
		if index, ok := v.LogicalIndexAtVisibleRow(row); ok {
			if item, ok := v.virtualItemAt(index); ok {
				return item.Event.Envelope().EventID, true
			}
		}
		return "", false
	}
	index := v.offset + row
	if row < 0 || index < 0 || index >= len(v.items) || v.items[index].Event == nil {
		return "", false
	}
	return v.items[index].Event.Envelope().EventID, true
}

func (v *EventsView) SelectNext() {
	if v.virtual {
		if v.virtualTotal != 0 && v.virtualCursor < v.virtualTotal-1 {
			v.SetLogicalCursor(v.virtualCursor + 1)
		}
		return
	}
	i := v.indexByID(v.selectedID)
	if i >= 0 && i+1 < len(v.items) {
		v.selectedID = v.items[i+1].Event.Envelope().EventID
		v.offset = v.timelineOffset(v.height, i+1)
	}
}

func (v *EventsView) SelectPrevious() {
	if v.virtual {
		if v.virtualCursor != 0 {
			v.SetLogicalCursor(v.virtualCursor - 1)
		}
		return
	}
	i := v.indexByID(v.selectedID)
	if i > 0 {
		v.selectedID = v.items[i-1].Event.Envelope().EventID
		v.offset = v.timelineOffset(v.height, i-1)
	}
}

// SetOfflinePacketNavigation enables the dataset navigation hint and absence label.
func (v *EventsView) SetOfflinePacketNavigation(enabled bool) {
	if v.offlinePacketNavigation != enabled {
		v.offlinePacketNavigation = enabled
		v.detailsSelectedID = ""
	}
}

// SetRelatedPacketsPending hides the eviction notice until an asynchronous
// dataset lookup has completed. Cache misses do not imply packet loss.
func (v *EventsView) SetRelatedPacketsPending() {
	if v.relatedPacketsKnown {
		v.relatedPacketsKnown = false
		v.invalidateRelatedDetails()
	}
}

// SetRelatedPacketsAvailable controls the explicit packet-availability notice.
func (v *EventsView) SetRelatedPacketsAvailable(available bool) {
	changed := !v.relatedPacketsKnown || v.relatedPacketsAvailable != available
	v.relatedPacketsKnown = true
	v.relatedPacketsAvailable = available
	if changed {
		v.invalidateRelatedDetails()
	}
}

// An asynchronous availability update belongs to the same selected event;
// preserve the user's reading position while replacing only its notice.
func (v *EventsView) invalidateRelatedDetails() {
	if v.virtual {
		if item, ok := v.DetailSelection(); ok && v.detailsViewportReady {
			offset := v.detailsViewport.YOffset
			v.detailsViewport.SetContent(v.renderEventDetailsContent(item, v.detailsViewport.Width))
			v.detailsViewport.SetYOffset(offset)
			return
		}
		v.detailsSelectedID = ""
		return
	}
	if v.inspecting && v.inspectedEvent != nil && v.detailsViewportReady {
		offset := v.detailsViewport.YOffset
		v.detailsViewport.SetContent(v.renderEventDetailsContent(*v.inspectedEvent, v.detailsViewport.Width))
		v.detailsViewport.SetYOffset(offset)
		return
	}

	if v.offlinePacketNavigation && v.detailsViewportReady && v.selectedID != "" && v.detailsSelectedID == v.selectedID {
		if i := v.indexByID(v.selectedID); i >= 0 {
			offset := v.detailsViewport.YOffset
			v.detailsViewport.SetContent(v.renderEventDetailsContent(v.items[i], v.detailsViewport.Width))
			v.detailsViewport.SetYOffset(offset)
			return
		}
	}
	v.detailsSelectedID = ""
}

func (v *EventsView) RenderTimeline(width, height int, focused bool) string {
	if width <= 0 || height <= 0 {
		return ""
	}
	contentHeight := max(1, height-4)      // border (2) and vertical padding (2)
	visibleRows := max(0, contentHeight-1) // table header

	cache := &v.timelineCache
	if !cache.matches(v, width, height) {
		local := v.buildTimelineCache(width, height, nil)
		cache = &local
	}
	borderStyle := cache.pane.border(focused)

	var content strings.Builder
	content.WriteString(cache.header)
	if visibleRows > 0 {
		content.WriteByte('\n')
	}
	if (!v.virtual && len(v.items) == 0) || (v.virtual && v.virtualTotal == 0) {
		content.WriteString("No protocol events")
		for i := 1; i < visibleRows; i++ {
			content.WriteByte('\n')
		}
		return borderStyle.Render(content.String())
	}
	for i, row := range cache.rows {
		if cache.start+uint64(i) == cache.selectedPosition {
			content.WriteString(row.selected)
		} else {
			content.WriteString(row.normal)
		}

		if i < len(cache.rows)-1 {
			content.WriteByte('\n')
		}
	}
	for i := len(cache.rows); i < visibleRows; i++ {
		content.WriteByte('\n')
	}
	return borderStyle.Render(content.String())
}

func (v *EventsView) RenderDetails(width, height int, focused bool) string {
	if width <= 0 || height <= 0 {
		return ""
	}
	content := v.detailsViewport.View()
	if _, found := v.DetailSelection(); !found {
		_, _, cw, _ := DetailPaneGeometry(width, height)
		content = wrapDetailContent("No event selected", cw, false)
	}
	return renderDetailPane(content, width, height, focused, v.theme)
}

func (v *EventsView) ScrollDetailsUp() {
	if v.detailsViewportReady {
		v.detailsViewport.LineUp(1)
	}
}
func (v *EventsView) ScrollDetailsDown() {
	if v.detailsViewportReady {
		v.detailsViewport.LineDown(1)
	}
}
func (v *EventsView) ScrollDetailsPageUp() {
	if v.detailsViewportReady {
		v.detailsViewport.ViewUp()
	}
}
func (v *EventsView) ScrollDetailsPageDown() {
	if v.detailsViewportReady {
		v.detailsViewport.ViewDown()
	}
}
func (v *EventsView) ScrollDetailsToTop() {
	if v.detailsViewportReady {
		v.detailsViewport.GotoTop()
	}
}
func (v *EventsView) ScrollDetailsToBottom() {
	if v.detailsViewportReady {
		v.detailsViewport.GotoBottom()
	}
}

func (v *EventsView) renderEventDetailsContent(item EventItem, width int) string {
	env := item.Event.Envelope()
	sectionStyle := lipgloss.NewStyle().Bold(true).Foreground(v.theme.InfoColor)
	labelStyle := lipgloss.NewStyle().Bold(true).Foreground(v.theme.StatusBarFg)
	valueStyle := lipgloss.NewStyle().Foreground(v.theme.StatusBarFg)
	mutedStyle := lipgloss.NewStyle().Foreground(v.theme.Foreground)
	kindStyle := lipgloss.NewStyle().Bold(true).Foreground(v.eventColor(item.Event.Kind()))
	warningStyle := lipgloss.NewStyle().Bold(true).Foreground(v.theme.WarningColor)

	var content strings.Builder
	content.WriteString(kindStyle.Render(eventKindIcon(item.Event.Kind()) + " " + strings.ToUpper(string(item.Event.Kind())) + " Event"))
	if v.offlinePacketNavigation {
		content.WriteString("\n" + mutedStyle.Render("Enter: jump to first related packet"))
	}
	if v.relatedPacketsKnown && !v.relatedPacketsAvailable {
		writeDetailSectionBreak(&content)
		notice := "⚠ Related packets are no longer buffered."
		if v.offlinePacketNavigation {
			notice = "No related packets in this dataset."
		}
		content.WriteString(warningStyle.Render(notice))
	}

	writeSection := func(title string, rows []eventDetailRow) {
		visible := rows[:0]
		for _, row := range rows {
			if strings.TrimSpace(row.value) != "" {
				visible = append(visible, row)
			}
		}
		if len(visible) == 0 {
			return
		}
		writeDetailSectionBreak(&content)
		content.WriteString(sectionStyle.Render(title))
		content.WriteString("\n")
		for _, row := range visible {
			content.WriteString(renderEventDetailRow(row.label, row.value, width, labelStyle, valueStyle, mutedStyle, v.theme))
			content.WriteByte('\n')
		}
	}

	writeSection("Overview", []eventDetailRow{
		{"Time", v.displayEventTimestamp(env.Timestamp).Format("2006-01-02 15:04:05.000000")},
		{"Origin", env.NodeID},
		{"Summary", eventSummary(item.Event)},
	})
	writeSection("Flow", []eventDetailRow{
		{"Source", fmt.Sprintf("%s:%d", env.Flow.SourceAddress, env.Flow.SourcePort)},
		{"Destination", fmt.Sprintf("%s:%d", env.Flow.DestinationAddress, env.Flow.DestinationPort)},
		{"Transport", fmt.Sprint(env.Flow.Protocol)},
		{"Scope", string(env.CaptureScope)},
		{"Partial", fmt.Sprint(env.Partial)},
	})

	commonFields := map[string]bool{"ts": true, "uid": true, "id.orig_h": true, "id.orig_p": true, "id.resp_h": true, "id.resp_p": true, "proto": true, "community_id": true, "node_id": true, "capture_scope": true, "partial": true}
	protocolRows := make([]eventDetailRow, 0)
	for _, field := range eventFields(item.Event) {
		if !commonFields[field.Name] && strings.TrimSpace(field.Value) != "" {
			protocolRows = append(protocolRows, eventDetailRow{humanizeEventField(field.Name), field.Value})
		}
	}
	if ssh, ok := item.Event.(events.SSHEvent); ok && ssh.HASSH == "" {
		reason := "complete KEXINIT and proven endpoint role required"
		if ssh.Status == events.SSHStatusComplete {
			reason = "endpoint role unavailable"
		}
		protocolRows = append(protocolRows, eventDetailRow{"Fingerprint", "Unavailable (" + reason + ")"})
	}
	writeSection(eventKindSectionTitle(item.Event.Kind()), protocolRows)

	interfaceValue := env.Provenance.InterfaceName
	if interfaceValue != "" || env.Provenance.InterfaceIndex != 0 {
		interfaceValue = fmt.Sprintf("%s (index %d)", valueOrDash(interfaceValue), env.Provenance.InterfaceIndex)
	}
	writeSection("Provenance", []eventDetailRow{
		{"Capture", env.Provenance.CaptureSource},
		{"Interface", interfaceValue},
		{"Input File", env.Provenance.InputFile},
		{"Processors", boundedValue(env.Provenance.ProcessorNodeIDs)},
	})
	writeSection("Flow Identity", []eventDetailRow{{"UID", env.UID}, {"Community ID", env.CommunityID}})
	writeSection("Event Identity", []eventDetailRow{
		{"Event ID", env.EventID},
		{"Session", env.ProducerSessionID},
		{"Sequence", fmt.Sprint(env.EventSequence)},
		{"Arrival", fmt.Sprint(item.ArrivalSequence)},
	})
	return wrapDetailContent(strings.TrimRight(content.String(), "\n"), width, width < 42)
}

type eventDetailRow struct{ label, value string }

func renderEventDetailRow(label, value string, width int, labelStyle, valueStyle, mutedStyle lipgloss.Style, theme themes.Theme) string {
	labelWidth := 15
	if width < 30 {
		labelWidth = 0
	}
	valueWidth := max(1, width-labelWidth)
	var content strings.Builder
	if labelWidth == 0 {
		content.WriteString(wrapDetailContent(labelStyle.Render(label+":"), width, false))
		content.WriteByte('\n')
	} else {
		content.WriteString(labelStyle.Render(fitRunes(label, labelWidth)))
	}
	style := valueStyle
	displayValue := sanitizeEventText(value)
	if value == "false" {
		displayValue = "no"
		style = mutedStyle
	} else if value == "true" {
		displayValue = "yes"
		style = valueStyle.Foreground(theme.SuccessColor)
	}
	wrapped := wrapEventValue(displayValue, valueWidth)
	for i, line := range wrapped {
		if i > 0 {
			content.WriteByte('\n')
			content.WriteString(strings.Repeat(" ", labelWidth))
		}
		content.WriteString(style.Render(line))
	}
	return content.String()
}

func wrapEventValue(value string, width int) []string {
	if value == "" {
		return []string{"-"}
	}
	return strings.Split(wrapDetailContent(value, width, false), "\n")
}

func humanizeEventField(name string) string {
	switch name {
	case "hassh":
		return "HASSH"
	case "hassh_algorithms":
		return "HASSH Input"
	case "hassh_version":
		return "HASSH Version"
	case "kex_algorithms":
		return "KEX Algorithms"
	case "server_host_key_algorithms":
		return "Host Key Algos"
	case "encryption_client_server":
		return "Encryption C→S"
	case "encryption_server_client":
		return "Encryption S→C"
	case "mac_client_server":
		return "MAC C→S"
	case "mac_server_client":
		return "MAC S→C"
	case "compression_client_server":
		return "Compress C→S"
	case "compression_server_client":
		return "Compress S→C"
	case "languages_client_server":
		return "Languages C→S"
	case "languages_server_client":
		return "Languages S→C"
	}

	replacer := strings.NewReplacer("id.orig_h", "Source Address", "id.orig_p", "Source Port", "id.resp_h", "Destination Address", "id.resp_p", "Destination Port", "ja3s", "JA3S", "ja3", "JA3", "ja4", "JA4", "rtt", "RTT", "uid", "UID", "fuid", "FUID", "ttls", "TTLs", "qclass", "Query Class", "qtype", "Query Type", "rcode", "Response Code", "_", " ")
	words := strings.Fields(replacer.Replace(name))
	for i := range words {
		words[i] = strings.ToUpper(words[i][:1]) + words[i][1:]
	}
	return strings.Join(words, " ")
}

func eventKindIcon(kind events.Kind) string {
	switch kind {
	case events.KindSSH:
		return "🗝"
	case events.KindTLS:
		return "🔐"
	case events.KindHTTP:
		return "🌐"
	case events.KindDNS:
		return "🔍"
	case events.KindNotice:
		return "⚠"
	case events.KindDHCP:
		return "📡"
	case events.KindNTP:
		return "⏱"
	case events.KindKnownHost:
		return "🖥"
	case events.KindKnownService:
		return "⚙"
	case events.KindConn:
		return "🔗"
	case events.KindSMTP:
		return "✉"
	case events.KindFileMetadata:
		return "📄"
	default:
		return "📋"
	}
}

func eventKindSectionTitle(kind events.Kind) string {
	name := strings.ToUpper(string(kind))
	switch kind {
	case events.KindFileMetadata:
		name = "File"
	case events.KindKnownHost:
		name = "Known Host"
	case events.KindKnownService:
		name = "Known Service"
	}
	return name + " Details"
}

func valueOrDash(value string) string {
	if value == "" {
		return "-"
	}
	return value
}

// View renders the full-width timeline using the configured dimensions.
func (v *EventsView) View() string { return v.RenderTimeline(v.width, v.height, true) }

func (v *EventsView) eventColor(kind events.Kind) lipgloss.Color {
	switch kind {
	case events.KindNotice:
		return v.theme.WarningColor
	case events.KindSSH:
		return v.theme.SSHColor
	case events.KindTLS:
		return v.theme.TLSColor
	case events.KindHTTP:
		return v.theme.HTTPColor
	case events.KindDNS:
		return v.theme.DNSColor
	case events.KindConn:
		return v.theme.TCPColor
	case events.KindDHCP, events.KindNTP:
		return v.theme.DNSColor
	case events.KindKnownHost, events.KindKnownService:
		return v.theme.SuccessColor
	default:
		return v.theme.Foreground
	}
}

func eventTimelineHeader(width int) string {
	return eventTimelineRow("Time", "Event", "Origin", "Src IP:Port", "Dst IP:Port", "Info", width)
}

func eventTimelineRow(timestamp, kind, origin, src, dst, info string, width int) string {
	return eventTimelineRowWithColumns(timestamp, kind, origin, src, dst, info, width, eventTimelineColumnWidths(width))
}

func eventTimelineRowWithColumns(timestamp, kind, origin, src, dst, info string, width int, columns eventTimelineWidths) string {
	info = strings.TrimSpace(sanitizeEventText(info))
	row := strings.Join([]string{
		fitEventCells(sanitizeEventText(timestamp), columns.time),
		fitEventCells(sanitizeEventText(kind), columns.kind),
		fitEventCells(sanitizeEventText(origin), columns.origin),
		fitEventCells(sanitizeEventText(src), columns.src),
		fitEventCells(sanitizeEventText(dst), columns.dst), info,
	}, " ")
	return fitEventCells(row, width)
}

// Input is already sanitized: ANSI sequences can never enter cached rows.
func fitEventCells(value string, width int) string {
	if width <= 0 {
		return ""
	}
	// Most timeline cells are ASCII. Avoid the grapheme scanner on this path.
	ascii := true
	for i := 0; i < len(value); i++ {
		if value[i] >= utf8.RuneSelf {
			ascii = false
			break
		}
	}
	if ascii {
		if len(value) > width {
			return value[:width-1] + "…"
		}
		return value + strings.Repeat(" ", width-len(value))
	}
	value = ansi.Truncate(value, width, "…")
	return value + strings.Repeat(" ", max(0, width-ansi.StringWidth(value)))
}

type eventTimelineWidths struct {
	time, kind, origin, src, dst int
}

func eventTimelineColumnWidths(width int) eventTimelineWidths {
	columns := eventTimelineWidths{
		time: eventTimeWidth, kind: eventKindMinWidth,
		origin: eventOriginMinWidth, src: eventEndpointMinWidth, dst: eventEndpointMinWidth,
	}
	const separators = 5
	remaining := width - columns.time - columns.kind - columns.origin - columns.src - columns.dst - eventInfoMinWidth - separators
	if remaining <= 0 {
		return columns
	}
	grow := func(current *int, preferred int) {
		extra := min(remaining, preferred-*current)
		*current += extra
		remaining -= extra
	}
	growEndpoints := func(extra int) {
		columns.src += (extra + 1) / 2
		columns.dst += extra / 2
		remaining -= extra
	}
	// Preserve endpoint readability first. Event kind and origin can safely
	// contract to their short forms in narrower split layouts.
	growEndpoints(min(remaining, 2*eventEndpointWidth-columns.src-columns.dst))
	grow(&columns.origin, eventOriginWidth)
	grow(&columns.kind, eventKindWidth)
	// Share surplus space between endpoints, origin, and Info. Keep bounded
	// fields at useful maxima; Info receives everything left over.
	const endpointMaxWidth = 45 // A full IPv6 address with port.
	const originMaxWidth = 32
	const infoPreferredWidth = 26
	remaining -= min(remaining, infoPreferredWidth-eventInfoMinWidth)
	extra := remaining
	growEndpoints(min(2*endpointMaxWidth-columns.src-columns.dst, extra*2/3))
	grow(&columns.origin, min(originMaxWidth, columns.origin+extra/6))
	return columns
}

func fitRunes(value string, width int) string {
	return padRunes(truncateRunes(sanitizeEventText(value), width), width)
}

func padRunes(value string, width int) string {
	count := utf8.RuneCountInString(value)
	if count >= width {
		return value
	}
	return value + strings.Repeat(" ", width-count)
}

func (v *EventsView) indexByID(id string) int {
	if entry, ok := v.positions[id]; ok {
		return int(entry.first - v.itemBase)
	}
	return -1
}

type eventField struct{ Name, Type, Value string }

func eventFields(event events.Event) []eventField {
	if event == nil || event.Kind() == events.KindFileContent {
		return nil
	}
	streamName := string(event.Kind())
	if event.Kind() == events.KindTLS {
		streamName = "ssl"
	} else if event.Kind() == events.KindFileMetadata {
		streamName = "files"
	} else if event.Kind() == events.KindKnownHost {
		streamName = "known_hosts"
	} else if event.Kind() == events.KindKnownService {
		streamName = "known_services"
	}
	schema, ok := logschema.ByName(streamName)
	if !ok {
		return nil
	}
	fields := make([]eventField, 0, len(schema.Fields))
	projection := eventquery.Project(event)
	for _, canonical := range schema.Fields {
		projected, present := projection.Fields[canonical.Name]
		if !present {
			continue
		}
		fields = append(fields, eventField{Name: canonical.Name, Type: canonical.Type, Value: sanitizeEventText(projectedValue(projected))})
	}
	return fields
}

func projectedValue(value eventquery.Value) string {
	parts := make([]string, len(value.Values))
	for i, member := range value.Values {
		parts[i] = fmt.Sprint(member)
	}
	return strings.Join(parts, ", ")
}

func canonicalEventValue(event events.Event, name string) (string, bool) {
	value, ok := eventquery.Project(event).Fields[name]
	return projectedValue(value), ok
}

func eventSpecificValues(event events.Event) map[string]string {
	values := make(map[string]string)
	put := func(name string, value any) { values[name] = boundedValue(value) }
	switch e := event.(type) {
	case events.ConnEvent:
		put("service", e.Service)
		put("duration", e.Duration)
		put("orig_bytes", e.OriginBytes)
		put("resp_bytes", e.ResponseBytes)
		put("conn_state", e.State)
		put("local_orig", e.LocalOrigin)
		put("local_resp", e.LocalResponse)
		put("missed_bytes", e.MissedBytes)
		put("history", e.History)
		put("orig_pkts", e.OriginPackets)
		put("orig_ip_bytes", e.OriginIPBytes)
		put("resp_pkts", e.ResponsePackets)
		put("resp_ip_bytes", e.ResponseIPBytes)
	case events.DNSEvent:
		put("trans_id", e.TransactionID)
		put("rtt", e.RTT)
		put("query", e.Query)
		put("qclass", e.QClass)
		put("qtype", e.QType)
		put("rcode", e.RCode)
		put("AA", e.Authoritative)
		put("TC", e.Truncated)
		put("RD", e.RecursionDesired)
		put("RA", e.RecursionAvailable)
		put("Z", e.Z)
		put("answers", e.Answers)
		put("TTLs", e.TTLs)
		put("rejected", e.Rejected)
	case events.TLSEvent:
		put("version", e.Version)
		put("cipher", e.Cipher)
		put("curve", e.Curve)
		put("server_name", e.ServerName)
		put("resumed", e.Resumed)
		put("last_alert", e.LastAlert)
		put("next_protocol", e.NextProtocol)
		put("established", e.Established)
		put("cert_chain_fuids", e.CertificateFileIDs)
		put("client_cert_chain_fuids", e.ClientCertificateFileIDs)
		put("subject", e.Subject)
		put("issuer", e.Issuer)
		put("client_subject", e.ClientSubject)
		put("client_issuer", e.ClientIssuer)
		put("validation_status", e.ValidationStatus)
		put("ja3", e.JA3)
		put("ja3s", e.JA3S)
		put("ja4", e.JA4)
		if e.ClientHelloCount > 0 {
			put("client_hello_count", e.ClientHelloCount)
			put("ech_offered_count", e.ECHOfferedCount)
			put("ech_offered", e.ECHOfferedCount > 0)
		}
	case events.HTTPEvent:
		put("trans_depth", e.TransactionDepth)
		put("method", e.Method)
		put("host", e.Host)
		put("uri", e.URI)
		put("referrer", e.Referrer)
		put("version", e.Version)
		put("user_agent", e.UserAgent)
		put("origin", e.Origin)
		put("request_body_len", e.RequestBodyLength)
		put("response_body_len", e.ResponseBodyLength)
		put("status_code", e.StatusCode)
		put("status_msg", e.StatusMessage)
		put("info_code", e.InformationalCode)
		put("info_msg", e.InformationalMessage)
		put("tags", e.Tags)
		put("username", e.Username)
		put("proxied", e.Proxies)
		put("orig_fuids", e.RequestFileIDs)
		put("orig_filenames", e.RequestFilenames)
		put("orig_mime_types", e.RequestMIMETypes)
		put("resp_fuids", e.ResponseFileIDs)
		put("resp_filenames", e.ResponseFilenames)
		put("resp_mime_types", e.ResponseMIMETypes)
	case events.SMTPEvent:
		put("trans_depth", e.TransactionDepth)
		put("helo", e.HELO)
		put("mailfrom", e.MailFrom)
		put("rcptto", e.Recipients)
		put("date", e.Date)
		put("from", e.From)
		put("to", e.To)
		put("cc", e.CC)
		put("reply_to", e.ReplyTo)
		put("msg_id", e.MessageID)
		put("in_reply_to", e.InReplyTo)
		put("subject", e.Subject)
		put("x_originating_ip", e.OriginatingIP)
		if len(e.Received) > 0 {
			put("first_received", e.Received[0])
		}
		if len(e.Received) > 1 {
			put("second_received", e.Received[1])
		}
		put("last_reply", e.LastReply)
		put("path", e.Path)
		put("user_agent", e.UserAgent)
		put("tls", e.TLS)
		put("fuids", e.FileIDs)
		put("is_webmail", e.IsWebmail)
	case events.FileMetadataEvent:
		put("fuid", e.FileID)
		put("source", e.Source)
		put("depth", e.Depth)
		put("analyzers", e.Analyzers)
		put("mime_type", e.MIMEType)
		put("filename", e.Filename)
		put("duration", e.Duration)
		put("local_orig", e.LocalOrigin)
		put("is_orig", e.IsOrigin)
		put("seen_bytes", e.SeenBytes)
		put("total_bytes", e.TotalBytes)
		put("missing_bytes", e.MissingBytes)
		put("overflow_bytes", e.OverflowBytes)
		put("timedout", e.TimedOut)
		put("parent_fuid", e.ParentFileID)
		put("md5", e.MD5)
		put("sha1", e.SHA1)
		put("sha256", e.SHA256)
		put("hash_complete", e.HashComplete)
		put("extracted", e.ExtractedPath)
	}
	return values
}

func eventSummary(event events.Event) string {
	return eventquery.Summary(event)
}

func boundedValue(value any) string {
	switch values := value.(type) {
	case []string:
		copyValues := append([]string(nil), values...)
		if len(copyValues) > maxEventListItems {
			copyValues = copyValues[:maxEventListItems]
		}
		for i := range copyValues {
			copyValues[i] = sanitizeEventText(copyValues[i])
		}
		return strings.Join(copyValues, ", ")
	case []time.Duration:
		parts := make([]string, min(len(values), maxEventListItems))
		for i := range parts {
			parts[i] = values[i].String()
		}
		return strings.Join(parts, ", ")
	default:
		return sanitizeEventText(fmt.Sprint(value))
	}
}

func sanitizeEventText(value string) string {
	value = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' || unicode.IsControl(r) {
			return ' '
		}
		return r
	}, value)
	return truncateRunes(value, maxEventFieldRunes)
}

func truncateRunes(value string, limit int) string {
	if limit <= 0 {
		return ""
	}
	if utf8.RuneCountInString(value) <= limit {
		return value
	}
	runes := []rune(value)
	if limit == 1 {
		return "…"
	}
	return string(runes[:limit-1]) + "…"
}

func compactNode(node string) string {
	if node == "" {
		return "-"
	}
	parts := strings.Fields(sanitizeEventText(node))
	sort.Strings(parts)
	return strings.Join(parts, " ")
}

// SetInspecting retains one immutable event even when capture evicts its row.
func (v *EventsView) SetInspecting(inspecting bool) {
	if v.virtual {
		v.inspecting = inspecting
		v.inspectedEvent = nil // The owner leases virtual detail; never copy it.
		return
	}
	if inspecting && !v.inspecting {
		if item, ok := v.Selected(); ok {
			v.inspectedEvent = &item
		}
	}
	v.inspecting = inspecting
	if !inspecting {
		v.inspectedEvent = nil
	}
}

// DetailSelection returns the inspected event, including after its row is evicted.
func (v *EventsView) DetailSelection() (EventItem, bool) {
	if v.virtual {
		if v.virtualDetail != nil && v.virtualDetail.Event != nil {
			return *v.virtualDetail, true
		}
		return EventItem{}, false
	}
	if v.inspecting && v.inspectedEvent != nil {
		return *v.inspectedEvent, true
	}
	return v.Selected()
}
