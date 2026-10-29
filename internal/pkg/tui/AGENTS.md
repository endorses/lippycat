# TUI - Architecture & Implementation

This document describes the architecture and implementation patterns for the TUI (Terminal User Interface) built with the Bubbletea framework.

## Purpose

The TUI provides **interactive real-time monitoring** in three modes:

1. **Live Mode** - Local interface capture with VoIP analysis
2. **Offline Mode** - PCAP file playback
3. **Remote Mode** - Monitor distributed hunter/processor nodes

## Architecture Overview

```
┌──────────────────────────────────────────────────────────────────┐
│                          TUI Application                         │
├──────────────────────────────────────────────────────────────────┤
│  internal/pkg/tui/                                               │
│    ├── model.go         - Bubbletea model (app state)            │
│    ├── view_renderer.go - Main view rendering                    │
│    └── components/      - Reusable UI components                 │
│         ├── header.go      - Header bar                          │
│         ├── footer.go      - Context-aware footer                │
│         ├── modal.go       - Unified modal chrome                │
│         ├── toast.go       - Toast notifications                 │
│         ├── filedialog.go  - File picker                         │
│         ├── protocolselector.go - Protocol filter modal          │
│         ├── hunterselector.go   - Hunter subscription modal      │
│         └── nodesview.go        - Remote nodes management        │
├──────────────────────────────────────────────────────────────────┤
│  Three Capture Modes (enum-based):                               │
│    ├── CaptureModeLive     - Local interface capture             │
│    ├── CaptureModeOffline  - PCAP file playback                  │
│    └── CaptureModeRemote   - Distributed node monitoring         │
│        Uses: internal/pkg/remotecapture (EventHandler pattern)   │
└──────────────────────────────────────────────────────────────────┘
```

## Build Tags

**Build Tag:** `tui` or `all`

```go
//go:build tui || all
```

The TUI is included in:

- `tui` builds (TUI-only binary)
- `all` builds (complete suite)

NOT included in `hunter`, `processor`, or `cli` specialized builds.

## Bubbletea Architecture (Elm Architecture)

### The Model-View-Update Pattern

```
┌─────────────────────────────────────────────────┐
│  User Input (keyboard/mouse) → Msg              │
│         ↓                                       │
│  Update(model, msg) → (model, Cmd)              │
│         ↓                                       │
│  View(model) → string                           │
│         ↓                                       │
│  Render to terminal                             │
└─────────────────────────────────────────────────┘
```

### Core Components

**File:** `internal/pkg/tui/model.go`

```go
type Model struct {
    // Capture mode
    captureMode    CaptureMode  // CaptureModeLive/CaptureModeOffline/CaptureModeRemote

    // UI state
    width, height  int
    packets        []types.PacketDisplay
    selectedPacket int
    filterText     string

    // Components
    toast              *Toast
    fileDialog         *FileDialog
    protocolSelector   *ProtocolSelector
    hunterSelector     *HunterSelector
    nodesView          *NodesView
}
```

**Mode-specific behavior:** Handled via switch on `captureMode` within Update/View methods.

## Capture Mode Pattern

### Mode Selection

Capture modes are represented as enum constants (not a polymorphic interface):

```go
// internal/pkg/tui/components/settings/factory.go
const (
    CaptureModeLive    CaptureMode = iota  // Local interface capture
    CaptureModeOffline                      // PCAP file playback
    CaptureModeRemote                       // Distributed node monitoring
)
```

The `cmd/watch/` subcommands (live, file, remote) create the TUI model with the appropriate mode flag. Mode-specific behavior is handled within the model's Update/View methods rather than through separate capture type implementations.

### Live Mode

**Flow:**

```
Interface → gopacket → VoIP Analysis → Display
```

Capture runs in a background goroutine started by `cmd/watch/live.go`.

### Offline Mode

**Flow:**

```
PCAP File(s) → gopacket → Replay → Display
```

Supports multiple PCAP files merged into a single display.

### Remote Mode

**Flow:**

```
gRPC Client → EventHandler → Display
```

**Uses:** `internal/pkg/remotecapture` package

**EventHandler Pattern:**

```go
// TUI implements EventHandler interface
func (m *model) OnPacketBatch(packets []types.PacketDisplay) {
    m.packets = append(m.packets, packets...)
    // Trigger re-render
}

func (m *model) OnHunterStatus(hunters []types.HunterInfo, processorID string) {
    m.nodesView.UpdateHunters(hunters)
}

func (m *model) OnDisconnect(address string, err error) {
    m.toast.Show(fmt.Sprintf("Disconnected from %s", address), ToastError)
}
```

**Why EventHandler?** Decouples gRPC client from TUI framework.

## Component Architecture

### Unified Modal Pattern

**File:** `internal/pkg/tui/components/modal.go`

**IMPORTANT:** All modals MUST use `RenderModal()` for consistency.

Hosted dialogs implement `components.Modal` (`View()` and `Dismiss()`).
Interactive owners also implement `InteractiveModal`: `ModalOptions()`,
`HandleModalAction(id)`, and `HandleModalFocus(id)`. `View()` delegates to
`RenderModal(ModalOptions())`; `Update()` calls `HandleModalInput` before its
contextual keyboard handling. Actions have stable IDs, labels, shortcuts,
disabled state, and button kinds. Keyboard shortcuts and clicks invoke the same
owner action handler; never synthesize editing keys to perform Save or Confirm.

`ModalRenderOptions` supplies a stable visible-layer `ID`, `Actions`,
content-local `Targets`, and owner-held `ModalState`. `LayoutModal` computes both
rendering and hit geometry using terminal-cell widths, wrapping, clipping,
scrolling, and one shared origin. Use `ModalContentWidth` for content sizing and
`EnsureModalTargetVisible` during input/navigation. Rendering and layout must
remain read-only; prepare input dimensions and state before rendering so a click
after resize works without a preceding `View`. Do not duplicate terminal offsets
or parse action semantics from footer strings. Keep navigation hints in `Footer`.

`activeModal()` and `VisibleModal()` resolve the visible layer. Composite owners
expose `ActiveModal()` for nested confirmations or selectors. Scope actions and
focus to that layer; the host handles backdrop dismissal and consumes the rest
of a gesture that closes or replaces a modal. Content targets are declared by
owners and hit-tested centrally. Buttons activate on left press only; disabled
buttons are skipped by keyboard focus. Owners revalidate enabled state and guard
pending submissions. Reset double-click identity when navigation, resizing,
dismissal, or list replacement changes the target context.

`Dismiss()` cancels the visible layer and preserves cancellation result payloads
and cleanup. Nested dialogs return to their parent; inline editing has a separate
Cancel edit action. Offline progress requests cancellation, disables its Cancel
button, and remains visible until cleanup finishes. Async results, errors, and
progress must continue reaching their owner; modal input must not restart or
interrupt the recurring capture tick chain.

### Modal Components

All follow same lifecycle pattern:

```go
type ModalComponent interface {
    Activate(opts Options)
    Deactivate()
    IsActive() bool
    View() string
    Update(msg tea.Msg) tea.Cmd
}
```

**Examples:**

- `ProtocolSelector` - Protocol filter selection
- `HunterSelector` - Hunter subscription selection
- `FileDialog` - File/directory picker
- `NodesView.renderAddNodeModal` - Add node modal

### Overlay Components

**Toast Notifications:**

**File:** `internal/pkg/tui/components/toast.go`

**Pattern:** Queue-based, auto-dismiss

```go
type Toast struct {
    queue    []ToastMessage
    current  *ToastMessage
    visible  bool
}

// Show adds to queue
toast.Show("Saved!", ToastSuccess, ToastDurationLong)

// Auto-dismiss via tea.Cmd
toast.Update(ToastTickMsg{})  // Decrements timer
```

**NOT a modal** - overlay at bottom of screen.

### Responsive Capture Details

`capture_layout.go` owns packet/event/call pane geometry and capture chrome.
Rendering, keyboard and mouse input, scrollbars, and text selection use the same
outer rectangles. Prefer side-by-side panes when useful widths fit, stacked panes
when height permits, and the focused pane alone otherwise. `d` toggles visible
details, keeping list focus in split layouts; `Esc` returns focus to the list
without changing the split preference.
Prepare geometry during updates, before offline page requests or input handling.

Detail components take exact outer dimensions and use `DetailPaneGeometry` for
padding and content bounds. `PrepareDetails`/`SetSize` prepare wrapping and viewport
content; rendering remains read-only. Zero dimensions preserve hidden pane scroll.
Only full-area details with the list hidden disable following and hold one bounded
snapshot if the row is evicted. Leaving full-area details restores the previous
following state; focusing split details does not pin. Explicit clear/replacement
releases inspection. Use `DetailSelection`
for event actions and related-packet lookup so they target the displayed event.

### Context-Aware Footer

**File:** `internal/pkg/tui/components/footer.go`

**Pattern:** Tab-specific keybindings with two sections

```go
type Footer struct {
    activeTab            int
    hasProtocolSelection bool
    filterMode           bool
    hasFilter            bool
    // ...
}
```

**Architecture:** Two-section layout

```
┌────────────────────────────────────────────────────────────┐
│ [Tab-specific keybinds]  [General keybinds]  [Version]     │
│  (colored background)      (violet keys)                   │
└────────────────────────────────────────────────────────────┘
```

**Tab-specific keybinds:**

- Tab 0 (Capture): `/` filter, `w` save, `d` toggle details
- Tab 1 (Nodes): `f` filters, `s` hunters, `v` view
- Tab 2 (Statistics): `v` view
- Tab 3 (Settings): `Enter` edit/toggle, `Esc` cancel, `←/→` switch mode

**General keybinds:** Always visible (Space, n, p, q)

**Color-coding:** Each tab has its own background color matching tab theme:

```go
func (f *Footer) getTabColor(tabIndex int) lipgloss.Color {
    tabColors := []lipgloss.Color{
        f.theme.ErrorColor,   // Tab 0: Capture (red)
        f.theme.DNSColor,     // Tab 1: Nodes (yellow)
        f.theme.SuccessColor, // Tab 2: Statistics (green)
        f.theme.InfoColor,    // Tab 3: Settings (blue)
    }
}
```

**Responsive layout:** Gracefully degrades when terminal width is limited (version → general → tab-specific).

## Message Flow Pattern

### Custom Messages

```go
type PacketMsg struct {
    Packets []types.PacketDisplay
}

type FileSelectedMsg struct {
    Path string
}

type ToastTickMsg struct {
    ID int
}
```

### Message Routing

**File:** `internal/pkg/tui/model.go`

```go
func (m model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
    // Route to active modal first
    if m.fileDialog.IsActive() {
        cmd := m.fileDialog.Update(msg)
        return m, cmd
    }

    // Route to main view
    switch msg := msg.(type) {
    case PacketMsg:
        m.packets = append(m.packets, msg.Packets...)
    case FileSelectedMsg:
        m.loadPCAP(msg.Path)
    }

    return m, nil
}
```

**Priority:** Active modal > Main view

## Key Implementation Patterns

### 1. EventHandler Integration Pattern

**File:** `internal/pkg/tui/remote_capture.go`

TUI implements `types.EventHandler` interface:

```go
type model struct implements types.EventHandler {
    // ...
}

// EventHandler methods
func (m *model) OnPacketBatch(packets []types.PacketDisplay) {
    m.packets = append(m.packets, packets...)
}

// Use with remote capture client
client := remotecapture.NewClient(config, m)  // m is EventHandler
```

**Benefit:** Clean separation between gRPC logic and UI logic.

### 2. Channel-to-Cmd Pattern

Convert Go channels to Bubbletea Cmds:

```go
func waitForPackets(packetChan chan []types.PacketDisplay) tea.Cmd {
    return func() tea.Msg {
        packets := <-packetChan
        return PacketMsg{Packets: packets}
    }
}
```

**Why?** Bubbletea event loop requires tea.Msg, not direct channel access.

### 3. Component Lifecycle Pattern

All components follow:

```go
// Create
component := NewComponent(options)

// Activate (show)
component.Activate()

// Check if active before routing
if component.IsActive() {
    cmd := component.Update(msg)
}

// Render if active
if component.IsActive() {
    view += component.View()
}

// Deactivate (hide)
component.Deactivate()
```

### 4. Selective Hunter Subscription Pattern

**File:** `internal/pkg/tui/components/hunterselector.go`

**Challenge:** Proto3 can't distinguish empty list from nil.

**Solution:** `has_hunter_filter` boolean

```protobuf
message SubscribeRequest {
    repeated string hunter_ids = 1;
    bool has_hunter_filter = 2;  // true = filter active, false = all hunters
}
```

```go
// Subscribe to all hunters
req := &pb.SubscribeRequest{
    HunterIDs:        nil,
    HasHunterFilter:  false,
}

// Subscribe to specific hunters
req := &pb.SubscribeRequest{
    HunterIDs:        []string{"hunter-1", "hunter-2"},
    HasHunterFilter:  true,
}

// Subscribe to none (empty list means "none" when filter active)
req := &pb.SubscribeRequest{
    HunterIDs:        []string{},
    HasHunterFilter:  true,
}
```

### 5. Theme Pattern

**File:** `internal/pkg/tui/components/modal.go`

Centralized styling:

```go
type Theme struct {
    BorderColor    lipgloss.Color
    TitleColor     lipgloss.Color
    ContentColor   lipgloss.Color
    SelectedColor  lipgloss.Color
}

var DefaultTheme = Theme{
    BorderColor:   lipgloss.Color("63"),
    TitleColor:    lipgloss.Color("86"),
    ContentColor:  lipgloss.Color("252"),
    SelectedColor: lipgloss.Color("212"),
}
```

### 6. Processor Reconnection Pattern

**File:** `internal/pkg/tui/capture_events.go`

**Challenge:** Handle extended network outages (laptop standby, network interruptions) without exhausting resources.

**Solution:** Exponential backoff with max retry limit.

```go
// Exponential backoff: 2s, 4s, 8s, 16s, 32s, 64s, 128s, 256s, 512s, 600s (10 min max)
backoff := time.Duration(1<<uint(min(proc.FailureCount-1, 9))) * time.Second
const maxBackoff = 10 * time.Minute
if backoff > maxBackoff {
    backoff = maxBackoff
}

// Stop auto-reconnect after 10 attempts (roughly 17 minutes total)
const maxAttempts = 10
if proc.FailureCount < maxAttempts {
    reconnectCmd = tea.Tick(backoff, ...)
} else {
    // Show warning, user must manually reconnect from Nodes view
    toast.Show("Max reconnection attempts reached - use Nodes view to manually reconnect", ToastWarning)
}
```

**Behavior:**

- First few attempts: Quick retries (2s, 4s, 8s) for transient issues
- Extended outages: Longer waits (up to 10 minutes) to reduce resource usage
- After 10 failures (~17 min): Stop auto-reconnect, require manual reconnection

**Rationale:** Prevents infinite reconnection loops during extended outages while allowing recovery from brief interruptions.

**Integration with RemoteCapture Client:**

**File:** `internal/pkg/remotecapture/client.go`

TUI uses remote capture client with lenient keepalive settings:

```go
// TCP keepalive (10s idle, 5s interval, 3 probes = 25s detection)
dialer := &net.Dialer{
    KeepAlive: 10 * time.Second,
    Control: func(...) { /* Set TCP_KEEPIDLE, TCP_KEEPINTVL, TCP_KEEPCNT */ },
}

// gRPC keepalive (30s ping, 20s timeout)
keepaliveParams := keepalive.ClientParameters{
    Time:    30 * time.Second,
    Timeout: 20 * time.Second,
    PermitWithoutStream: true,
}
```

**Benefit:** Combined TCP and gRPC keepalive survive network interruptions up to ~50s before triggering disconnect.

## State Management Patterns

### Packet Buffer Management

Limited buffer to prevent memory growth:

```go
const maxPackets = 1000

func (m *model) addPackets(packets []types.PacketDisplay) {
    m.packets = append(m.packets, packets...)

    if len(m.packets) > maxPackets {
        // Keep most recent
        m.packets = m.packets[len(m.packets)-maxPackets:]
    }
}
```

### Node Management

**File:** `internal/pkg/tui/components/nodesview.go`

Nodes loaded from YAML file:

```yaml
processors:
  - name: "central"
    address: "processor:55555"
    tls:
      enabled: true
      ca_file: "ca.crt"

hunters:
  - name: "edge-01"
    address: "hunter:55555"
```

**In-memory state:**

```go
type NodesView struct {
    processors []ProcessorNode
    hunters    []HunterNode
    nodesFile  string  // Path to YAML
}
```

**Persistence:** Changes written back to YAML file.

## Performance Considerations

### Normalized Event Delivery and Refresh

Local event deliveries and remote processor deliveries use bounded pending
queues. `EventBatchMsg.Batches` groups the deliveries drained for one tick while
preserving each batch's event order, loss records, compatibility omissions, and
stream cursor metadata. Live local and active remote ticks drain up to 50 queued
batches; offline capture/completion, paused remote accounting, and inactive remote
cleanup drain the remaining queue. Overflow is reported at its delivery boundary.

Remote `OnEventBatch` callbacks enqueue through the model's shared queue instead
of calling `Program.Send`. Capture mode gating and pause/loss accounting happen
when the model ingests the drained deliveries. Explicit pause transitions drain
remote deliveries under the previous pause state; clear and restart discard
pending remote deliveries along with the retained event state.

Event and packet arrivals mark event presentation dirty. `refreshEventsView`
synchronizes the active Capture event view on ticks, using the packet list's
shared `presentationRefreshPolicy` and normal `TUITickInterval`. Explicit view
entry, filters, navigation, resize, pause/resume, clear, and capture completion
can synchronize immediately. Packet-only retention changes also refresh the
related-packet notice. Clean Capture tab returns reuse the existing projection;
dirty or uninitialized returns synchronize immediately. Rendering must not call
`syncEventsView` or read the event store, including for footer filter indicators.

`NewModel` and the public `Update` wrapper prepare header/footer state before
rendering. `syncEventsViewAt` applies event items, stable selection, and related-
packet availability, then calls `EventsView.PrepareLayout`. Timeline offsets are
maintained by component setters so mouse hit testing works before the next render.
Detail viewport initialization, sizing, and content preparation also belong to
`PrepareLayout`; `RenderTimeline`, `RenderDetails`, and `View` are read-only.
Unchanged detail state preserves scrolling, including when hiding and reopening
the pane. Selection, availability, theme, width, and clear invalidate detail
content; height changes clamp scrolling to the valid range.

`Init` starts one recurring tick chain. Active capture uses normal ticks; paused
and inactive capture retain slow ticks so queued final deliveries, reconnects,
and mode switches cannot strand event data. Connection and resume handlers must
not start additional recurring tick chains. `TickMsg.Time` permits deterministic
refresh-cadence tests without sleeps.

`EventStore.AddBatch` holds one mutex while writing a preallocated circular
buffer; `AddEvent` delegates to it. Head points to the next write slot, count is
bounded by capacity, and ordered reads start at `(head-count+capacity)%capacity`.
Accepted unpaused events receive monotonic arrival sequences, including those
overwritten within an oversized batch. Rejected nil/file-content events do not
affect counters; paused supported events affect arrival/pause counters only.
Eviction accounting and the final selected ID are committed once per batch.

Retained normalized events are immutable snapshots with stable IDs. Per-slot
visibility and first/last visible indices preserve selection transitions without
rebuilding the projection during ingestion. Advancing the oldest visible index
visits intervening slots once over their retained lifetime, so append/eviction
and selection maintenance are amortized constant-time per event. Filter changes
rebuild visibility; reset clears backing references while preserving filters and
pause state. The packet store remains a separate typed implementation.

`EventStore.GetNewEvents` returns an atomic projection delta, selection, and cursor
containing arrival sequence, filter revision, and visible eviction count. Normal
refreshes read only new ring slots using cached visibility. Initial refresh,
filter changes, reset, and a cursor that missed at least capacity arrivals return
a full snapshot. The model also invalidates its cursor when the store is replaced.
Unchanged protocol/source filters preserve the revision.

`EventsView.TrimOldEvents` releases evicted references and `AppendEvents` copies
new rows. A stable absolute-position index preserves first-match selection for
repeated event IDs without rescanning surviving rows. Backing storage compacts
amortized over trims. The model applies the final selection before preparing
layout, preserving detail scrolling when a repeated ID survives the final delta.
Rendering remains read-only.

`PacketStore.HasRelatedPacket` uses a bidirectional address/port key with node
identity and TCP/UDP transport. `PacketDisplay.Transport` carries the decoded
transport separately from application labels such as DNS or SIP; shared capture,
local fast/full, and remote converters preserve it. Remote conversion can recover
transport from processor metadata when packet bytes cannot supply it. Missing
node IDs preserve wildcard matching. Unknown legacy transport also matches
conservatively; missing addresses or zero/missing ports do not establish a match.

The first valid relationship query activates the index with one traversal of the
retained ring, without materializing a packet slice. Subsequent insertions and
evictions maintain bounded exact-node and all-node reference counts under the
store lock. Packet-only sessions avoid index construction and maintenance.
Availability is cached for one selected flow and recomputed only when that flow
changes or a matching packet enters/leaves retention. Display filters and
statistics counters do not affect membership. Resize/replacement rebuild active
indexes; clear/restart use store reset APIs so retained references and cached
availability cannot survive a reset.

The model translates event producer identity to packet display identity for
relationship queries only: local/live and offline packets use `Local`, while
remote tap/processor-local events use their capture source when it is exactly
`NodeID + "-local"`. Stored event identities remain unchanged; ordinary remote
nodes keep exact-node matching and absent IDs retain wildcard behavior.

### Visibility-Aware Presentation

`presentation_refresh.go` extends the event view's dirty refresh model to
packet/call projections, DNS/HTTP/email lists, Nodes viewport content, and
Statistics. Packet and call deliveries update their bounded stores and mark
presentation dirty. Protocol components ingest and correlate immediately, but
`PreparePresentation` builds their sorted, owned display snapshots only for the
visible Capture subview. HTTP retention is enforced during ingestion, independently
of sorting. Do not add new retention limits as part of presentation scheduling.

The shared tick refreshes the visible view at the existing cadence. Tab/subview
entry, meaningful input, resize, and dismissal of a full-screen layer synchronize
immediately. Mouse motion and release must not force expensive preparation.
Modals, the developer console, and text-selection snapshots cover the underlying
view; continue ingestion while deferring its presentation. Full-area packet
inspection also defers the hidden packet list until it becomes visible again.

Nodes source state, selection, admission data, and highlight expiry remain current
while hidden; `PreparePresentation` formats the viewport and applies pending
selection scrolling. Statistics retains latest fleet/call metric snapshots and
derives them during explicit preparation. Rate, CPU, and active-call history
sampling continue while hidden, including paused/offline sampling. Explicit
statistics getters and exports keep their current data semantics. `View` does
not synchronize these projections or derive their metrics.

Prepare capture layout only for visible panes, while preserving inspection
transitions independently of formatting. Call details reuse prepared content
until data, correlation, theme, selection, width, compact layout, or the displayed
duration changes. Offline browser source pages and detail pins keep their lease
ownership and accounting; incoming detail pins are presented only when their
pane is visible, restoring saved scrolling once. Full-screen layers suppress
new browser reads without discarding valid retained pins.

### Rendering Optimization

`EventsView.PrepareLayout` prepares timeline styles, responsive column widths,
and presentation strings for only the visible rows. Absolute projection positions
reuse overlapping rows across append/trim and distinguish repeated event IDs;
full snapshots, theme changes, and width changes invalidate row presentation.
Selection reuses plain row text, while both focus border variants are cached.
The shared `paneStyleCache` handles theme/dimension changes for packet and event
panes. Cached rows contain strings, not event references, and are bounded by the
viewport. An unchanged layout does no row formatting. Render-only geometry or
state changes use a temporary local cache without mutating presentation state.
Timeline fitting uses terminal cell widths for wide glyphs and combining
sequences, with a fast path for ASCII; sanitization and field bounds still apply.

**Viewport pattern** - only render visible rows:

```go
viewportHeight := m.height - headerHeight - footerHeight
startIdx := m.scrollOffset
endIdx := min(startIdx + viewportHeight, len(m.packets))

for i := startIdx; i < endIdx; i++ {
    view += renderPacket(m.packets[i])
}
```

### Packet Display Filtering

Filter before rendering:

```go
filtered := make([]types.PacketDisplay, 0, len(m.packets))
for _, pkt := range m.packets {
    if m.matchesFilter(pkt) {
        filtered = append(filtered, pkt)
    }
}
```

## Error Handling Patterns

### Graceful Degradation

```go
if err := m.remoteCapture.Connect(); err != nil {
    m.toast.Show("Failed to connect: " + err.Error(), ToastError)
    // Fall back to offline mode
    m.switchToOfflineMode()
}
```

### User Feedback

Always show errors via Toast:

```go
if err != nil {
    m.toast.Show(err.Error(), ToastError, ToastDurationLong)
}
```

## Testing Considerations

### Unit Testing

Mock EventHandler:

```go
type mockEventHandler struct {
    packets []types.PacketDisplay
}

func (m *mockEventHandler) OnPacketBatch(packets []types.PacketDisplay) {
    m.packets = append(m.packets, packets...)
}
```

### Component Testing

Test components in isolation:

```go
func TestProtocolSelector(t *testing.T) {
    ps := NewProtocolSelector()
    ps.Activate()

    // Simulate key press
    cmd := ps.Update(tea.KeyMsg{Type: tea.KeyDown})

    // Verify state
    assert.True(t, ps.IsActive())
}
```

## Common Development Tasks

### Adding a New Modal

Use `components.ProtocolSelector` as a complete reference for a modal owner.

- [ ] Keep lifecycle, input, and `ModalState` on the component; prepare dimensions before rendering.
- [ ] Implement `ModalOptions()` with a stable layer ID, content targets, explicit actions, and a pointer to the component's `ModalState`.
- [ ] Implement `View()` as a read-only call to `RenderModal(ModalOptions())`, returning an empty view when inactive.
- [ ] Implement `HandleModalAction(id)` to revalidate and execute actions, sharing handlers with contextual keyboard shortcuts.
- [ ] Implement `HandleModalFocus(id)` to focus or blur owned inputs and expose `Dismiss()` with the required cancellation results or cleanup.
- [ ] Call `HandleModalInput(component, msg)` at the start of `Update()`; handle ordinary editing and navigation keys afterward.
- [ ] Register the owner in `activeModal()` and route asynchronous results to it. Composite owners expose their top nested layer with `ActiveModal()`.

### Adding a Capture Mode

1. Implement CaptureMode interface
2. Add to model as field
3. Add mode selection logic
4. Update view renderer

## Dependencies

**External:**

- `github.com/charmbracelet/bubbletea` - TUI framework
- `github.com/charmbracelet/lipgloss` - Styling
- `github.com/google/gopacket` - Packet capture (live/offline)
- `google.golang.org/grpc` - Remote mode

**Internal:**

- `internal/pkg/remotecapture` - Remote capture client
- `internal/pkg/types` - Shared types (PacketDisplay, EventHandler)
- `internal/pkg/voip` - VoIP analysis (live mode)

## Related Documentation

- [README.md](README.md) - User-facing TUI documentation
- [../../../cmd/process/CLAUDE.md](../../../cmd/process/CLAUDE.md) - Processor architecture (remote mode target)
- [../../docs/TUI_REMOTE_CAPTURE.md](../../docs/TUI_REMOTE_CAPTURE.md) - Remote capture guide
