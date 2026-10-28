//go:build tui || all

package settings

import (
	"strconv"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/endorses/lippycat/internal/pkg/tui/themes"
)

// RemoteSettings encapsulates all settings for remote (processor/hunter) capture mode
type RemoteSettings struct {
	eventBufferSettings
	nodesFileInput    textinput.Model
	bufferInput       textinput.Model
	nodesHighlighting string

	// For text input editing state (restore on Escape)
	savedNodesFileValue string
	savedBufferValue    string
}

// NewRemoteSettings creates a new RemoteSettings instance
func NewRemoteSettings(nodesFile string, bufferSize int, theme themes.Theme) *RemoteSettings {
	bufferInput, _ := CreateCommonInputs(bufferSize, "")

	// Nodes file input
	nodesFileInput := textinput.New()
	nodesFileInput.Placeholder = "nodes.yaml or ~/.config/lippycat/nodes.yaml"
	nodesFileInput.CharLimit = 512
	nodesFileInput.Width = 80
	nodesFileInput.SetValue(nodesFile)

	return &RemoteSettings{
		eventBufferSettings: newEventBufferSettings(bufferSize),
		nodesFileInput:      nodesFileInput,
		bufferInput:         bufferInput,
		nodesHighlighting:   LoadNodesHighlightingPreference(),
	}
}

// Validate checks if remote settings are valid
func (rs *RemoteSettings) Validate() error {
	// Nodes file is optional - users can add processors manually via Nodes tab
	// No validation error if nodes file is empty
	return nil
}

// ToRestartMsg converts remote settings to a restart message
func (rs *RemoteSettings) ToRestartMsg() RestartCaptureMsg {
	return RestartCaptureMsg{
		EventBufferSize: rs.GetEventBufferSize(),
		Mode:            2, // CaptureModeRemote
		NodesFile:       rs.nodesFileInput.Value(),
		BufferSize:      rs.GetBufferSize(),
		// Note: Remote mode doesn't use BPF filter (filtering happens on remote nodes)
	}
}

// GetBufferSize returns the configured buffer size
func (rs *RemoteSettings) GetBufferSize() int {
	size, err := strconv.Atoi(rs.bufferInput.Value())
	if err != nil || size <= 0 {
		return 10000
	}
	return size
}

// GetBPFFilter returns empty string (remote mode doesn't support BPF filtering)
func (rs *RemoteSettings) GetBPFFilter() string {
	return ""
}

// GetFocusableFieldCount returns nodesFile(1), packet buffer(2), event buffer(3), highlighting(4)
func (rs *RemoteSettings) GetFocusableFieldCount() int {
	return 4
}

// Render renders the remote mode fields
func (rs *RemoteSettings) Render(params RenderParams) []string {
	var sections []string

	// Nodes File field (focus index 1)
	nodesStyle := params.UnfocusedStyle
	if params.FocusIndex == 1 {
		if params.Editing {
			nodesStyle = params.EditingStyle
		} else {
			nodesStyle = params.SelectedStyle
		}
	}
	// Use consistent fixed width (110 chars), but not wider than terminal
	boxWidth := 110
	if params.Width-4 < boxWidth {
		boxWidth = params.Width - 4
	}

	sections = append(sections, nodesStyle.Width(boxWidth).Render(
		params.LabelStyle.Render("Nodes File:")+" "+rs.nodesFileInput.View(),
	))

	// Buffer field (focus index 2)
	bufferStyle := params.UnfocusedStyle
	if params.FocusIndex == 2 {
		if params.Editing {
			bufferStyle = params.EditingStyle
		} else {
			bufferStyle = params.SelectedStyle
		}
	}
	sections = append(sections, bufferStyle.Width(boxWidth).Render(
		params.LabelStyle.Render("Packet Buffer Size:")+" "+rs.bufferInput.View(),
	))

	sections = append(sections, rs.renderEventBuffer(params, 3, boxWidth))

	highlightStyle := params.UnfocusedStyle
	if params.FocusIndex == 4 {
		highlightStyle = params.SelectedStyle
	}
	sections = append(sections, highlightStyle.Width(boxWidth).Render(
		params.LabelStyle.Render("Nodes highlighting:")+" "+rs.nodesHighlighting,
	))

	return sections
}

// HandleKey handles keyboard input for remote mode
func (rs *RemoteSettings) HandleKey(key string, params KeyHandlerParams) KeyHandlerResult {
	if params.FocusIndex == 3 {
		return rs.handleEventBufferKey(key, params)
	}
	result := KeyHandlerResult{
		Editing: params.Editing,
	}

	switch key {
	case "enter":
		switch params.FocusIndex {
		case 1: // Nodes File
			if !params.Editing {
				result.OpenFileDialog = true
			} else {
				result.Editing = !params.Editing
				if result.Editing {
					rs.savedNodesFileValue = rs.nodesFileInput.Value()
					rs.nodesFileInput.Focus()
				} else {
					rs.nodesFileInput.Blur()
					result.TriggerRestart = true
				}
			}

		case 4: // Presentation preference changes immediately, without restarting capture.
			if rs.nodesHighlighting == "quiet" {
				rs.nodesHighlighting = "normal"
			} else {
				rs.nodesHighlighting = "quiet"
			}
			mode := rs.nodesHighlighting
			result.Editing = false
			result.Cmd = func() tea.Msg { return UpdateNodesHighlightingMsg{Mode: mode} }

		case 2: // Buffer size
			result.Editing = !params.Editing
			if result.Editing {
				rs.savedBufferValue = rs.bufferInput.Value()
				rs.bufferInput.Focus()
			} else {
				rs.bufferInput.Blur()
				result.TriggerBufferUpdate = true
			}
		}

	case "esc":
		if params.Editing {
			switch params.FocusIndex {
			case 1: // Nodes File - cancel edit, restore original value
				rs.nodesFileInput.SetValue(rs.savedNodesFileValue)
				rs.nodesFileInput.Blur()
				result.Editing = false
			case 2: // Buffer - cancel edit, restore original value
				rs.bufferInput.SetValue(rs.savedBufferValue)
				rs.bufferInput.Blur()
				result.Editing = false
			}
		}
	}

	return result
}

// SetSize updates sizes for any UI components
func (rs *RemoteSettings) SetSize(width, height int) {
	// Remote mode doesn't have components that need resizing
}

// UpdateTheme updates the theme for any themed components
func (rs *RemoteSettings) UpdateTheme(theme themes.Theme) {
	// Remote mode doesn't have themed components beyond the inputs
}

// Update passes bubbletea messages to inputs when editing
func (rs *RemoteSettings) Update(msg tea.Msg, focusIndex int) tea.Cmd {
	if focusIndex == 3 {
		return rs.updateEventBuffer(msg)
	}
	var cmd tea.Cmd
	switch focusIndex {
	case 1:
		rs.nodesFileInput, cmd = rs.nodesFileInput.Update(msg)
	case 2:
		rs.bufferInput, cmd = rs.bufferInput.Update(msg)
	}
	return cmd
}

// FocusField focuses the text input at the given field index.
// Remote mode: field 1 = nodes file, field 2 = packet buffer, field 3 = event buffer.
// Also saves the current value for restoration on Escape.
func (rs *RemoteSettings) FocusField(fieldIndex int) {
	if fieldIndex == 3 {
		rs.focusEventBuffer()
		return
	}
	switch fieldIndex {
	case 1:
		rs.savedNodesFileValue = rs.nodesFileInput.Value()
		rs.nodesFileInput.Focus()
	case 2:
		rs.savedBufferValue = rs.bufferInput.Value()
		rs.bufferInput.Focus()
	}
}
