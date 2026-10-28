//go:build tui || all

package settings

import (
	"strconv"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/spf13/viper"
)

// UpdateEventBufferSizeMsg changes live/remote event capacity without restarting capture.
type UpdateEventBufferSizeMsg struct{ Size int }

// LoadEventBufferSize keeps the existing packet capacity as the default for
// configurations that predate the independent event buffer setting.
func LoadEventBufferSize(fallback int) int {
	if size := viper.GetInt("watch.event_buffer_size"); size > 0 {
		return size
	}
	if fallback > 0 {
		return fallback
	}
	return 10000
}

// eventBufferSettings retains the committed preference while an edit is pending.
// Offline mode carries this preference without exposing an input.
type eventBufferSettings struct {
	eventBufferInput textinput.Model
	eventBufferSize  int
}

func newEventBufferSettings(fallback int) eventBufferSettings {
	size := LoadEventBufferSize(fallback)
	input, _ := CreateCommonInputs(size, "")
	return eventBufferSettings{eventBufferInput: input, eventBufferSize: size}
}

func (s *eventBufferSettings) GetEventBufferSize() int {
	return s.eventBufferSize
}

func (s *eventBufferSettings) SetEventBufferSize(size int) {
	if size > 0 {
		s.eventBufferSize = size
		s.eventBufferInput.SetValue(strconv.Itoa(size))
	}
}

func (s *eventBufferSettings) focusEventBuffer() {
	s.eventBufferInput.Focus()
}

func (s *eventBufferSettings) handleEventBufferKey(key string, params KeyHandlerParams) KeyHandlerResult {
	result := KeyHandlerResult{Editing: params.Editing}
	switch key {
	case "enter":
		if !params.Editing {
			s.focusEventBuffer()
			result.Editing = true
			return result
		}
		size, err := strconv.Atoi(s.eventBufferInput.Value())
		if err != nil || size <= 0 {
			result.ErrorMessage = "Event buffer size must be a positive integer"
			return result
		}
		s.SetEventBufferSize(size)
		s.eventBufferInput.Blur()
		result.Editing = false
		result.Cmd = func() tea.Msg { return UpdateEventBufferSizeMsg{Size: size} }
	case "esc":
		if params.Editing {
			s.SetEventBufferSize(s.eventBufferSize)
			s.eventBufferInput.Blur()
			result.Editing = false
		}
	}
	return result
}

func (s *eventBufferSettings) updateEventBuffer(msg tea.Msg) tea.Cmd {
	var cmd tea.Cmd
	s.eventBufferInput, cmd = s.eventBufferInput.Update(msg)
	return cmd
}

func (s *eventBufferSettings) renderEventBuffer(params RenderParams, field, width int) string {
	style := params.UnfocusedStyle
	if params.FocusIndex == field {
		style = params.SelectedStyle
		if params.Editing {
			style = params.EditingStyle
		}
	}
	return style.Width(width).Render(params.LabelStyle.Render("Event Buffer Size:") + " " + s.eventBufferInput.View())
}
