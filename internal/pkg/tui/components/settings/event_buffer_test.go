//go:build tui || all

package settings

import (
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/endorses/lippycat/internal/pkg/tui/themes"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestLoadEventBufferSize(t *testing.T) {
	viper.Reset()
	t.Cleanup(viper.Reset)
	require.Equal(t, 4321, LoadEventBufferSize(4321))
	for _, value := range []any{0, -1, "invalid"} {
		viper.Set("watch.event_buffer_size", value)
		require.Equal(t, 4321, LoadEventBufferSize(4321))
	}
	viper.Set("watch.event_buffer_size", 9876)
	require.Equal(t, 9876, LoadEventBufferSize(4321))
}

func TestEventBufferEditing(t *testing.T) {
	viper.Reset()
	t.Cleanup(viper.Reset)
	for _, tc := range []struct {
		name  string
		mode  CaptureMode
		field int
	}{{"live", CaptureModeLive, 4}, {"remote", CaptureModeRemote, 3}} {
		t.Run(tc.name, func(t *testing.T) {
			mode := NewModeFactory(themes.Solarized()).CreateMode(tc.mode, 1234, "", "any", false, "", "")
			params := KeyHandlerParams{FocusIndex: tc.field}
			result := mode.HandleKey("enter", params)
			require.True(t, result.Editing)
			params.Editing = true
			for _, invalid := range []string{"0", "-1", "abc", ""} {
				mode.Update(tea.KeyMsg{Type: tea.KeyCtrlU}, tc.field)
				mode.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(invalid)}, tc.field)
				result = mode.HandleKey("enter", params)
				require.True(t, result.Editing)
				require.NotEmpty(t, result.ErrorMessage)
				require.Nil(t, result.Cmd)
				require.Equal(t, 1234, mode.GetEventBufferSize())
			}
			mode.Update(tea.KeyMsg{Type: tea.KeyCtrlU}, tc.field)
			mode.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("5678")}, tc.field)
			result = mode.HandleKey("enter", params)
			require.False(t, result.Editing)
			require.False(t, result.TriggerRestart)
			require.False(t, result.TriggerBufferUpdate)
			require.Equal(t, UpdateEventBufferSizeMsg{Size: 5678}, result.Cmd())
			require.Equal(t, 1234, mode.GetBufferSize())
			require.Equal(t, 5678, mode.ToRestartMsg().EventBufferSize)

			mode.FocusField(tc.field) // Mouse editing uses this path.
			mode.Update(tea.KeyMsg{Type: tea.KeyCtrlU}, tc.field)
			mode.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("99")}, tc.field)
			result = mode.HandleKey("esc", params)
			require.False(t, result.Editing)
			require.Nil(t, result.Cmd)
			require.Equal(t, 5678, mode.GetEventBufferSize())
			mode.FocusField(tc.field)
			result = mode.HandleKey("enter", params)
			require.Equal(t, UpdateEventBufferSizeMsg{Size: 5678}, result.Cmd())
		})
	}
}

func TestEventBufferSurvivesModeSwitches(t *testing.T) {
	viper.Reset()
	t.Cleanup(viper.Reset)
	factory := NewModeFactory(themes.Solarized())
	mode := factory.CreateMode(CaptureModeLive, 1234, "", "any", false, "", "")
	mode.SetEventBufferSize(5678)
	for _, next := range []CaptureMode{CaptureModeOffline, CaptureModeRemote, CaptureModeLive} {
		mode = factory.SwitchMode(next, mode)
		require.Equal(t, 1234, mode.GetBufferSize())
		require.Equal(t, 5678, mode.GetEventBufferSize())
	}
}
