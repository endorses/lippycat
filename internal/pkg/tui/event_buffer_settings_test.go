//go:build tui || all

package tui

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/tui/components"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestEventBufferSettingsApplyIndependently(t *testing.T) {
	for _, remote := range []bool{false, true} {
		t.Run(fmt.Sprintf("remote=%t", remote), func(t *testing.T) {
			viper.Reset()
			t.Cleanup(viper.Reset)
			path := filepath.Join(t.TempDir(), "config.yaml")
			require.NoError(t, os.WriteFile(path, []byte("watch:\n  buffer_size: 8\n  event_buffer_size: 4\n"), 0600))
			viper.SetConfigFile(path)
			require.NoError(t, viper.ReadInConfig())
			m := NewModel(8, 8, "test0", "", nil, false, remote, "", true)
			t.Cleanup(m.Shutdown)
			for i := 0; i < 8; i++ {
				m.packetStore.AddPacket(components.PacketDisplay{Protocol: "TCP"})
				m.eventStore.AddEvent(events.NewDNSEvent(testEventEnvelope(fmt.Sprint(i), uint64(i))))
			}
			require.Len(t, m.eventStore.Events(), 4, "startup uses configured event capacity")
			m.syncEventsView()
			m.uiState.Tabs.SetActive(3)
			field := 4
			if remote {
				field = 3
			}
			for range field {
				m, _ = m.handleKeyboard(tea.KeyMsg{Type: tea.KeyDown})
			}
			for _, size := range []int{2, 5} {
				m, _ = m.handleKeyboard(tea.KeyMsg{Type: tea.KeyEnter})
				require.True(t, m.uiState.SettingsView.IsEditing())
				m, _ = m.handleKeyboard(tea.KeyMsg{Type: tea.KeyCtrlU})
				m, _ = m.handleKeyboard(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(fmt.Sprint(size))})
				updated, cmd := m.handleKeyboard(tea.KeyMsg{Type: tea.KeyEnter})
				m = updated
				require.NotNil(t, cmd)
				msg := cmd()
				require.Equal(t, components.UpdateEventBufferSizeMsg{Size: size}, msg)
				model, _ := m.Update(msg)
				m = model.(Model)
				require.Equal(t, size, m.uiState.SettingsView.GetEventBufferSize())
				require.Equal(t, 8, m.uiState.SettingsView.GetBufferSize())
				require.Len(t, m.packetStore.GetPacketsInOrder(), 8)
				require.Len(t, m.eventStore.Events(), 2, "resize preserves newest retained events")
				require.Equal(t, "6", m.eventStore.Events()[0].Event.Envelope().EventID)
				m.syncEventsView()
				total, _, _ := m.uiState.EventsView.TimelineScrollState(20)
				require.Equal(t, 2, total)
			}
			for i := 8; i < 13; i++ {
				m.eventStore.AddEvent(events.NewDNSEvent(testEventEnvelope(fmt.Sprint(i), uint64(i))))
			}
			require.Len(t, m.eventStore.Events(), 5, "grown buffer accepts more events")
			saved := viper.New()
			saved.SetConfigFile(path)
			require.NoError(t, saved.ReadInConfig())
			require.Equal(t, 5, saved.GetInt("watch.event_buffer_size"))
			require.Equal(t, 8, saved.GetInt("watch.buffer_size"))

			// Switching back into live/remote capture applies the independent capacity.
			m, _ = m.handleRestartCaptureMsg(components.RestartCaptureMsg{
				Mode: components.CaptureModeRemote, BufferSize: 3, EventBufferSize: 5,
			})
			for i := 0; i < 8; i++ {
				m.eventStore.AddEvent(events.NewDNSEvent(testEventEnvelope(fmt.Sprint(i), uint64(i))))
				m.packetStore.AddPacket(components.PacketDisplay{Protocol: "TCP"})
			}
			require.Len(t, m.eventStore.Events(), 5)
			require.Len(t, m.packetStore.GetPacketsInOrder(), 3)
		})
	}
}
