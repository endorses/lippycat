//go:build tui || all

package components

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestStatisticsCoalescesOwnedDistributedSnapshots(t *testing.T) {
	s := NewStatisticsView()
	s.UpdateDistributedStats([]HunterInfo{{ID: "superseded", PacketsCaptured: 999}}, nil)
	hunters := []HunterInfo{
		{ID: "small", PacketsCaptured: 10, PacketsDropped: 1, CPUPercent: 20, MemoryRSSBytes: 10, MemoryLimitBytes: 100},
		{ID: "large", PacketsCaptured: 30, PacketsDropped: 3, CPUPercent: 40, MemoryRSSBytes: 30, MemoryLimitBytes: 100},
	}
	processors := []ProcessorInfo{{Address: "processor", ConnectionState: ProcessorConnectionStateConnected, Hunters: hunters}}
	s.UpdateDistributedStats(hunters, processors)

	// Source owners may reuse their slices before presentation is refreshed.
	hunters[0].PacketsCaptured = 1000
	processors[0].Address = "mutated"
	processors[0].Hunters[1].PacketsDropped = 1000
	require.True(t, s.HasDistributedData())
	require.Zero(t, s.distributedStats.TotalHunters, "hidden updates must not aggregate the fleet")
	require.True(t, s.distributedDirty)
	require.Len(t, s.pendingHunters, 2, "only the latest snapshot is retained")

	s.PreparePresentation()
	stats := s.GetDistributedStats()
	require.False(t, s.distributedDirty)
	require.Equal(t, uint64(40), stats.TotalPacketsCaptured)
	require.Equal(t, uint64(4), stats.TotalPacketsDropped)
	require.Equal(t, 30.0, stats.FleetCPUPercent)
	require.Equal(t, "large", stats.HunterContributions[0].ID)
	require.Equal(t, "processor", stats.ProcessorSummaries[0].Address)
	require.Equal(t, uint64(40), stats.ProcessorSummaries[0].TotalPackets)
	require.Equal(t, uint64(4), stats.ProcessorSummaries[0].TotalDropped)
}

func TestStatisticsExplicitDistributedGetterAndEmptySnapshot(t *testing.T) {
	s := NewStatisticsView()
	s.UpdateDistributedStats([]HunterInfo{{ID: "hunter", PacketsCaptured: 100, PacketsDropped: 20, CPUPercent: 50, MemoryRSSBytes: 50, MemoryLimitBytes: 100}}, nil)
	stats := s.GetDistributedStats()
	require.Equal(t, 20.0, stats.OverallDropRate)
	require.Equal(t, 50.0, stats.FleetMemoryPercent)
	require.False(t, s.distributedDirty, "an explicit getter must return current metrics")

	s.UpdateDistributedStats(nil, nil)
	require.False(t, s.HasDistributedData(), "presence queries reflect the latest snapshot")
	stats = s.GetDistributedStats()
	require.Zero(t, stats.TotalHunters)
	require.Zero(t, stats.FleetCPUPercent)
	require.Zero(t, stats.FleetMemoryPercent)
	require.Zero(t, stats.OverallDropRate)
	require.Empty(t, stats.HunterContributions)
}

func TestStatisticsCoalescesCallsAndRecordsHiddenHistory(t *testing.T) {
	s := NewStatisticsView()
	s.SetSelectedProtocol("VoIP (SIP/RTP)")
	s.UpdateVoIPCalls([]Call{{CallID: "superseded", State: CallStateEnded}})
	calls := []Call{
		{CallID: "active", State: CallStateActive, Codec: "PCMU", MOS: 4, Duration: 5 * time.Second},
		{CallID: "ringing", State: CallStateRinging},
	}
	s.UpdateVoIPCalls(calls)
	calls[0].State = CallStateEnded
	calls[0].MOS = 1
	require.True(t, s.HasProtocolStats())
	require.Zero(t, s.voipProvider.totalCalls, "hidden updates must not derive VoIP metrics")

	s.UpdateTUIMetrics(12, 1024)
	require.Equal(t, []float64{1}, s.voipProvider.activeCallTracker.GetSamples(10))
	require.Zero(t, s.voipProvider.totalCalls, "history sampling must not force presentation work")
	s.PreparePresentation()
	require.Equal(t, 2, s.voipProvider.totalCalls)
	require.Equal(t, 1, s.voipProvider.activeCalls)
	require.Equal(t, 1, s.voipProvider.ringingCalls)
	require.Equal(t, 4.0, s.voipProvider.avgMOS)
	require.Equal(t, int64(1), s.voipProvider.codecCounts["G.711u"])
	require.False(t, s.voipDirty)

	s.UpdateVoIPCalls(nil)
	require.False(t, s.HasProtocolStats())
	s.UpdateTUIMetrics(13, 1024)
	require.Equal(t, []float64{1, 0}, s.voipProvider.activeCallTracker.GetSamples(10))
	s.PreparePresentation(true)
	require.Zero(t, s.voipProvider.totalCalls)
}

func TestStatisticsViewIsReadOnlyAndEntryCatchesUp(t *testing.T) {
	s := NewStatisticsView()
	s.SetSize(100, 30)
	s.SetStatistics(&Statistics{
		TotalPackets: 1, ProtocolCounts: NewBoundedCounter(10),
		SourceCounts: NewBoundedCounter(10), DestCounts: NewBoundedCounter(10),
	})
	s.SetVisible(true)
	s.PreparePresentation()
	before := s.View()
	lastRender := s.lastRender
	s.SetVisible(false)
	s.UpdateDistributedStats([]HunterInfo{{ID: "new", PacketsCaptured: 20}}, nil)
	s.UpdateVoIPCalls([]Call{{State: CallStateActive}})

	for i := 0; i < 3; i++ {
		require.Equal(t, before, s.View())
	}
	require.True(t, s.distributedDirty)
	require.True(t, s.voipDirty)
	require.Equal(t, lastRender, s.lastRender)
	s.SetVisible(true)
	s.PreparePresentation()
	require.False(t, s.distributedDirty, "entry bypasses the prior render deadline")
	require.False(t, s.voipDirty)
	require.Equal(t, uint64(20), s.distributedStats.TotalPacketsCaptured)
}

func TestStatisticsExportUsesCurrentCountersWithoutPresentation(t *testing.T) {
	s := NewStatisticsView()
	stats := &Statistics{
		TotalPackets: 1, TotalBytes: 20, ProtocolCounts: NewBoundedCounter(10),
		SourceCounts: NewBoundedCounter(10), DestCounts: NewBoundedCounter(10),
	}
	s.SetStatistics(stats)
	stats.TotalPackets, stats.TotalBytes = 5, 100
	stats.ProtocolCounts.Increment("DNS")
	s.SetStatistics(stats)
	s.UpdateVoIPCalls([]Call{{State: CallStateActive}})

	data, err := s.ExportJSON()
	require.NoError(t, err)
	var export struct {
		Overview struct {
			TotalPackets int64 `json:"total_packets"`
			TotalBytes   int64 `json:"total_bytes"`
		} `json:"overview"`
		Protocols []struct {
			Name  string `json:"name"`
			Count int64  `json:"count"`
		} `json:"protocols"`
	}
	require.NoError(t, json.Unmarshal(data, &export))
	require.Equal(t, int64(5), export.Overview.TotalPackets)
	require.Equal(t, int64(100), export.Overview.TotalBytes)
	require.Len(t, export.Protocols, 1)
	require.Equal(t, "DNS", export.Protocols[0].Name)
	require.True(t, s.voipDirty, "packet export does not need unrelated VoIP presentation")
}

func TestStatisticsCleanImmediatePreparationReusesContentAndThemeInvalidates(t *testing.T) {
	s := NewStatisticsView()
	s.SetSize(100, 30)
	s.SetStatistics(&Statistics{
		TotalPackets: 1, ProtocolCounts: NewBoundedCounter(10),
		SourceCounts: NewBoundedCounter(10), DestCounts: NewBoundedCounter(10),
	})
	s.PreparePresentation(true)
	lastRender := s.lastRender
	s.PreparePresentation(true)
	require.Equal(t, lastRender, s.lastRender, "explicit interaction need not reformat unchanged cards")
	theme := s.theme
	theme.InfoColor = "123"
	s.SetTheme(theme)
	require.True(t, s.dirty)
	s.PreparePresentation(true)
	require.False(t, s.dirty)
}
