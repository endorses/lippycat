//go:build tui || all

package components

import (
	"fmt"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDNSPresentationDefersProjectionAndPreservesSelection(t *testing.T) {
	view := NewDNSQueriesView()
	view.SetSize(140, 20)
	query := types.PacketDisplay{Timestamp: time.Unix(100, 0), DNSData: &types.DNSMetadata{
		QueryName: "Example.org.", QueryType: "A", TransactionID: 1,
	}}
	view.UpdateFromPacket(&query)
	assert.Equal(t, 1, view.Count())
	assert.Empty(t, view.queries, "ingestion must not build hidden presentation")
	require.True(t, view.IsPresentationDirty())
	view.View()
	view.RenderTable(140, 20)
	view.RenderDetails(140, 20)
	assert.Empty(t, view.queries, "rendering must not synchronize presentation")
	assert.True(t, view.IsPresentationDirty())

	view.PreparePresentation()
	require.NotNil(t, view.GetSelected())
	assert.Equal(t, "example.org", view.GetSelected().Domain)
	assert.False(t, view.IsPresentationDirty())
	prepared := &view.queries[0]
	view.PreparePresentation()
	assert.Same(t, prepared, &view.queries[0], "clean preparation must reuse the projection")

	response := query
	response.Timestamp = query.Timestamp.Add(25 * time.Millisecond)
	response.DNSData = &types.DNSMetadata{QueryName: "example.org", QueryType: "A", TransactionID: 1, IsResponse: true, CorrelatedQuery: true, QueryResponseTimeMs: 25}
	view.UpdateFromPacket(&response)
	other := query
	other.DNSData = &types.DNSMetadata{QueryName: "active.org", QueryType: "AAAA", TransactionID: 2}
	view.UpdateFromPacket(&other)
	view.UpdateFromPacket(&other)
	view.View()
	view.RenderTable(140, 20)
	view.RenderDetails(140, 20)
	assert.Len(t, view.queries, 1)
	assert.True(t, view.IsPresentationDirty())
	assert.Equal(t, int64(0), prepared.ResponseCount)
	assert.Equal(t, int64(1), prepared.RecordTypes["A"], "hidden ingestion must not mutate a prepared map")
	assert.Equal(t, int64(25), view.queryMap["example.org"].AvgResponseTimeMs, "validated response times must update while hidden")

	view.PreparePresentation()
	assert.Equal(t, "active.org", view.queries[0].Domain)
	assert.Equal(t, "example.org", view.GetSelected().Domain)
	assert.Equal(t, int64(1), view.GetSelected().ResponseCount)
	assert.Equal(t, int64(2), view.GetSelected().RecordTypes["A"])
	view.Clear()
	assert.Zero(t, view.Count())
	assert.False(t, view.IsPresentationDirty())
}

func presentationHTTPRequest(port string, timestamp time.Time) types.PacketDisplay {
	return types.PacketDisplay{
		Timestamp: timestamp, SrcIP: "192.0.2.1", SrcPort: port, DstIP: "192.0.2.2", DstPort: "80",
		HTTPData: &types.HTTPMetadata{Type: "request", Method: "GET", Path: "/", Headers: map[string]string{"Accept": "text/plain"}},
	}
}

func TestHTTPPresentationDefersCorrelationAndPreservesInspection(t *testing.T) {
	view := NewHTTPView()
	view.SetSize(140, 20)
	first := presentationHTTPRequest("1001", time.Unix(100, 0))
	second := presentationHTTPRequest("1002", time.Unix(110, 0))
	view.UpdateFromPacket(&first)
	view.UpdateFromPacket(&second)
	assert.Equal(t, 2, view.Count())
	assert.Empty(t, view.requests)
	view.View()
	view.RenderTable(140, 20)
	view.RenderDetails(140, 20)
	assert.Empty(t, view.requests)
	assert.True(t, view.IsPresentationDirty())
	view.PreparePresentation()
	require.NotNil(t, view.GetSelected())
	assert.Equal(t, second.SrcPort, view.GetSelected().SrcPort, "following catches up to the newest request")
	view.SelectPrevious()
	selectedID := view.GetSelected().RequestID
	prepared := &view.requests[0]
	view.PreparePresentation()
	assert.Same(t, prepared, &view.requests[0])

	response := types.PacketDisplay{
		Timestamp: first.Timestamp.Add(time.Second), SrcIP: first.DstIP, SrcPort: first.DstPort,
		DstIP: first.SrcIP, DstPort: first.SrcPort,
		HTTPData: &types.HTTPMetadata{Type: "response", StatusCode: 200, RequestResponseTimeMs: 1000},
	}
	view.UpdateFromPacket(&response)
	older := presentationHTTPRequest("1000", time.Unix(90, 0))
	view.UpdateFromPacket(&older)
	view.View()
	view.RenderTable(140, 20)
	view.RenderDetails(140, 20)
	assert.Len(t, view.requests, 2)
	assert.True(t, view.IsPresentationDirty())
	assert.False(t, view.GetSelected().HasResponse, "prepared rows remain unchanged while hidden")
	assert.True(t, view.requestMap[view.GetSelected().presentationKey].HasResponse, "correlation continues while hidden")
	view.PreparePresentation()
	assert.Equal(t, selectedID, view.GetSelected().RequestID)
	assert.Equal(t, 1, view.selected, "selection follows identity across reordered rows")
	assert.Equal(t, 200, view.GetSelected().StatusCode)
	assert.False(t, view.autoScroll)
}

func TestHTTPHiddenIngestionEnforcesTimestampRetention(t *testing.T) {
	view := NewHTTPView()
	// Reverse timestamp order verifies that retention uses capture time, rather
	// than arrival order, without depending on a sorted display projection.
	for i := 1200; i > 0; i-- {
		packet := presentationHTTPRequest(fmt.Sprint(i), time.Unix(int64(i), 0))
		view.UpdateFromPacket(&packet)
		require.LessOrEqual(t, view.Count(), 1000)
		require.LessOrEqual(t, len(view.retained), 1000)
	}
	assert.Empty(t, view.requests)
	assert.Equal(t, 1000, view.Count())
	view.PreparePresentation()
	require.Len(t, view.requests, 1000)
	assert.Equal(t, time.Unix(201, 0), view.requests[0].Timestamp)
	assert.Equal(t, time.Unix(1200, 0), view.GetSelected().Timestamp)
	view.Clear()
	assert.Zero(t, view.Count())
	assert.Empty(t, view.retained)
	assert.Empty(t, view.requests)
	assert.False(t, view.IsPresentationDirty())
	packet := presentationHTTPRequest("new", time.Unix(2000, 0))
	view.UpdateFromPacket(&packet)
	view.PreparePresentation()
	assert.Equal(t, "new", view.GetSelected().SrcPort)
}

func TestEmailPresentationDefersAggregationAndPreservesSelection(t *testing.T) {
	view := NewEmailView()
	view.SetSize(140, 20)
	packet := types.PacketDisplay{Timestamp: time.Unix(100, 0), EmailData: &types.EmailMetadata{
		SessionID: "first", Command: "DATA", RcptTo: []string{"one@example.org"},
	}}
	view.UpdateFromPacket(&packet)
	assert.Equal(t, 1, view.Count())
	assert.Empty(t, view.sessions)
	view.View()
	view.RenderTable(140, 20)
	view.RenderDetails(140, 20)
	assert.Empty(t, view.sessions)
	assert.True(t, view.IsPresentationDirty())
	view.PreparePresentation()
	prepared := &view.sessions[0]
	view.PreparePresentation()
	assert.Same(t, prepared, &view.sessions[0])

	packet.Timestamp = packet.Timestamp.Add(time.Second)
	packet.EmailData = &types.EmailMetadata{SessionID: "first", IsServer: true, RcptTo: []string{"two@example.org"}, Encrypted: true}
	view.UpdateFromPacket(&packet)
	other := types.PacketDisplay{Timestamp: time.Unix(110, 0), EmailData: &types.EmailMetadata{SessionID: "second", Command: "DATA"}}
	view.UpdateFromPacket(&other)
	view.View()
	view.RenderTable(140, 20)
	view.RenderDetails(140, 20)
	assert.Len(t, view.sessions, 1)
	assert.True(t, view.IsPresentationDirty())
	assert.Zero(t, prepared.ResponseCount)
	assert.Equal(t, []string{"one@example.org"}, prepared.RcptTo)
	assert.Equal(t, int64(1), view.sessionMap[view.GetSelected().presentationKey].ResponseCount)
	view.PreparePresentation()
	assert.Equal(t, "second", view.sessions[0].SessionID)
	assert.Equal(t, "first", view.GetSelected().SessionID)
	assert.Equal(t, []string{"one@example.org", "two@example.org"}, view.GetSelected().RcptTo)
	assert.True(t, view.GetSelected().Encrypted)
	assert.Equal(t, int64(1), view.GetSelected().MessageCount)
	view.Clear()
	assert.Zero(t, view.Count())
	assert.Empty(t, view.sessions)
	assert.False(t, view.IsPresentationDirty())
}
