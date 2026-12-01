//go:build hunter || tap || all

package http

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/stretchr/testify/require"
)

type requestCompletionTestProvider struct {
	*hunterHTTPTestProvider
	completed chan RequestCompletion
}

func (*requestCompletionTestProvider) ObservesHTTPRequestCompletions() bool { return true }
func (p *requestCompletionTestProvider) ObserveHTTPRequestCompletion(snapshot HTTPSelectionSnapshot, request RequestCompletion) {
	if snapshot.(*hunterHTTPTestSnapshot).lifetime == p.lifetime.Load() {
		metadata := *request.Metadata
		request.Metadata = &metadata
		p.completed <- request
	}
}

func TestHTTPNativeRequestCompletionKeepsFinalPhysicalMirrorAndTime(t *testing.T) {
	provider := &requestCompletionTestProvider{newHunterHTTPTestProvider(), make(chan RequestCompletion, 2)}
	filter := NewContentFilter(ContentFilterConfig{HostPatterns: []string{"allowed.test"}})
	owner, err := NewHTTPPacketProcessor(context.Background(), provider, filter, hunterHTTPTestConfig())
	require.NoError(t, err)
	t.Cleanup(owner.Close)
	prefix := "GET /kept HTTP/1.1\r\nHo"
	first := hunterHTTPTestPacket(t, false, 100, true, prefix)
	last := hunterHTTPTestPacket(t, false, 101+uint32(len(prefix)), false,
		"st: allowed.test\r\n\r\nGET /blocked HTTP/1.1\r\nHost: rejected.test\r\n\r\n")
	highWater := time.Unix(1700000010, 123456789)
	stamp := func(info *capture.PacketInfo, name string, index uint32, physical time.Time) {
		t.Helper()
		scope, err := observationscope.New(observationscope.Facts{NodeID: "node", CaptureEpoch: "pass",
			InputFile: "known.pcap", InterfaceName: name, InterfaceIndex: index, InterfaceIndexKnown: true,
			ObservationDomain: 7, ObservationDomainKnown: true})
		require.NoError(t, err)
		info.ObservationScope, info.Interface, info.SourcePath = scope, name, "known.pcap"
		info.ObservationTime, info.ObservationTimeKnown = highWater, true
		info.Packet.Metadata().Timestamp = physical
	}
	lastTime := highWater.Add(-2 * time.Second)
	stamp(&first, "mirror-a", 1, highWater)
	stamp(&last, "mirror-b", 2, lastTime)
	owner.ProcessPacket(first)
	owner.ProcessPacket(last)
	owner.Close()

	require.Len(t, provider.completed, 1)
	result := <-provider.completed
	require.Equal(t, "/kept", result.Metadata.Path)
	require.True(t, result.CaptureTime.Equal(lastTime))
	require.True(t, result.Replay)
	require.Equal(t, "mirror-b", result.Scope.InterfaceName())
	index, known := result.Scope.InterfaceIndex()
	require.True(t, known)
	require.EqualValues(t, 2, index)
	require.Equal(t, [][]byte{first.Packet.Data()}, provider.wire())
	require.Zero(t, owner.GetBufferStats().RetainedBytes)
}
