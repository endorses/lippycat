//go:build tap || all

package tap

import (
	"context"
	"path/filepath"
	"sync"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	httpcapture "github.com/endorses/lippycat/internal/pkg/http"
	"github.com/endorses/lippycat/internal/pkg/hunter"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestTapHTTPPolicyOwnerCannotCompleteAcrossRearm(t *testing.T) {
	af, err := hunter.NewApplicationFilter(nil)
	require.NoError(t, err)
	t.Cleanup(af.Close)
	require.NoError(t, af.SetHTTPSelectionEnabled(true))
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{{Id: "selected", Type: management.FilterType_FILTER_HTTP_HOST, Pattern: "selected.test", Enabled: true}}))
	var mu sync.Mutex
	var forwarded [][]byte
	wire := func() [][]byte {
		mu.Lock()
		defer mu.Unlock()
		return append([][]byte(nil), forwarded...)
	}
	provider := hunter.NewHTTPPacketSelectionProvider(af, func(info capture.PacketInfo, _ *data.PacketMetadata, guard func(*pipeline.PacketEnvelope) bool, release func()) error {
		defer release()
		if !guard(pipeline.NewDecodedPacketEnvelope(info.Packet, info.LinkType)) {
			return httpcapture.ErrHTTPSelectionRejected
		}
		mu.Lock()
		forwarded = append(forwarded, append([]byte(nil), info.Packet.Data()...))
		mu.Unlock()
		return nil
	}, nil)
	effective := tapNativeHTTPConfig(18080, httpcapture.ContentFilterConfig{HostPatterns: []string{"selected.test"}})
	cfg, err := effective.streamProcessorConfig(16)
	require.NoError(t, err)
	var cores []*httpcapture.HTTPPacketProcessor
	create := func(ctx context.Context) (*httpcapture.HTTPPacketProcessor, error) {
		p, err := httpcapture.NewHTTPPacketProcessor(ctx, provider, httpcapture.NewContentFilter(effective.Content), cfg)
		if err == nil {
			cores = append(cores, p)
		}
		return p, err
	}
	p, err := create(t.Context())
	require.NoError(t, err)
	owner := &tapHTTPNativeOwner{processor: p, create: create}
	t.Cleanup(func() { require.NoError(t, owner.close()) })
	message := "GET /selected HTTP/1.1\r\nHost: selected.test\r\n\r\n"
	frames, times := tapNativeHTTPInput(t, filepath.Join(t.TempDir(), "boundary.pcap"), 18080, []tapHTTPTestPart{{payload: message[:26]}, {payload: message[26:]}})
	feed := func(index int) {
		packet := gopacket.NewPacket(frames[index], layers.LayerTypeEthernet, gopacket.Default)
		packet.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: times[index], CaptureLength: len(frames[index]), Length: len(frames[index])}
		owner.ProcessPacket(capture.PacketInfo{Packet: packet, LinkType: layers.LinkTypeEthernet, Interface: "test0", SourcePath: "boundary.pcap", ObservationTime: times[index], ObservationTimeKnown: true})
	}
	feed(0)
	feed(1)
	require.NoError(t, owner.QuiescePolicy(t.Context()))
	require.NoError(t, owner.ResumePolicy(t.Context()))
	feed(2)
	require.NoError(t, owner.QuiescePolicy(t.Context()))
	require.Empty(t, wire(), "new capture generation cannot borrow the old request prefix")
	require.NoError(t, owner.ResumePolicy(t.Context()))
	feed(0)
	feed(1)
	feed(2)
	require.NoError(t, owner.FinishCapture(t.Context()))
	require.Equal(t, frames[1:], wire())
	require.Error(t, owner.ResumePolicy(t.Context()), "terminal shutdown cannot reopen capture")
	require.NoError(t, owner.close())
	for _, core := range cores {
		require.Zero(t, core.GetBufferStats().RetainedBytes, "every retired native generation must release its reservations")
	}
}
