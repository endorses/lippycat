//go:build hunter || all

package hunter

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/eventanalysis"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/events/protoadapter"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestHunterHeaderSnapshotBindsAnalysisForwardingAndRetainedSession(t *testing.T) {
	t.Setenv("LIPPYCAT_PRODUCTION", "")
	previous := *viper.GetViper()
	t.Cleanup(func() { *viper.GetViper() = previous })
	for _, enabled := range []bool{false, true} {
		t.Run(fmt.Sprint(enabled), func(t *testing.T) {
			config := Config{HunterID: "header-owner", ProcessorAddr: "receiver:55555", ForwardMode: "events", EventDeliveryProfile: "memory_only", EventSpoolDir: t.TempDir(), IncludeHTTPHeaders: enabled}
			viper.Set("logs.include_http_headers", !enabled)
			h, err := New(config)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, h.Close()) })
			require.Equal(t, enabled, h.packetForwardingConfig().IncludeHTTPHeaders)
			before := h.eventSessionPolicy("")
			require.Equal(t, enabled, before.IncludeHTTPHeaders)
			// Changing process configuration cannot alter reconnect metadata or
			// the meaning of a session whose retained records already exist.
			viper.Set("logs.include_http_headers", "SECRET-invalid")
			require.Equal(t, before, h.eventSessionPolicy(""))
			h.ctx = t.Context()
			require.NoError(t, h.initializeEventForwarding())
			t.Cleanup(func() { closeDNSEventPipeline(t, h) })
			saved, ok := h.eventSpool.SessionPolicy()
			require.True(t, ok)
			require.Equal(t, enabled, saved.IncludeHTTPHeaders)
			_, session, _, _, err := h.eventSpool.RecoveryState()
			require.NoError(t, err)
			require.NotEmpty(t, session)
			packet := &data.CapturedPacket{TimestampNs: time.Unix(1700000000, 0).UnixNano(), LinkType: 1,
				Metadata: &data.PacketMetadata{SrcIp: "192.0.2.1", DstIp: "192.0.2.2", SrcPort: 42000, DstPort: 80, Transport: "tcp", Protocol: "HTTP",
					Http: &data.HTTPMetadata{Method: "GET", Path: "/owned", Host: "example.test", Version: "HTTP/1.1", Headers: map[string]string{"x-owned": "retained-header"}}}}
			require.NoError(t, h.eventRuntime.ObserveCaptured(eventanalysis.Source{NodeID: config.HunterID, InterfaceName: "observed0"}, []*data.CapturedPacket{packet}))
			flush, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			require.NoError(t, h.eventDispatcher.Flush(flush))
			var found bool
			for _, batch := range h.eventSpool.Batches() {
				for _, wire := range batch.Events {
					event, omission, err := protoadapter.FromProto(wire)
					require.NoError(t, err)
					require.Nil(t, omission)
					if http, ok := event.(events.HTTPEvent); ok {
						found = true
						require.Equal(t, "/owned", http.URI)
						if enabled {
							require.Equal(t, []string{"retained-header"}, http.Headers["x-owned"])
						} else {
							require.Empty(t, http.Headers)
						}
					}
				}
			}
			require.True(t, found, "the actual analysis/dispatcher/spool path must project the HTTP observation")
			retained := h.eventSpool.Batches()
			require.NotEmpty(t, retained)
			closeDNSEventPipeline(t, h)
			require.NoError(t, h.Close())

			next, err := New(config)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, next.Close()) })
			next.ctx = t.Context()
			require.NoError(t, next.initializeEventForwarding())
			t.Cleanup(func() { closeDNSEventPipeline(t, next) })
			_, resumed, _, _, err := next.eventSpool.RecoveryState()
			require.NoError(t, err)
			require.Equal(t, session, resumed)
			require.Equal(t, enabled, next.eventSessionPolicy(resumed).IncludeHTTPHeaders)
			closeDNSEventPipeline(t, next)
			require.NoError(t, next.Close())

			config.IncludeHTTPHeaders = !enabled
			changed, err := New(config)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, changed.Close()) })
			changed.ctx = t.Context()
			require.ErrorContains(t, changed.initializeEventForwarding(), "pending records use policy")
		})
	}
}
