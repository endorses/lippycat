//go:build hunter || all

package hunter

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/email"
	"github.com/endorses/lippycat/internal/pkg/eventanalysis"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/stretchr/testify/require"
)

func smtpEventHunterConfig() Config {
	return Config{HunterID: "smtp-edge", ProcessorAddr: "processor:55555", ForwardMode: "events",
		SupportedFilterTypes: []string{"bpf", "ip_address", "email_address", "email_subject"},
		SMTPEvents:           &SMTPEventConfig{Ports: []uint16{2525}, MaxBodySize: 256, Content: email.ContentFilterConfig{SubjectPatterns: []string{"*needle*"}}},
	}
}

func TestSMTPEventSelectionUsesCompletedLocalAndCurrentRemotePredicates(t *testing.T) {
	cfg := smtpEventHunterConfig()
	h, err := New(eventFixtureConfig(t, cfg))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, h.Close()) })
	af, err := NewApplicationFilter(nil)
	require.NoError(t, err)
	t.Cleanup(af.Close)
	h.applicationFilter = af
	flow := events.FlowTuple{Protocol: 6, SourceAddress: netip.MustParseAddr("192.0.2.10"), DestinationAddress: netip.MustParseAddr("192.0.2.25"), SourcePort: 41000, DestinationPort: 2525}
	meta := types.EmailMetadata{Protocol: "SMTP", Subject: "needle", MailFrom: "nobody@test", RcptTo: []string{"other@test", "target@test"}}
	s := h.smtpEventSelector
	for _, tc := range []struct {
		kind    management.FilterType
		pattern string
		want    bool
	}{
		{management.FilterType_FILTER_EMAIL_ADDRESS, "target@test", true},
		{management.FilterType_FILTER_EMAIL_ADDRESS, "nobody@test", true},
		{management.FilterType_FILTER_EMAIL_ADDRESS, "absent@test", false},
		{management.FilterType_FILTER_EMAIL_SUBJECT, "needle", true},
		{management.FilterType_FILTER_IP_ADDRESS, "192.0.2.0/24", true},
		{management.FilterType_FILTER_IP_ADDRESS, "198.51.100.20", false},
	} {
		require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{httpSelectionFilter("remote", tc.kind, tc.pattern)}))
		require.Equal(t, tc.want, s.MatchSMTPMessage(&meta, flow))
	}
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{httpSelectionFilter("ip", management.FilterType_FILTER_IP_ADDRESS, "192.0.2.25")}))
	meta.Subject = ""
	require.False(t, s.MatchSMTPMessage(&meta, flow), "independent IP authority cannot bypass a local content predicate")
	meta.Subject = "needle"
	flow.DestinationPort = 25
	require.False(t, s.MatchSMTPMessage(&meta, flow), "default SMTP port cannot replace the selected port")
	require.False(t, s.MatchSMTPMessage(nil, flow))
}

func TestSMTPEventProfileOwnsBoundsAndDurableFingerprint(t *testing.T) {
	cfg := smtpEventHunterConfig()
	cfg.SMTPEvents.Ports = []uint16{2526, 2525, 2525}
	owned, err := normalizeSMTPEventConfig(cfg)
	require.NoError(t, err)
	h := &Hunter{config: owned}
	fp := h.smtpEventAnalysisFingerprint("base")
	cfg.SMTPEvents.Ports[0] = 3333
	cfg.SMTPEvents.Content.SubjectPatterns[0] = "other"
	require.Equal(t, []uint16{2525, 2526}, h.config.SMTPEvents.Ports)
	require.Equal(t, fp, h.smtpEventAnalysisFingerprint("base"))
	require.NotEqual(t, fp, (&Hunter{config: cfg}).smtpEventAnalysisFingerprint("base"))
	require.Equal(t, "base", (&Hunter{}).smtpEventAnalysisFingerprint("base"))
	require.NotContains(t, fp, "needle")
	for _, change := range []func(*Config){
		func(c *Config) { c.SMTPEvents.Ports = []uint16{465} }, func(c *Config) { c.SMTPEvents.Ports = nil },
		func(c *Config) { c.EventFallbackToPackets = true }, func(c *Config) { c.SMTPEvents.MaxBodySize = eventanalysis.MaxReassembledApplicationBytes + 1 },
		func(c *Config) { c.HTTPEvents = &HTTPEventConfig{} }, func(c *Config) { c.ForwardMode = "packets" },
	} {
		invalid := smtpEventHunterConfig()
		change(&invalid)
		_, err := normalizeSMTPEventConfig(invalid)
		require.Error(t, err)
	}
}

func TestSMTPEventPolicyReplacementCannotAdoptCapturedDATAPrefix(t *testing.T) {
	cfg := smtpEventHunterConfig()
	cfg.EventSpoolDir, cfg.EventDeliveryProfile = t.TempDir(), "memory_only"
	h, err := New(eventFixtureConfig(t, cfg))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, h.Close()) })
	h.ctx, h.cancel = context.WithCancel(t.Context())
	t.Cleanup(h.cancel)
	require.NoError(t, h.initializeEventForwarding())
	t.Cleanup(func() { closeDNSEventPipeline(t, h) })
	af, err := NewApplicationFilter(nil)
	require.NoError(t, err)
	t.Cleanup(af.Close)
	h.applicationFilter = af
	rule := httpSelectionFilter("current", management.FilterType_FILTER_EMAIL_SUBJECT, "*needle")
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{rule}))
	old, err := eventfixture.SMTPExchangeOnPorts("354 continue\r\n", time.Unix(1000, 0), 41000, 2525, "old-nee", "dle")
	require.NoError(t, err)
	observe := func(in []capture.PacketInfo) {
		for _, info := range in {
			require.NoError(t, h.eventRuntime.ObservePacket(eventanalysis.Source{NodeID: cfg.HunterID}, info))
		}
	}
	observe(old[:6]) // through the partial Subject, after captured DATA approval
	oldRuntime, oldSession := h.eventRuntime, h.eventForwarder.ProducerSessionID()
	done := make(chan error, 1)
	go func() {
		done <- h.ApplyPolicyChange(func() error {
			if err := af.UpdateFiltersChecked(nil); err != nil {
				return err
			}
			return af.UpdateFiltersChecked([]*management.Filter{rule})
		})
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
waitBoundary:
	for {
		select {
		case err := <-done:
			require.NoError(t, err)
			break waitBoundary
		case <-ctx.Done():
			h.cancel()
			<-done
			t.Fatal("SMTP policy replacement did not retire prior runtime")
		case <-ticker.C:
			for _, batch := range h.eventSpool.Batches() {
				require.NoError(t, h.eventSpool.Ack(batch.SourceNodeId, batch.ProducerSessionId, batch.BatchSequence))
			}
		}
	}
	require.NotSame(t, oldRuntime, h.eventRuntime)
	require.NotEqual(t, oldSession, h.eventForwarder.ProducerSessionID())
	observe(old[6:])
	fresh, err := eventfixture.SMTPExchangeOnPorts("354 continue\r\n", time.Unix(1010, 0), 41001, 2525, "new-nee", "dle")
	require.NoError(t, err)
	observe(fresh)
	h.eventRuntime.EOF()
	require.NoError(t, h.eventDispatcher.Flush(ctx))
	var subjects []string
	for _, batch := range h.eventSpool.Batches() {
		for _, e := range batch.Events {
			if m := e.GetSmtp(); m != nil {
				subjects = append(subjects, m.Subject)
			}
		}
	}
	require.Equal(t, []string{"new-needle"}, subjects)
}
