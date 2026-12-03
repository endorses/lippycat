//go:build hunter || all

package hunter

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/eventconfig"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/events/protoadapter"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventspool"
	"github.com/endorses/lippycat/internal/pkg/voip"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestRecoveredEventAnalysisPolicy(t *testing.T) {
	input, err := os.CreateTemp(t.TempDir(), "*.pcap")
	require.NoError(t, err)
	require.NoError(t, pcapgo.NewWriter(input).WriteFileHeader(65535, layers.LinkTypeEthernet))
	require.NoError(t, input.Close())
	for _, tc := range []struct {
		name                       string
		legacy, drained, inventory bool
		change                     string
		reject, rotate             bool
	}{
		{name: "unchanged pending", inventory: true},
		{name: "unchanged VoIP selection pending", change: "same VoIP"},
		{name: "changed VoIP selection pending", change: "changed VoIP", reject: true},
		{name: "changed VoIP selection drained", change: "changed VoIP", drained: true, rotate: true},
		{name: "finite VoIP TCP profile pending UDP", change: "VoIP TCP", reject: true},
		{name: "finite VoIP TCP profile drained UDP", change: "VoIP TCP", drained: true, rotate: true},
		{name: "previous VoIP multipart pending", change: "VoIP multipart deadline", reject: true},
		{name: "previous VoIP multipart drained", change: "VoIP multipart deadline", drained: true, rotate: true},
		{name: "previous live VoIP UDP pending", change: "VoIP UDP v1", reject: true},
		{name: "previous live VoIP UDP drained", change: "VoIP UDP v1", drained: true, rotate: true},
		{name: "previous finite VoIP UDP pending", change: "VoIP file UDP v1", reject: true},
		{name: "previous finite VoIP UDP drained", change: "VoIP file UDP v1", drained: true, rotate: true},
		{name: "previous finite VoIP TCP v2 pending", change: "VoIP TCP v2", reject: true},
		{name: "previous finite VoIP TCP v2 drained", change: "VoIP TCP v2", drained: true, rotate: true},
		{name: "previous live VoIP TCP v2 pending", change: "VoIP live TCP v2", reject: true},
		{name: "previous live VoIP TCP v2 drained", change: "VoIP live TCP v2", drained: true, rotate: true},
		{name: "previous finite VoIP TCP pending", change: "VoIP TCP v1", reject: true},
		{name: "previous finite VoIP TCP drained", change: "VoIP TCP v1", drained: true, rotate: true},
		{name: "live VoIP TCP profile pending UDP", change: "VoIP live TCP", reject: true},
		{name: "live VoIP TCP profile drained UDP", change: "VoIP live TCP", drained: true, rotate: true},
		{name: "previous live VoIP TCP pending", change: "VoIP live TCP v1", reject: true},
		{name: "previous live VoIP TCP drained", change: "VoIP live TCP v1", drained: true, rotate: true},
		{name: "generic to VoIP pending", change: "generic to VoIP", reject: true},
		{name: "previous replay DHCP activity pending", change: "replay DHCP", reject: true},
		{name: "previous replay DHCP activity drained", change: "replay DHCP", drained: true, rotate: true},
		{name: "previous replay dedicated DNS CONN pending", change: "replay DNS", inventory: true, reject: true},
		{name: "previous replay activity pending", change: "replay activity", reject: true},
		{name: "previous ESP context pending", change: "ESP context", reject: true},
		{name: "previous ESP context drained", change: "ESP context", drained: true, rotate: true},
		{name: "previous live datagram clock pending", change: "network clock", reject: true},
		{name: "previous live datagram clock drained", change: "network clock", drained: true, rotate: true},
		{name: "previous live inventory clock pending", change: "network clock", inventory: true, reject: true},
		{name: "previous live inventory clock drained", change: "network clock", inventory: true, drained: true, rotate: true},
		{name: "previous live TLS inventory off pending", change: "TLS clock"},
		{name: "previous live TLS inventory on pending", change: "TLS clock", inventory: true, reject: true},
		{name: "previous live DNS inventory off pending", change: "dedicated DNS clock"},
		{name: "previous live DNS inventory on pending", change: "dedicated DNS clock", inventory: true, reject: true},
		{name: "previous live VoIP datagram clock pending", change: "VoIP clock", reject: true},
		{name: "previous live HTTP datagram clock pending", change: "HTTP clock", reject: true},
		{name: "previous live SMTP datagram clock pending", change: "SMTP clock", reject: true},
		{name: "previous live DNS clock pending", change: "DNS clock", reject: true},
		{name: "previous live DNS clock drained", change: "DNS clock", drained: true, rotate: true},
		{name: "previous analysis revision pending", change: "revision", reject: true},
		{name: "previous analysis revision drained", change: "revision", drained: true, rotate: true},
		{name: "equivalent CIDRs pending", inventory: true, change: "equivalent"},
		{name: "changed CIDRs pending", inventory: true, change: "cidr", reject: true},
		{name: "changed bounds pending", change: "bounds", reject: true},
		{name: "changed CIDRs drained", inventory: true, change: "cidr", drained: true, rotate: true},
		{name: "changed bounds drained", change: "bounds", drained: true, rotate: true},
		{name: "unchanged drained", drained: true},
		{name: "legacy default pending", legacy: true, reject: true},
		{name: "legacy default drained", legacy: true, drained: true, rotate: true},
		{name: "legacy enabled inventory pending", legacy: true, change: "enable", reject: true},
		{name: "legacy enabled inventory drained", legacy: true, change: "enable", drained: true, rotate: true},
		{name: "legacy changed pending", legacy: true, change: "bounds", reject: true},
		{name: "legacy changed drained", legacy: true, change: "bounds", drained: true, rotate: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const node = "policy-hunter"
			const session = "30313233343536373839616263646566"
			dir := t.TempDir()
			old := eventconfig.Default()
			old.Inventory.Enabled = tc.inventory
			if tc.change == "DNS clock" {
				dns := old.EffectiveDNS()
				dns.DetectTunneling = true
				old.DNS = &dns
			}
			if tc.inventory {
				old.Inventory.LocalCIDRs = []string{"192.0.2.0/24", "2001:db8::/32"}
			}
			config := Config{ProcessorAddr: "processor:55555", HunterID: node, ForwardMode: "events", EventSpoolDir: dir, EventDeliveryProfile: "reliable", EventAnalysis: &old}
			switch tc.change {
			case "replay DHCP", "replay DNS", "replay activity":
				config.OfflineFiles = []string{input.Name()}
				if tc.change == "replay DNS" {
					config.DNSEvents = &DNSEventConfig{Ports: old.EffectiveDNS().Ports}
				}
			case "same VoIP", "changed VoIP", "VoIP clock", "VoIP live TCP":
				config.VoIPMode, config.VoIPEventUDPOnly = true, true
			case "VoIP live TCP v1", "VoIP live TCP v2":
				config.VoIPMode = true
				config.Interfaces = []string{"fixture-interface"}
			case "VoIP TCP":
				config.VoIPMode, config.VoIPEventUDPOnly = true, true
				config.OfflineFiles = []string{input.Name()}
			case "VoIP multipart deadline":
				config.VoIPMode, config.VoIPEventUDPOnly = true, true
				stream := voip.DefaultConfig()
				stream.SMS.Keywords = []string{"hello"}
				config.BindVoIPEventNativeSelection(*stream)
			case "VoIP UDP v1":
				config.VoIPMode, config.VoIPEventUDPOnly = true, true
			case "VoIP file UDP v1":
				config.VoIPMode, config.VoIPEventUDPOnly = true, true
				config.OfflineFiles = []string{input.Name()}
			case "VoIP TCP v1", "VoIP TCP v2":
				config.VoIPMode = true
				config.OfflineFiles = []string{input.Name()}
			case "TLS clock":
				config.TLSEvents = tlsEventHunterConfig().TLSEvents
			case "dedicated DNS clock":
				config.DNSEvents = &DNSEventConfig{Ports: old.EffectiveDNS().Ports}
			case "HTTP clock":
				config.HTTPEvents = httpEventConfigFixture()
			case "SMTP clock":
				config.SMTPEvents = smtpEventHunterConfig().SMTPEvents
			case "ESP context":
				config.ESPConfig = &capture.OfflineESPConfig{Enabled: true, Explicit: true, ICVSize: 12}
			}
			h, err := New(eventFixtureConfig(t, config))
			require.NoError(t, err)
			policy := h.eventSessionPolicy(session)
			switch tc.change {
			case "VoIP UDP v1", "VoIP file UDP v1", "VoIP live TCP v2", "VoIP TCP v2":
				base := Hunter{config: Config{EventAnalysis: h.config.EventAnalysis, ESPConfig: h.config.ESPConfig, OfflineFiles: h.config.OfflineFiles}}
				baseFingerprint := base.eventSessionPolicy(session).AnalysisFingerprint
				profile, selection := "voip-selected-udp-v1", h.voipEventPolicy
				switch tc.change {
				case "VoIP live TCP v2":
					profile = "voip-selected-live-tcp-v2"
					selection = voipPolicyDigest(struct {
						Selection                [32]byte
						Interfaces               []string
						Snaplen, Queue, SIPQueue int
						KernelBuffer, Timeout    *int
						Promiscuous              *bool
						IPv4                     capture.IPv4DefragConfig
						IPv6                     capture.IPv6DefragConfig
					}{selection, h.config.Interfaces, h.config.Snaplen, h.config.BufferSize,
						h.config.SIPBufferSize, h.config.KernelBufferBytes, h.config.ReadTimeoutMS, h.config.Promiscuous,
						h.config.voipEventIPv4Defrag, h.config.voipEventIPv6Defrag})
				case "VoIP TCP v2":
					profile = "voip-selected-finite-tcp-v2"
					selection = voipPolicyDigest(struct {
						Selection [32]byte
						Reader    *capture.OfflineReaderLimits
						IPv4      capture.IPv4DefragConfig
						IPv6      capture.IPv6DefragConfig
					}{selection, h.config.OfflineReaderLimits, h.config.voipEventIPv4Defrag, h.config.voipEventIPv6Defrag})
				}
				digest := sha256.Sum256(append([]byte(baseFingerprint+"\x00"+profile+"\x00"), selection[:]...))
				policy.AnalysisFingerprint = fmt.Sprintf("%s:%x", profile, digest)
			case "VoIP live TCP v1":
				base := Hunter{config: Config{EventAnalysis: h.config.EventAnalysis, ESPConfig: h.config.ESPConfig}}
				baseFingerprint := base.eventSessionPolicy(session).AnalysisFingerprint
				profilePolicy := voipPolicyDigest(struct {
					Selection                [32]byte
					Interfaces               []string
					Snaplen, Queue, SIPQueue int
					KernelBuffer, Timeout    *int
					Promiscuous              *bool
				}{h.voipEventPolicy, h.config.Interfaces, h.config.Snaplen, h.config.BufferSize,
					h.config.SIPBufferSize, h.config.KernelBufferBytes, h.config.ReadTimeoutMS, h.config.Promiscuous})
				const profile = "voip-selected-live-tcp-v1"
				digest := sha256.Sum256(append([]byte(baseFingerprint+"\x00"+profile+"\x00"), profilePolicy[:]...))
				policy.AnalysisFingerprint = fmt.Sprintf("%s:%x", profile, digest)
			case "VoIP TCP v1":
				base := eventconfig.ReplayActivityRevision + ":" + h.config.EventAnalysis.Fingerprint()
				profilePolicy := voipPolicyDigest(struct {
					Selection [32]byte
					Reader    *capture.OfflineReaderLimits
				}{h.voipEventPolicy, h.config.OfflineReaderLimits})
				const profile = "voip-selected-finite-tcp-v1"
				digest := sha256.Sum256(append([]byte(base+"\x00"+profile+"\x00"), profilePolicy[:]...))
				policy.AnalysisFingerprint = fmt.Sprintf("%s:%x", profile, digest)
			case "replay DNS":
				policy.AnalysisFingerprint = h.dnsEventAnalysisFingerprint(h.config.EventAnalysis.Fingerprint())
			case "replay activity":
				policy.AnalysisFingerprint = "replay-activity-v1:" + h.config.EventAnalysis.Fingerprint()
			case "ESP context":
				policy.AnalysisFingerprint = "native-live-network-expiry-v1:" + h.config.EventAnalysis.Fingerprint()
			case "DNS clock", "network clock", "replay DHCP":
				policy.AnalysisFingerprint = old.Fingerprint()
			case "VoIP clock":
				policy.AnalysisFingerprint = h.voipEventAnalysisFingerprint(old.Fingerprint())
			case "dedicated DNS clock":
				policy.AnalysisFingerprint = h.dnsEventAnalysisFingerprint("native-live-dns-expiry-v1:" + h.config.EventAnalysis.Fingerprint())
			case "TLS clock":
				policy.AnalysisFingerprint = h.tlsEventAnalysisFingerprint(old.Fingerprint())
			case "HTTP clock":
				policy.AnalysisFingerprint = h.eventAnalysisFingerprint(old.Fingerprint())
			case "SMTP clock":
				policy.AnalysisFingerprint = h.smtpEventAnalysisFingerprint(old.Fingerprint())
			}
			if tc.change == "revision" {
				// This default policy has no reorderable CIDRs; Clone supplies the same
				// normalized DNS/SSH defaults serialized by the previous revision.
				encoded, err := json.Marshal(old.Clone())
				require.NoError(t, err)
				digest := sha256.Sum256(append([]byte("network-observations-v11\x00"), encoded...))
				policy.AnalysisFingerprint = fmt.Sprintf("network-observations-v11:%x", digest)
			}
			if tc.legacy {
				policy.AnalysisFingerprint = ""
			}
			spool, err := eventspool.Open(eventFixtureSpoolConfig(t, eventspool.Config{Directory: dir}))
			require.NoError(t, err)
			require.NoError(t, spool.BindSessionPolicy(eventFixturePolicy(t, policy)))
			e := events.NewDNSEvent(events.Envelope{Timestamp: time.Unix(1, 0), NodeID: node, ProducerSessionID: session, EventSequence: 7, EventID: events.DeliveryEventID(node, session, 7), UID: "uid", Flow: events.FlowTuple{Protocol: 17, SourceAddress: netip.MustParseAddr("192.0.2.1"), DestinationAddress: netip.MustParseAddr("192.0.2.2"), SourcePort: 53000, DestinationPort: 53}, CaptureScope: events.CaptureScopeFiltered})
			batch, err := protoadapter.ToProtoBatch(node, session, 3, []events.Event{e}, nil, 1)
			require.NoError(t, err)
			result, err := spool.Enqueue(batch)
			require.NoError(t, err)
			require.True(t, result.Stored)
			batch = spool.Batches()[0] // Include canonical gap-loss accounting assigned at admission.
			if tc.drained {
				require.NoError(t, spool.Ack(node, session, 3))
			}
			require.NoError(t, spool.Close())
			next := old.Clone()
			switch tc.change {
			case "VoIP multipart deadline":
				stream := voip.DefaultConfig()
				stream.SMS.Keywords = []string{"hello"}
				stream.SMS.EventMultipartSelection = true
				config.BindVoIPEventNativeSelection(*stream)
			case "changed VoIP":
				config.VoIPSignallingPolicy = "all"
			case "VoIP TCP", "VoIP live TCP":
				config.VoIPEventUDPOnly = false
			case "generic to VoIP":
				config.VoIPMode, config.VoIPEventUDPOnly = true, true
			case "enable":
				next.Inventory.Enabled = true
			case "cidr":
				next.Inventory.LocalCIDRs = []string{"198.51.100.0/24"}
			case "bounds":
				next.NTP.MaxEntries++
			case "equivalent":
				next.Inventory.LocalCIDRs = []string{"2001:db8::1/32", "192.0.2.12/24", "192.0.2.0/24"}
			}
			config.EventAnalysis = &next
			h, err = New(eventFixtureConfig(t, config))
			require.NoError(t, err)
			// The owner snapshot must remain independent from later caller mutations.
			next.NTP.MaxEntries++
			h.ctx = context.Background()
			err = h.initializeEventForwarding()
			if tc.reject {
				require.ErrorContains(t, err, "pending records use policy")
				recovered, openErr := eventspool.Open(eventFixtureSpoolConfig(t, eventspool.Config{Directory: dir}))
				require.NoError(t, openErr)
				defer func() { require.NoError(t, recovered.Close()) }()
				require.Len(t, recovered.Batches(), 1)
				require.True(t, proto.Equal(batch, recovered.Batches()[0]))
				saved, ok := recovered.SessionPolicy()
				require.True(t, ok)
				require.Equal(t, policy, saved)
				return
			}
			require.NoError(t, err)
			defer func() {
				h.eventRuntime.Close()
				require.NoError(t, h.eventDispatcher.Close(context.Background()))
				require.NoError(t, h.eventSpool.Close())
			}()
			_, gotSession, gotEvent, gotBatch, err := h.eventSpool.RecoveryState()
			require.NoError(t, err)
			if tc.rotate {
				require.NotEqual(t, session, gotSession)
				require.Zero(t, gotEvent)
				require.Zero(t, gotBatch)
				saved, ok := h.eventSpool.SessionPolicy()
				require.True(t, ok)
				require.Equal(t, h.eventSessionPolicy(gotSession).AnalysisFingerprint, saved.AnalysisFingerprint)
			} else {
				require.Equal(t, session, gotSession)
				require.EqualValues(t, 7, gotEvent)
				require.EqualValues(t, 3, gotBatch)
			}
			if !tc.drained {
				require.Len(t, h.eventSpool.Batches(), 1)
				require.True(t, proto.Equal(batch, h.eventSpool.Batches()[0]))
			}
		})
	}
}
