//go:build hunter || all

package hunt

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHuntPersistentFlagContract(t *testing.T) {
	assert.Equal(t, "hunt", HuntCmd.Use)
	assert.Equal(t, "Run as hunter node (edge packet capture)", HuntCmd.Short)
	assert.Contains(t, HuntCmd.Long, "Example:")
	assert.Contains(t, HuntCmd.Long, "lc hunt --processor processor.example.com:55555")

	want := map[string]string{
		"api-key":            "",
		"dns-analysis-ports": "[53,5353]", "dns-notice-debounce": "5m0s", "dns-notice-max-domains": "5000", "dns-notice-max-source-ips": "64", "dns-notice-max-subdomains": "100", "dns-notice-retention": "1h0m0s", "dns-notice-threshold": "0.7", "dns-notices": "false",
		"dhcp-association-max-bytes": "4194304", "dhcp-association-max-entries": "4096", "dhcp-association-timeout": "2m0s",
		"ntp-association-max-bytes": "4194304", "ntp-association-max-entries": "4096", "ntp-association-timeout": "30s",
		"inventory": "true", "inventory-local-cidrs": "[]", "inventory-max-bytes": "8388608", "inventory-max-entries": "16384",
		"inventory-retention": "24h0m0s", "inventory-scope-max-bytes": "2097152", "inventory-scope-max-entries": "4096",
		"sip-priority-promotion-max-flows": "4096", "sip-priority-promotion-idle-timeout": "2m0s",
		"sip-priority-port-hints": "false", "sip-priority-partial-prefix-hints": "false", "sip-priority-cleartext-ports": "[5060]",
		"shutdown-drain-timeout-ms": "5000", "shutdown-timeout-ms": "10000",
		"batch-queue-size": "1000", "batch-size": "64", "batch-timeout": "100",
		"buffer-size": "10000", "debug-allow-non-loopback": "false", "debug-listen": "",
		"disk-buffer": "false", "disk-buffer-dir": "/var/tmp/lippycat-buffer", "disk-buffer-max-mb": "1024",
		"esp-heuristic": "false", "esp-icv-size": "-1", "esp-null": "false", "filter": "",
		"destination-access":       "enabled",
		"event-destination-access": "enabled", "event-destination-id": "", "event-trusted-cert": "",
		"event-delivery-profile": "reliable", "event-fallback-to-packets": "false",
		"event-spool-dir": "/var/tmp/lippycat-event-spool", "event-spool-exhaustion-policy": "drop_oldest",
		"event-spool-max-age": "24h0m0s", "event-spool-max-bytes": "1073741824", "forward-mode": "packets",
		"replay-max-packet-bytes": "1048576", "replay-max-record-bytes": "16777216", "replay-max-reader-bytes": "67108864", "replay-max-temp-bytes": "1073741824", "replay-max-files": "1024", "replay-max-interfaces": "4096",
		"hunter-id": "", "id": "", "insecure": "false", "interface": "[any]", "read-file": "[]", "replay-pace": "false", "replay-count": "1",
		"no-filter-policy": "deny", "pcap-buffer-size": "16777216", "processor": "", "promisc": "false", "sip-buffer-size": "0", "slow-interval-ms": "100", "snaplen": "262144",
		"processors": "[]", "processor-attempt-timeout": "10s", "processor-reconnect-attempts": "1",
		"packet-delivery-profile": "best-effort", "packet-ack-scope": "",
		"ssh-analysis": "true", "ssh-analysis-max-bytes": "33554432", "ssh-analysis-max-flows": "1024",
		"tls-ca": "", "tls-cert": "", "tls-key": "", "tls-skip-verify": "false",
	}
	if consumesGPUConfig {
		want["enable-voip-filter"] = "false"
		want["gpu-backend"] = "auto"
		want["gpu-batch-size"] = "100"
	}
	assert.Equal(t, want, flagDefaults(HuntCmd.PersistentFlags()))
}

func TestHuntProtocolCLIContract(t *testing.T) {
	// The checked duration wrapper uses the equivalent zero sentinel spelling
	// so pflag omits a duplicate default annotation from rendered help.
	tests := []struct {
		name, short, example string
		cmd                  *cobra.Command
		flags                map[string]string
	}{
		{"dns", "Run as DNS hunter with query filtering", "lc hunt dns --processor processor:55555", dnsHuntCmd, map[string]string{"detect-tunneling": "true", "dns-buffer-bytes": "67108864", "dns-max-sessions": "100000", "dns-port": "53", "udp-only": "false"}},
		{"http", "Run as HTTP hunter with content filtering", "lc hunt http --processor processor:55555", httpHuntCmd, map[string]string{"capture-body": "false", "host": "", "http-buffer-bytes": "67108864", "http-max-sessions": "1000", "http-max-header-bytes": "1048576", "http-port": "80,8080,8000,3000,8888", "keywords": "", "max-body-size": "65536", "method": "", "path": "", "status": "", "tls-keylog": "", "tls-keylog-pipe": ""}},
		{"tls", "Run as TLS hunter with fingerprint filtering", "lc hunt tls --processor processor:55555", tlsHuntCmd, map[string]string{"tls-port": "443"}},
		{"email", "Run as Email hunter with SMTP, POP3 or IMAP filtering", "lc hunt email --processor processor:55555", emailHuntCmd, map[string]string{"capture-body": "false", "command": "", "imap-port": "143", "keywords": "", "mailbox": "", "max-body-size": "65536", "pop3-port": "110", "protocol": "smtp", "recipient": "", "sender": "", "smtp-port": "25,587", "subject": ""}},
		{"voip", "Run as VoIP hunter with call buffering", "lc hunt voip --processor processor:55555", voipHuntCmd, map[string]string{"signalling-policy": "matched", "media-policy": "local", "pattern-algorithm": "auto", "pattern-buffer-mb": "64", "rtp-ebpf": "false", "rtp-ebpf-failure-policy": "open", "rtp-ebpf-mode": "enforce", "rtp-ebpf-shadow-sample-every": "1", "rtp-port-range": "", "sip-port": "", "sms-keywords": "[]", "sms-keywords-file": "", "tcp-max-streams": "0", "tcp-sip-idle-timeout": "0", "udp-only": "false"}},
		{"radius", "Capture visible RADIUS authentication and accounting UDP traffic", "", radiusHuntCmd, map[string]string{
			"radius-port": "1812,1813", "radius-username": "", "radius-mac": "", "radius-mac-profile": "",
			"radius-line-profile": "", "radius-line-id": "", "radius-operator-scope": "local", "radius-profile-revision": "unconfigured",
			"radius-protocol-scope": "auth-accounting-udp", "radius-attribute": "[]", "radius-transaction-timeout": "30s",
			"radius-quiet-guard": "30s", "radius-cleanup-interval": "1s", "radius-max-candidates": "65536",
			"radius-max-per-key": "4", "radius-max-suppression-keys": "65536", "radius-candidate-bytes": "67108864", "radius-total-bytes": "100663296",
		}},
	}

	rootFlags := flagDefaults(HuntCmd.PersistentFlags())
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.name, tt.cmd.Use)
			assert.Equal(t, tt.short, tt.cmd.Short)
			if tt.example != "" {
				assert.Contains(t, tt.cmd.Long, "Example:")
				assert.Contains(t, tt.cmd.Long, tt.example)
			}
			assert.Equal(t, tt.flags, flagDefaults(tt.cmd.LocalNonPersistentFlags()))

			for name, defaultValue := range rootFlags {
				flag := tt.cmd.InheritedFlags().Lookup(name)
				require.NotNilf(t, flag, "missing inherited flag %q", name)
				assert.Equal(t, defaultValue, flag.DefValue, name)
			}
		})
	}
}

func TestHuntViperBindingContract(t *testing.T) {
	bindings := map[string]*pflag.Flag{
		"hunter.offline.files":             HuntCmd.PersistentFlags().Lookup("read-file"),
		"hunter.capture.snaplen":           HuntCmd.PersistentFlags().Lookup("snaplen"),
		"hunter.api_key":                   HuntCmd.PersistentFlags().Lookup("api-key"),
		"hunter.destination_access":        HuntCmd.PersistentFlags().Lookup("destination-access"),
		"hunter.events.destination_access": HuntCmd.PersistentFlags().Lookup("event-destination-access"),
		"hunter.voip.sms.keywords":         voipHuntCmd.Flags().Lookup("sms-keywords"), "hunter.voip.sms.keywords_file": voipHuntCmd.Flags().Lookup("sms-keywords-file"),
		"hunter.voip.signalling_policy": voipHuntCmd.Flags().Lookup("signalling-policy"), "hunter.voip.media_policy": voipHuntCmd.Flags().Lookup("media-policy"),
		"hunter.packets.delivery_profile": HuntCmd.PersistentFlags().Lookup("packet-delivery-profile"), "hunter.packets.ack_scope": HuntCmd.PersistentFlags().Lookup("packet-ack-scope"),
		"hunter.processor_addr": HuntCmd.PersistentFlags().Lookup("processor"), "hunter.id": HuntCmd.PersistentFlags().Lookup("id"), "hunter.hunter_id": HuntCmd.PersistentFlags().Lookup("id"),
		"hunter.processors": HuntCmd.PersistentFlags().Lookup("processors"), "hunter.failover.attempt_timeout": HuntCmd.PersistentFlags().Lookup("processor-attempt-timeout"), "hunter.failover.reconnect_attempts": HuntCmd.PersistentFlags().Lookup("processor-reconnect-attempts"),
		"hunter.interfaces": HuntCmd.PersistentFlags().Lookup("interface"), "hunter.bpf_filter": HuntCmd.PersistentFlags().Lookup("filter"), "hunter.buffer_size": HuntCmd.PersistentFlags().Lookup("buffer-size"),
		sipPromotionFlowsSetting.Key:       HuntCmd.PersistentFlags().Lookup(sipPromotionFlowsSetting.Flag),
		sipPromotionIdleSetting.Key:        HuntCmd.PersistentFlags().Lookup(sipPromotionIdleSetting.Flag),
		sipPortHintsSetting.Key:            HuntCmd.PersistentFlags().Lookup(sipPortHintsSetting.Flag),
		sipPartialHintsSetting.Key:         HuntCmd.PersistentFlags().Lookup(sipPartialHintsSetting.Flag),
		sipCleartextPortsSetting.Key:       HuntCmd.PersistentFlags().Lookup(sipCleartextPortsSetting.Flag),
		"hunter.shutdown_drain_timeout_ms": HuntCmd.PersistentFlags().Lookup("shutdown-drain-timeout-ms"),
		"hunter.shutdown_timeout_ms":       HuntCmd.PersistentFlags().Lookup("shutdown-timeout-ms"),
		"hunter.sip_buffer_size":           HuntCmd.PersistentFlags().Lookup("sip-buffer-size"),
		"hunter.slow_interval_ms":          HuntCmd.PersistentFlags().Lookup("slow-interval-ms"),
		"hunter.batch_size":                HuntCmd.PersistentFlags().Lookup("batch-size"), "hunter.batch_timeout_ms": HuntCmd.PersistentFlags().Lookup("batch-timeout"), "hunter.batch_queue_size": HuntCmd.PersistentFlags().Lookup("batch-queue-size"),
		"promiscuous": HuntCmd.PersistentFlags().Lookup("promisc"), "pcap_buffer_size": HuntCmd.PersistentFlags().Lookup("pcap-buffer-size"),
		"hunter.disk_buffer.enabled": HuntCmd.PersistentFlags().Lookup("disk-buffer"), "hunter.disk_buffer.dir": HuntCmd.PersistentFlags().Lookup("disk-buffer-dir"), "hunter.disk_buffer.max_mb": HuntCmd.PersistentFlags().Lookup("disk-buffer-max-mb"),
		"hunter.tls.cert_file": HuntCmd.PersistentFlags().Lookup("tls-cert"), "hunter.tls.key_file": HuntCmd.PersistentFlags().Lookup("tls-key"), "hunter.tls.ca_file": HuntCmd.PersistentFlags().Lookup("tls-ca"), "hunter.tls.skip_verify": HuntCmd.PersistentFlags().Lookup("tls-skip-verify"),
		"hunter.insecure": HuntCmd.PersistentFlags().Lookup("insecure"), "hunter.no_filter_policy": HuntCmd.PersistentFlags().Lookup("no-filter-policy"),
		"esp_null": HuntCmd.PersistentFlags().Lookup("esp-null"), "esp_heuristic": HuntCmd.PersistentFlags().Lookup("esp-heuristic"), "esp_icv_size": HuntCmd.PersistentFlags().Lookup("esp-icv-size"),
		"hunter.debug_listen": HuntCmd.PersistentFlags().Lookup("debug-listen"), "hunter.debug_allow_non_loopback": HuntCmd.PersistentFlags().Lookup("debug-allow-non-loopback"),
		"hunter.dns.ports": dnsHuntCmd.Flags().Lookup("dns-port"), "hunter.dns.udp_only": dnsHuntCmd.Flags().Lookup("udp-only"), "dns.detect_tunneling": dnsHuntCmd.Flags().Lookup("detect-tunneling"),
		"hunter.http.ports": httpHuntCmd.Flags().Lookup("http-port"), "hunter.http.host": httpHuntCmd.Flags().Lookup("host"), "hunter.http.path": httpHuntCmd.Flags().Lookup("path"), "hunter.http.method": httpHuntCmd.Flags().Lookup("method"), "hunter.http.status": httpHuntCmd.Flags().Lookup("status"), "hunter.http.keywords": httpHuntCmd.Flags().Lookup("keywords"), "hunter.http.capture_body": httpHuntCmd.Flags().Lookup("capture-body"), "hunter.http.max_body_size": httpHuntCmd.Flags().Lookup("max-body-size"), "hunter.http.tls_keylog": httpHuntCmd.Flags().Lookup("tls-keylog"), "hunter.http.tls_keylog_pipe": httpHuntCmd.Flags().Lookup("tls-keylog-pipe"),
		"hunter.tls.ports":      tlsHuntCmd.Flags().Lookup("tls-port"),
		"hunter.email.protocol": emailHuntCmd.Flags().Lookup("protocol"), "hunter.email.smtp_ports": emailHuntCmd.Flags().Lookup("smtp-port"), "hunter.email.imap_ports": emailHuntCmd.Flags().Lookup("imap-port"), "hunter.email.pop3_ports": emailHuntCmd.Flags().Lookup("pop3-port"), "hunter.email.sender": emailHuntCmd.Flags().Lookup("sender"), "hunter.email.recipient": emailHuntCmd.Flags().Lookup("recipient"), "hunter.email.subject": emailHuntCmd.Flags().Lookup("subject"), "hunter.email.keywords": emailHuntCmd.Flags().Lookup("keywords"), "hunter.email.mailbox": emailHuntCmd.Flags().Lookup("mailbox"), "hunter.email.command": emailHuntCmd.Flags().Lookup("command"), "hunter.email.capture_body": emailHuntCmd.Flags().Lookup("capture-body"), "hunter.email.max_body_size": emailHuntCmd.Flags().Lookup("max-body-size"),
		"hunter.voip.rtp_ebpf.shadow_sample_every": voipHuntCmd.Flags().Lookup("rtp-ebpf-shadow-sample-every"), "hunter.voip.rtp_ebpf.enabled": voipHuntCmd.Flags().Lookup("rtp-ebpf"), "hunter.voip.rtp_ebpf.mode": voipHuntCmd.Flags().Lookup("rtp-ebpf-mode"), "hunter.voip.rtp_ebpf.failure_policy": voipHuntCmd.Flags().Lookup("rtp-ebpf-failure-policy"),
		"hunter.voip.udp_only": voipHuntCmd.Flags().Lookup("udp-only"), "hunter.voip.sip_ports": voipHuntCmd.Flags().Lookup("sip-port"), "hunter.voip.rtp_port_ranges": voipHuntCmd.Flags().Lookup("rtp-port-range"), "voip.pattern_algorithm": voipHuntCmd.Flags().Lookup("pattern-algorithm"), "voip.pattern_buffer_mb": voipHuntCmd.Flags().Lookup("pattern-buffer-mb"), "voip.max_streams": voipHuntCmd.Flags().Lookup("tcp-max-streams"), "voip.tcp_sip_idle_timeout": voipHuntCmd.Flags().Lookup("tcp-sip-idle-timeout"),
	}
	if consumesGPUConfig {
		bindings["hunter.voip_filter.enabled"] = HuntCmd.PersistentFlags().Lookup("enable-voip-filter")
		bindings["hunter.voip_filter.gpu_backend"] = HuntCmd.PersistentFlags().Lookup("gpu-backend")
		bindings["hunter.voip_filter.gpu_batch_size"] = HuntCmd.PersistentFlags().Lookup("gpu-batch-size")
	}
	for key, flag := range bindings {
		t.Run(key, func(t *testing.T) {
			require.NotNil(t, flag)
			original, originalChanged := flag.Value.String(), flag.Changed
			fixture := bindingFixture(flag.Value.Type(), original)
			if key == sipCleartextPortsSetting.Key {
				fixture = "5070,5071"
			}
			var originalPorts []string
			if key == sipCleartextPortsSetting.Key || flag.Value.Type() == "stringArray" {
				ports := flag.Value.(pflag.SliceValue)
				originalPorts = ports.GetSlice()
				if key == sipCleartextPortsSetting.Key {
					require.NoError(t, ports.Replace([]string{"5070", "5071"}))
				} else {
					require.NoError(t, ports.Replace([]string{fixture}))
				}
			} else {
				require.NoError(t, flag.Value.Set(fixture))
			}
			flag.Changed = true
			t.Cleanup(func() {
				if key == sipCleartextPortsSetting.Key || flag.Value.Type() == "stringArray" {
					require.NoError(t, flag.Value.(pflag.SliceValue).Replace(originalPorts))
				} else {
					require.NoError(t, flag.Value.Set(original))
				}
				flag.Changed = originalChanged
			})
			if flag.Value.Type() == "stringSlice" {
				expected := []string{"phase-seven-a", "phase-seven-b"}
				if key == sipCleartextPortsSetting.Key {
					expected = []string{"5070", "5071"}
				}
				assert.Equal(t, expected, viper.Get(key), "Viper key is not bound to --%s", flag.Name)
			} else {
				assert.Equal(t, flag.Value.String(), fmt.Sprint(viper.Get(key)), "Viper key is not bound to --%s", flag.Name)
			}
		})
	}
}

func bindingFixture(flagType, original string) string {
	switch flagType {
	case "bool":
		return fmt.Sprint(original != "true")
	case "int", "uint32":
		return "314159"
	case "duration":
		return "37s"
	case "stringSlice":
		return "phase-seven-a,phase-seven-b"
	default:
		return "phase-seven-fixture"
	}
}

// Strict list wrappers retain the native [] default; pflag renders its
// explicit (default []) annotation for inventory-local-cidrs.
func TestHuntRenderedHelpSnapshots(t *testing.T) {
	// CUDA adds three persistent options to the root and all six subcommands.
	// Snapshot the complete rendering for each supported flag set.
	cases := []struct {
		command        *cobra.Command
		ordinary, cuda string
	}{
		{HuntCmd, "ebe08e7fb1d61208823d8c34affb68b0f570c00816c8d15d068c48a272e5b6ee", "f8e90d55968b083f2a4024f1f6c1338176f0768dd78e9d79897ee07c6a7dc214"},
		{dnsHuntCmd, "7ca8c8c5bda40bf4e593c115a8bebf0057d25b78eed1a7686034096338cf9ecd", "9b77a6d43a7222bed6e5340a9c59e4f4812b487a9c0c1a52c80c67eb8ccd60a1"},
		{emailHuntCmd, "9f140f7894525d405556d0d6a644655e5fe57d5d7c6ed8f716db35d19bd70f7b", "cf041a00dde43e2a959a34713c9ce429728dd3358aea6f43947b5e2ed5f1c2c1"},
		{httpHuntCmd, "b2d4770a6cd7f7f5d15a0f227152dd5b519c9602a60aa72126cbed67cce3ba87", "c25704f348413fbb73099a6b1dc16d2b483f20e7aa148f1d75132b180752f5b9"},
		{radiusHuntCmd, "0ac93fd15f2f507861303ba1c484c5a92420c787a50f2dc39d6240d650a0b6b9", "b00666c537786b6f775fd583c4cb53f149cd3625755894afa2bda35793b7ae22"},
		{tlsHuntCmd, "4ed9cf46bf1d9b8f021a4da28217f188a7c4709e4f0d1b797cb2114770345513", "f4ba3e6fbcc9ecbf0ad07a3733c12daada76d4d93d2cd410eee5f944a1d54c8f"},
		{voipHuntCmd, "4f648ee0b8630668d882793ed32eb9ccd89e09f5ba5c590ab53e42d94b434407", "4cebbdba223a2870669d517cf2ee2e09b397e23405cd0a8c4f8ccc34d2696cab"},
	}
	for _, tc := range cases {
		cmd := tc.command
		t.Run(cmd.Name(), func(t *testing.T) {
			var output bytes.Buffer
			originalOut := cmd.OutOrStdout()
			cmd.SetOut(&output)
			t.Cleanup(func() { cmd.SetOut(originalOut) })
			require.NoError(t, cmd.Help())
			require.Contains(t, output.String(), "--read-file stringArray")
			require.Contains(t, output.String(), "Packet replay requires verified mutual TLS")
			require.Contains(t, output.String(), "--replay-count uint ")
			require.Contains(t, output.String(), "--event-destination-access string")
			require.Contains(t, output.String(), "--destination-access string")
			if cmd == voipHuntCmd {
				require.Contains(t, output.String(), "Capture UDP SIP and media only (required for VoIP event forwarding)")
			}
			digest := fmt.Sprintf("%x", sha256.Sum256(output.Bytes()))
			want := tc.ordinary
			if consumesGPUConfig {
				want = tc.cuda
			}
			assert.Equal(t, want, digest, "rendered help changed; review it before updating this snapshot")
		})
	}
}

func flagDefaults(flags *pflag.FlagSet) map[string]string {
	defaults := make(map[string]string)
	flags.VisitAll(func(flag *pflag.Flag) {
		defaults[flag.Name] = flag.DefValue
	})
	return defaults
}
