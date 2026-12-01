//go:build tap || all

package tap

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/email"
	"github.com/endorses/lippycat/internal/pkg/filtering"
	"github.com/endorses/lippycat/internal/pkg/hunter"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/protocolcatalog"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

type tapEmailTestPart struct {
	server, syn, fin bool
	text             string
}

func tapEmailOriginals(t *testing.T, port uint16, client uint16, parts []tapEmailTestPart) []capture.PacketInfo {
	t.Helper()
	sequence := [2]uint32{1000, 9000}
	var originals []capture.PacketInfo
	for i, part := range parts {
		src, dst := net.IPv4(192, 0, 2, 1), net.IPv4(192, 0, 2, 2)
		sport, dport := layers.TCPPort(client), layers.TCPPort(port)
		direction := 0
		if part.server {
			src, dst, sport, dport, direction = dst, src, dport, sport, 1
		}
		eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{0, 1, 2, 3, 4, 5}, DstMAC: net.HardwareAddr{0, 1, 2, 3, 4, 6}, EthernetType: layers.EthernetTypeIPv4}
		ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: src, DstIP: dst}
		tcp := &layers.TCP{SrcPort: sport, DstPort: dport, Seq: sequence[direction], Ack: sequence[1-direction], SYN: part.syn, FIN: part.fin, ACK: !part.syn || part.server, Window: 65535}
		require.NoError(t, tcp.SetNetworkLayerForChecksum(ip))
		buffer := gopacket.NewSerializeBuffer()
		require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, tcp, gopacket.Payload(part.text)))
		packet := gopacket.NewPacket(append([]byte(nil), buffer.Bytes()...), layers.LayerTypeEthernet, gopacket.Default)
		at := time.Unix(100, 456789).Add(time.Duration(i) * time.Millisecond)
		packet.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(buffer.Bytes()), Length: len(buffer.Bytes())}
		originals = append(originals, capture.PacketInfo{Packet: packet, LinkType: layers.LinkTypeEthernet, Interface: "test0", SourcePath: "mail.pcap", SourceSequence: uint64(i), ObservationTime: at, ObservationTimeKnown: true})
		sequence[direction] += uint32(len(part.text))
		if part.syn || part.fin {
			sequence[direction]++
		}
	}
	return originals
}

func tapEmailExchange(t *testing.T, protocol string, port uint16, subject string) ([]capture.PacketInfo, []int) {
	t.Helper()
	var parts []tapEmailTestPart
	var selected []int
	switch protocol {
	case "smtp":
		message := "From: sender@example.test\r\nTo: recipient@example.test\r\nSubject: " + subject + "\r\n\r\nneedle\r\n.\r\n"
		parts = []tapEmailTestPart{{syn: true}, {server: true, syn: true}, {server: true, text: "220 ready\r\n"},
			{text: "MAIL FROM:<sender@example.test>\r\nRCPT TO:<recipient@example.test>\r\nDATA\r\n"}, {server: true, text: "250 sender\r\n250 recipient\r\n354 continue\r\n"},
			{text: message[:65]}, {text: message[65:]}, {server: true, text: "250 accepted\r\n"}, {fin: true}, {server: true, fin: true}}
		selected = []int{3, 4, 5, 6, 7}
	case "pop3":
		parts = []tapEmailTestPart{{syn: true}, {server: true, syn: true}, {server: true, text: "+OK ready\r\n"}, {text: "USER private-user\r\n"}, {server: true, text: "+OK user\r\n"},
			{text: "RETR 1\r\n"}, {server: true, text: "+OK message\r\nFrom: Sender <sender@example.test>\r\nTo: recipient@example.test\r\nSubject: " + subject + "\r\n\r\nnee"},
			{server: true, text: "dle\r\n.\r\n"}, {fin: true}, {server: true, fin: true}}
		selected = []int{5, 6, 7}
	case "imap":
		message := "From: sender@example.test\r\nTo: recipient@example.test\r\nSubject: " + subject + "\r\n\r\nneedle\r\n"
		parts = []tapEmailTestPart{{syn: true}, {server: true, syn: true}, {server: true, text: "* OK ready\r\n"}, {text: "a1 SELECT \"shared inbox\"\r\n"}, {server: true, text: "a1 OK selected\r\n"},
			{text: "a2 FETCH 1 BODY[]\r\n"}, {server: true, text: fmt.Sprintf("* 1 FETCH (BODY[] {%d}\r\n%s", len(message), message[:65])},
			{server: true, text: message[65:] + ")\r\na2 OK finished\r\n"}, {fin: true}, {server: true, fin: true}}
		selected = []int{5, 6, 7}
	default:
		t.Fatalf("unsupported mail fixture %q", protocol)
	}
	return tapEmailOriginals(t, port, 42000, parts), selected
}

func tapEmailWriteInput(t *testing.T, path string, originals []capture.PacketInfo) {
	t.Helper()
	file, err := os.Create(path)
	require.NoError(t, err)
	writer := pcapgo.NewWriterNanos(file)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
	for _, info := range originals {
		require.NoError(t, writer.WritePacket(info.Packet.Metadata().CaptureInfo, info.Packet.Data()))
	}
	require.NoError(t, file.Close())
}

func tapNativeEmailConfig(protocol string, port uint16, content email.ContentFilterConfig) tapEmailConfig {
	c := tapEmailConfig{Protocol: protocol, Ports: []uint16{port}, Content: content, MaxBodySize: 65536}
	switch protocol {
	case "smtp":
		c.NativePorts.SMTP = c.Ports
	case "pop3":
		c.NativePorts.POP3 = c.Ports
	case "imap":
		c.NativePorts.IMAP = c.Ports
	}
	return c
}

func tapEmailTestRuntime(t *testing.T, config processor.Config, input string, passes uint32, quota ...uint64) *tapRuntime {
	t.Helper()
	return tapEmailRuntimeInputs(t, config, []string{input}, passes, quota...)
}

func tapEmailRuntimeInputs(t *testing.T, config processor.Config, inputs []string, passes uint32, quota ...uint64) *tapRuntime {
	t.Helper()
	runtime, err := newTapRuntime(config, "", protocolcatalog.MustLookup("email"), tapRuntimeHooks{ApplicationIPSelectors: true, ConfigureSourceConfig: func(c *source.LocalSourceConfig) {
		c.Interfaces, c.OfflineFiles = nil, append([]string(nil), inputs...)
		c.Snaplen, c.BatchSize, c.BufferSize, c.BatchBuffer, c.BatchTimeout = 0, 100, 64, 2, time.Hour
		if passes != 0 {
			c.OfflinePasses = &passes
		}
		if len(quota) != 0 {
			c.ForwardingPayloadBytes = quota[0]
		}
	}})
	require.NoError(t, err)
	t.Cleanup(runtime.appFilter.Close)
	t.Cleanup(func() { require.NoError(t, runtime.processor.Shutdown()) })
	return runtime
}

type tapEmailBoundaryOwner struct {
	*tapEmailNativeOwner
	after func(capture.PacketInfo)
}

func (p *tapEmailBoundaryOwner) ProcessPacket(info capture.PacketInfo) bool {
	result := p.tapEmailNativeOwner.ProcessPacket(info)
	p.after(info)
	return result
}

func tapEmailObservedPass(runtime *tapRuntime, effective tapEmailConfig, after func(capture.PacketInfo), observed *[]*email.EmailPacketProcessor, limits *email.MailBufferConfig) tapCapturePassFactory {
	return func(ctx context.Context) (tapCapturePass, error) {
		cfg, err := effective.streamProcessorConfig(runtime.sourceConfig.BufferSize)
		if err != nil {
			return tapCapturePass{}, err
		}
		if limits != nil {
			cfg.HunterBuffer = *limits
		}
		provider := hunter.NewMailPacketSelectionProvider(runtime.appFilter, tapEmailPublisher(runtime.localSource), runtime.localSource.RecordNativeAnalysisLoss)
		create := func(ctx context.Context) (*email.EmailPacketProcessor, error) {
			return email.NewNativeMailPacketProcessorChecked(ctx, provider, email.NewContentFilter(effective.Content), cfg, effective.NativePorts)
		}
		core, err := create(ctx)
		if err != nil {
			return tapCapturePass{}, err
		}
		*observed = append(*observed, core)
		owner := &tapEmailBoundaryOwner{tapEmailNativeOwner: &tapEmailNativeOwner{processor: core, create: create}, after: after}
		if err := runtime.localSource.SetReportingNativePacketProcessor(owner); err != nil {
			core.Close()
			return tapCapturePass{}, err
		}
		return tapCapturePass{Close: owner.close}, nil
	}
}

func assertTapEmailCustodyReleased(t *testing.T, runtime *tapRuntime, cores []*email.EmailPacketProcessor) {
	t.Helper()
	for _, core := range cores {
		stats := core.GetBufferStats()
		require.Zero(t, stats.ActiveBuffers)
		require.Zero(t, stats.TotalPackets)
		require.Zero(t, stats.RetainedBytes)
		require.Zero(t, stats.RetainedMetadataBytes)
		require.Zero(t, stats.GraphOwners)
		require.Zero(t, stats.GraphLeases)
		require.Zero(t, stats.InFlightAdmissionPackets)
	}
	require.Zero(t, runtime.localSource.ForwardingPayloadSnapshot().Bytes)
	require.Zero(t, runtime.localSource.ForwardingPayloadSnapshot().Allocations)
	require.False(t, runtime.localSource.IsStarted())
}

func assertTapEmailOutput(t *testing.T, output string, originals []capture.PacketInfo, indices []int, passes uint32) {
	t.Helper()
	frames, times := tapNativeTLSOutput(t, output)
	var expected [][]byte
	var expectedTimes []time.Time
	for pass := uint32(0); pass < max(uint32(1), passes); pass++ {
		for _, index := range indices {
			expected = append(expected, originals[index].Packet.Data())
			expectedTimes = append(expectedTimes, originals[index].Packet.Metadata().Timestamp)
		}
	}
	require.Equal(t, expected, frames, "whole physical originals must retain their capture order")
	require.Len(t, times, len(expectedTimes))
	for i, at := range expectedTimes {
		require.True(t, at.Equal(times[i]), "physical timestamp %d must survive", i)
	}
}

func TestTapNativeEmailOriginalSelection(t *testing.T) {
	for _, protocol := range []string{"smtp", "pop3", "imap"} {
		for _, mode := range []string{"local match", "local miss", "all local groups", "remote subject", "remote address", "IP cannot bypass local", "no filters allow", "no filters deny", "two passes", "withdraw prefix", "remove readd prefix", "keyword preview", "keyword outside preview"} {
			t.Run(protocol+"/"+mode, func(t *testing.T) {
				policy := "allow"
				if mode == "remote subject" || mode == "remote address" || mode == "IP cannot bypass local" || mode == "no filters deny" || mode == "withdraw prefix" || mode == "remove readd prefix" {
					policy = "deny"
				}
				tapNativeTLSSettings(t, policy)
				dir := t.TempDir()
				input, output, filterFile := filepath.Join(dir, "input.pcap"), filepath.Join(dir, "output.pcap"), filepath.Join(dir, "managed", "filters.yaml")
				port := map[string]uint16{"smtp": 2025, "pop3": 2110, "imap": 2143}[protocol]
				originals, selected := tapEmailExchange(t, protocol, port, "selected message")
				tapEmailWriteInput(t, input, originals)
				content := email.ContentFilterConfig{SubjectPatterns: []string{"selected*"}}
				want, passes := selected, uint32(1)
				var remote *management.Filter
				switch mode {
				case "local miss":
					content.SubjectPatterns, want = []string{"other*"}, nil
				case "all local groups":
					content.AddressPatterns, content.SenderPatterns, content.RecipientPatterns = []string{"*@example.test"}, []string{"sender@example.test"}, []string{"recipient@example.test"}
					if protocol == "imap" {
						content.MailboxPatterns, content.CommandPatterns, content.IMAPCommandsOnly = []string{"shared inbox"}, []string{"FETCH"}, true
					}
				case "remote subject", "withdraw prefix", "remove readd prefix":
					remote = &management.Filter{Id: "remote", Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: "selected*", Enabled: true}
					if mode != "remote subject" {
						want = nil
					}
				case "remote address":
					remote = &management.Filter{Id: "remote", Type: management.FilterType_FILTER_EMAIL_ADDRESS, Pattern: "sender@example.test", Enabled: true}
				case "IP cannot bypass local":
					remote = &management.Filter{Id: "remote", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.1", Enabled: true}
					content.SubjectPatterns, want = []string{"other*"}, nil
				case "no filters allow":
					content, want = email.ContentFilterConfig{}, nil
					for i := range originals {
						want = append(want, i)
					}
				case "no filters deny":
					content, want = email.ContentFilterConfig{}, nil
				case "two passes":
					passes = 2
				case "keyword preview", "keyword outside preview":
					content.Keywords = []string{"needle"}
				}
				require.NoError(t, os.Mkdir(filepath.Dir(filterFile), 0700))
				if remote != nil {
					require.NoError(t, filtering.WriteFile(filterFile, map[string]*management.Filter{"remote": remote}))
				}
				config := processor.Config{ProcessorID: "native-email-tap", ListenAddr: "127.0.0.1:0", FilterFile: filterFile, WriteFile: output, GracefulShutdownTimeout: time.Second}
				runtime := tapEmailTestRuntime(t, config, input, passes)
				effective := tapNativeEmailConfig(protocol, port, content)
				if mode == "keyword preview" || mode == "keyword outside preview" {
					effective.CaptureBody = true
					if mode == "keyword outside preview" {
						effective.MaxBodySize, want = 3, nil
					}
				}
				var cores []*email.EmailPacketProcessor
				var transitionErr error
				runtime.capturePass = tapEmailObservedPass(runtime, effective, func(info capture.PacketInfo) {
					if (mode == "withdraw prefix" || mode == "remove readd prefix") && info.SourceSequence == uint64(selected[0]) {
						transitionErr = runtime.appFilter.UpdateFiltersChecked(nil)
						if mode == "remove readd prefix" {
							transitionErr = errors.Join(transitionErr, runtime.appFilter.UpdateFiltersChecked([]*management.Filter{remote}))
						}
					}
				}, &cores, nil)
				ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
				defer cancel()
				require.NoError(t, runtime.runWithContext(ctx, "native email fixture", config))
				require.NoError(t, ctx.Err())
				require.NoError(t, transitionErr)
				assertTapEmailOutput(t, output, originals, want, passes)
				assertTapEmailCustodyReleased(t, runtime, cores)
			})
		}
	}
}

func TestTapNativeEmailBoundedRefusalReleasesCustody(t *testing.T) {
	for _, mode := range []string{"native retention", "forwarding payload"} {
		t.Run(mode, func(t *testing.T) {
			tapNativeTLSSettings(t, "allow")
			dir := t.TempDir()
			input, output := filepath.Join(dir, "input.pcap"), filepath.Join(dir, "output.pcap")
			originals, _ := tapEmailExchange(t, "smtp", 2025, "selected message")
			tapEmailWriteInput(t, input, originals)
			config := processor.Config{ProcessorID: "mail-quota", ListenAddr: "127.0.0.1:0", FilterFile: filepath.Join(dir, "managed", "filters.yaml"), WriteFile: output, GracefulShutdownTimeout: time.Second}
			var quota []uint64
			var limits *email.MailBufferConfig
			if mode == "forwarding payload" {
				var largest uint64
				for _, original := range originals {
					largest = max(largest, uint64(len(original.Packet.Data())))
				}
				quota = []uint64{largest}
			} else {
				limits = &email.MailBufferConfig{MaxPackets: 3, MaxSessionPackets: 3}
			}
			runtime := tapEmailTestRuntime(t, config, input, 1, quota...)
			var cores []*email.EmailPacketProcessor
			runtime.capturePass = tapEmailObservedPass(runtime, tapNativeEmailConfig("smtp", 2025, email.ContentFilterConfig{SubjectPatterns: []string{"selected*"}}), func(capture.PacketInfo) {}, &cores, limits)
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			err := runtime.runWithContext(ctx, "mail quota fixture", config)
			if mode == "forwarding payload" {
				require.Error(t, err)
				require.True(t, errors.Is(err, source.ErrFinitePayloadCoexistence) || errors.Is(err, payloadbudget.ErrTooLarge), "configured custody refusal must be reported: %v", err)
			} else {
				require.NoError(t, err)
			}
			require.NoError(t, ctx.Err())
			require.Len(t, cores, 1)
			state := cores[0].GetBufferStats()
			if mode == "native retention" {
				require.Positive(t, state.RejectedPackets)
				require.Positive(t, state.LostPackets)
				require.Equal(t, &state.LostPackets, runtime.processor.SynthesizeVirtualHunter().Stats.NativeAnalysisLostOriginalRecords)
				require.Equal(t, state.LostPackets, runtime.localSource.Stats().PacketsDropped, "the known native originals must not also count as source losses")
			} else {
				forwardErrors := cores[0].GetHandler().ForwardErrorCount()
				require.Positive(t, forwardErrors)
				require.Zero(t, state.LostPackets, "producer custody loss is distinct from native retention loss")
				require.Equal(t, &forwardErrors, runtime.processor.SynthesizeVirtualHunter().Stats.NativeAnalysisLostOriginalRecords)
				require.Equal(t, forwardErrors, runtime.localSource.Stats().PacketsDropped, "each refused publication must be counted exactly once")
			}
			require.Zero(t, runtime.localSource.Stats().PacketsForwarded)
			assertTapEmailOutput(t, output, originals, nil, 1)
			assertTapEmailCustodyReleased(t, runtime, cores)
		})
	}
}

func TestTapNativeEmailCannotBorrowAnotherFilePrefix(t *testing.T) {
	tapNativeTLSSettings(t, "allow")
	dir := t.TempDir()
	first, second, output := filepath.Join(dir, "prefix.pcap"), filepath.Join(dir, "tail.pcap"), filepath.Join(dir, "output.pcap")
	originals, _ := tapEmailExchange(t, "smtp", 2025, "selected message")
	tapEmailWriteInput(t, first, originals[:6])
	tapEmailWriteInput(t, second, originals[6:])
	config := processor.Config{ProcessorID: "mail-file-scope", ListenAddr: "127.0.0.1:0", FilterFile: filepath.Join(dir, "managed", "filters.yaml"), WriteFile: output, GracefulShutdownTimeout: time.Second}
	runtime := tapEmailRuntimeInputs(t, config, []string{first, second}, 2)
	var cores []*email.EmailPacketProcessor
	runtime.capturePass = tapEmailObservedPass(runtime, tapNativeEmailConfig("smtp", 2025, email.ContentFilterConfig{SubjectPatterns: []string{"selected*"}}), func(capture.PacketInfo) {}, &cores, nil)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	require.NoError(t, runtime.runWithContext(ctx, "mail file scope", config))
	require.NoError(t, ctx.Err())
	require.Len(t, cores, 2, "finite passes must own separate terminal parser generations")
	require.NotSame(t, cores[0], cores[1])
	assertTapEmailOutput(t, output, originals, nil, 2)
	assertTapEmailCustodyReleased(t, runtime, cores)
}
