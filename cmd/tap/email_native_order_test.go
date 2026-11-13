//go:build tap || all

package tap

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/email"
	"github.com/endorses/lippycat/internal/pkg/filtering"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/stretchr/testify/require"
)

func tapEmailInterleave(first, later []capture.PacketInfo, pause int, incomplete bool) []capture.PacketInfo {
	originals := append([]capture.PacketInfo(nil), first[:pause]...)
	originals = append(originals, later...)
	if !incomplete {
		originals = append(originals, first[pause:]...)
	}
	for i := range originals {
		at := time.Unix(100, 456789).Add(time.Duration(i) * time.Millisecond)
		originals[i].SourceSequence = uint64(i)
		originals[i].Packet.Metadata().Timestamp = at
		originals[i].ObservationTime = at
	}
	return originals
}

func tapEmailAllConfig(content email.ContentFilterConfig) tapEmailConfig {
	return tapEmailConfig{Protocol: "all", Ports: []uint16{2025, 2110, 2143}, NativePorts: email.NativeMailProtocols{SMTP: []uint16{2025}, POP3: []uint16{2110}, IMAP: []uint16{2143}}, Content: content, MaxBodySize: 65536}
}

func TestTapNativeEmailGlobalOriginalFIFO(t *testing.T) {
	for _, firstProtocol := range []string{"smtp", "pop3", "imap"} {
		for _, laterProtocol := range []string{"smtp", "pop3", "imap"} {
			if firstProtocol == laterProtocol {
				continue
			}
			for _, outcome := range []string{"selected", "nonmatch", "incomplete"} {
				t.Run(firstProtocol+" before "+laterProtocol+"/"+outcome, func(t *testing.T) {
					tapNativeTLSSettings(t, "allow")
					ports := map[string]uint16{"smtp": 2025, "pop3": 2110, "imap": 2143}
					subject := "selected first"
					if outcome == "nonmatch" {
						subject = "rejected first"
					}
					first, firstSelected := tapEmailExchange(t, firstProtocol, ports[firstProtocol], subject)
					later, laterSelected := tapEmailExchange(t, laterProtocol, ports[laterProtocol], "selected later")
					pause := 6
					if firstProtocol != "smtp" {
						pause = 7
					}
					originals := tapEmailInterleave(first, later, pause, outcome == "incomplete")
					var expected []int
					if outcome == "selected" {
						for _, index := range firstSelected {
							if index >= pause {
								index += len(later)
							}
							expected = append(expected, index)
						}
					}
					for _, index := range laterSelected {
						expected = append(expected, pause+index)
					}
					sort.Ints(expected)
					dir := t.TempDir()
					input, output := filepath.Join(dir, "input.pcap"), filepath.Join(dir, "output.pcap")
					tapEmailWriteInput(t, input, originals)
					config := processor.Config{ProcessorID: "mail-order", ListenAddr: "127.0.0.1:0", FilterFile: filepath.Join(dir, "managed", "filters.yaml"), WriteFile: output, GracefulShutdownTimeout: time.Second}
					runtime := tapEmailTestRuntime(t, config, input, 1)
					var cores []*email.EmailPacketProcessor
					runtime.capturePass = tapEmailObservedPass(runtime, tapEmailAllConfig(email.ContentFilterConfig{SubjectPatterns: []string{"selected*"}}), func(capture.PacketInfo) {}, &cores, nil)
					ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
					defer cancel()
					require.NoError(t, runtime.runWithContext(ctx, "mail FIFO fixture", config))
					require.NoError(t, ctx.Err())
					assertTapEmailOutput(t, output, originals, expected, 1)
					assertTapEmailCustodyReleased(t, runtime, cores)
				})
			}
		}
	}
}

func TestTapNativeEmailMalformedOriginalsKeepIndependentAuthority(t *testing.T) {
	for _, mode := range []string{"current IP", "withdrawn IP", "mandatory local subject"} {
		t.Run(mode, func(t *testing.T) {
			tapNativeTLSSettings(t, "deny")
			first, selected := tapEmailExchange(t, "smtp", 2025, "selected first")
			malformed := tapEmailOriginals(t, 2143, 42000, []tapEmailTestPart{{syn: true}, {server: true, syn: true}, {server: true, text: "* OK ready\r\n"}, {text: "a1 FETCH 1 BODY[]\r\n"}, {server: true, text: "* 1 FETCH (BODY[] {18446744073709551616}\r\n"}})
			const pause = 6
			originals := tapEmailInterleave(first, malformed, pause, false)
			dir := t.TempDir()
			input, output := filepath.Join(dir, "input.pcap"), filepath.Join(dir, "output.pcap")
			tapEmailWriteInput(t, input, originals)
			config := processor.Config{ProcessorID: "mail-failure", ListenAddr: "127.0.0.1:0", FilterFile: filepath.Join(dir, "managed", "filters.yaml"), WriteFile: output, GracefulShutdownTimeout: time.Second}
			rule := &management.Filter{Id: "subject", Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: "selected*", Enabled: true}
			ip := &management.Filter{Id: "ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.1", Enabled: true}
			require.NoError(t, os.Mkdir(filepath.Dir(config.FilterFile), 0700))
			require.NoError(t, filtering.WriteFile(config.FilterFile, map[string]*management.Filter{"subject": rule}))
			runtime := tapEmailTestRuntime(t, config, input, 1)
			content := email.ContentFilterConfig{}
			if mode == "mandatory local subject" {
				content.SubjectPatterns = []string{"selected*"}
			}
			var cores []*email.EmailPacketProcessor
			var transitionErr error
			runtime.capturePass = tapEmailObservedPass(runtime, tapEmailAllConfig(content), func(info capture.PacketInfo) {
				if info.SourceSequence == pause-1 {
					transitionErr = runtime.appFilter.UpdateFiltersChecked([]*management.Filter{rule, ip})
				}
				if mode == "withdrawn IP" && info.SourceSequence == uint64(pause+len(malformed)-1) {
					transitionErr = runtime.appFilter.UpdateFiltersChecked([]*management.Filter{rule})
				}
			}, &cores, nil)
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			require.NoError(t, runtime.runWithContext(ctx, "malformed mail fixture", config))
			require.NoError(t, ctx.Err())
			require.NoError(t, transitionErr)
			require.Len(t, cores, 1)
			require.EqualValues(t, 1, cores[0].GetBufferStats().AbortedSessions, "the malformed native parser must actually fail")
			var expected []int
			if mode == "current IP" {
				expected = []int{3, 4, 5}
				for i := pause; i < len(originals); i++ {
					expected = append(expected, i)
				}
			} else {
				for _, index := range selected {
					if index >= pause {
						index += len(malformed)
					}
					expected = append(expected, index)
				}
			}
			assertTapEmailOutput(t, output, originals, expected, 1)
			assertTapEmailCustodyReleased(t, runtime, cores)
		})
	}
}
