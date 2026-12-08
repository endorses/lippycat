//go:build linux && (tap || all)

package tap

import (
	"bytes"
	"context"
	"io/fs"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket/pcap"
	"github.com/stretchr/testify/require"
)

func TestTapVoIPLiveUDPFragmentConnections(t *testing.T) {
	veth := newTapLiveVeth(t)
	device := veth.receiver.Attrs().Name
	for _, pcapOutput := range []bool{false, true} {
		for _, ipv6 := range []bool{false, true} {
			mode := "conn-only"
			if pcapOutput {
				mode = "conn-and-pcap"
			}
			family := "IPv4"
			if ipv6 {
				family = "IPv6"
			}
			t.Run(mode+"/"+family, func(t *testing.T) {
				dir := t.TempDir()
				out, calls := "", ""
				if pcapOutput {
					out, calls = filepath.Join(dir, "selected.pcap"), filepath.Join(dir, "calls")
				}
				args := []string{"--sip-port=5060", "--sip-user=selected", "--log-dir=" + dir, "--log-streams=conn", "--log-format=json"}
				if !pcapOutput {
					args = append(args, "--per-call-pcap=false")
				}
				stop, client := startTapVoIPLiveWithStatus(t, dir, device, out, calls, args...)
				witness, err := pcap.OpenLive(device, 65535, false, 100*time.Millisecond)
				require.NoError(t, err)
				defer witness.Close()
				accepted := eventfixture.SIPFragmentFrames(t, ipv6, 42, "selected")
				rejected := eventfixture.SIPFragmentFrames(t, ipv6, 43, "excluded")
				for _, frame := range [][]byte{rejected[1], rejected[0], accepted[1], accepted[0]} {
					veth.send(t, frame)
				}
				var originals []fragmentCaptureRecord
				require.Eventually(t, func() bool {
					data, ci, err := witness.ReadPacketData()
					if err == nil && (bytes.Equal(data, accepted[1]) || bytes.Equal(data, accepted[0])) {
						originals = append(originals, fragmentCaptureRecord{frame: data, info: ci})
					}
					return len(originals) == 2
				}, 5*time.Second, time.Millisecond)
				require.Eventually(t, func() bool {
					ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
					defer cancel()
					status, err := client.GetHunterStatus(ctx, &management.StatusRequest{})
					return err == nil && len(status.GetHunters()) == 1 && status.Hunters[0].GetStats().GetPacketsForwarded() >= 1
				}, 5*time.Second, 20*time.Millisecond)
				if pcapOutput {
					// The source reports forwarding when it queues a batch. Both
					// physical records must reach the consumer before shutdown.
					const fileHeaderBytes, packetHeaderBytes = 24, 16
					wantSize := int64(fileHeaderBytes + 2*packetHeaderBytes + len(accepted[0]) + len(accepted[1]))
					require.Eventually(t, func() bool {
						var written bool
						err := filepath.WalkDir(calls, func(path string, entry fs.DirEntry, err error) error {
							if err != nil || entry.IsDir() || filepath.Ext(path) != ".pcap" {
								return err
							}
							info, err := entry.Info()
							written = written || err == nil && info.Size() >= wantSize
							return err
						})
						return err == nil && written
					}, 5*time.Second, 20*time.Millisecond, "processor did not write the selected fragment originals")
				}
				stop()
				message := eventfixture.DialogMessage("selected", "selected-fragmented", "INVITE sip:peer@example.invalid SIP/2.0", "", "z9hG4bK-selected", "1 INVITE", "", eventfixture.AudioSDP("192.0.2.1", 10000))
				checkTapOriginalConnection(t, filepath.Join(dir, "conn.log"), "udp", originals[0].info.Timestamp, originals[1].info.Timestamp, 2, uint64(len(accepted[0])+len(accepted[1])-28), len(message), 2*time.Microsecond)
				if pcapOutput {
					frames := tapLocalSIPReadOutput(t, out)
					require.Len(t, frames, len(originals))
					for i, frame := range frames {
						require.Equal(t, originals[i].frame, frame.data)
						require.WithinDuration(t, originals[i].info.Timestamp, frame.ci.Timestamp, 2*time.Microsecond)
						originals[i].info = frame.ci
					}
					checkTapFragmentPCAP(t, tapFragmentPCAPIn(t, calls), originals)
				}
			})
		}
	}
}
