//go:build linux && (tap || all)

package tap

import (
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/processor/filtering"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

type tapLiveVeth struct {
	receiver, sender netlink.Link
	fd               int
}

// Run with LIPPYCAT_TEST_KERNEL_VETH=1 and go test -exec 'unshare -n' in
// a disposable privileged container. The managed store needs normal UID mappings.
func newTapLiveVeth(t *testing.T) tapLiveVeth {
	t.Helper()
	if os.Getenv("LIPPYCAT_TEST_KERNEL_VETH") != "1" {
		t.Skip("requires opt-in isolated network namespace")
	}
	interfaces, err := net.Interfaces()
	require.NoError(t, err)
	for _, iface := range interfaces {
		require.Contains(t, []string{"lo", "tunl0"}, iface.Name, "run in a fresh network namespace")
		require.Zero(t, iface.Flags&net.FlagUp)
	}
	loopback, err := netlink.LinkByName("lo")
	require.NoError(t, err)
	require.NoError(t, netlink.LinkSetUp(loopback))
	t.Cleanup(func() { require.NoError(t, netlink.LinkSetDown(loopback)) })
	attrs := netlink.NewLinkAttrs()
	attrs.Name = "lc-tap-rx"
	rx := &netlink.Veth{LinkAttrs: attrs, PeerName: "lc-tap-tx"}
	require.NoError(t, netlink.LinkAdd(rx))
	t.Cleanup(func() { require.NoError(t, netlink.LinkDel(rx)) })
	receiver, err := netlink.LinkByName(attrs.Name)
	require.NoError(t, err)
	tx, err := netlink.LinkByName(rx.PeerName)
	require.NoError(t, err)
	require.NoError(t, netlink.LinkSetUp(receiver))
	require.NoError(t, netlink.LinkSetUp(tx))

	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, 0)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, unix.Close(fd)) })
	return tapLiveVeth{receiver: receiver, sender: tx, fd: fd}
}

func (v tapLiveVeth) send(t *testing.T, frame []byte) {
	t.Helper()
	copy(frame, v.receiver.Attrs().HardwareAddr)
	copy(frame[6:], v.sender.Attrs().HardwareAddr)
	require.NoError(t, unix.Sendto(v.fd, frame, 0, &unix.SockaddrLinklayer{Ifindex: v.sender.Attrs().Index}))
}

func TestTapVoIPLivePCAPWritesSelectedPhysicalFragments(t *testing.T) {
	veth := newTapLiveVeth(t)
	for name, ipv6 := range map[string]bool{"IPv4": false, "IPv6": true} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			out := filepath.Join(dir, "selected.pcap")
			callDir := filepath.Join(dir, "calls")
			stop := startTapVoIPLive(t, dir, veth.receiver.Attrs().Name, out, callDir)
			accepted := eventfixture.SIPFragmentFrames(t, ipv6, 42, "selected")
			rejected := eventfixture.SIPFragmentFrames(t, ipv6, 43, "excluded")
			start := time.Now()
			// Complete the rejected message before the selected one. The
			// repeated tail appends no datagram content and needs no output.
			for _, frame := range [][]byte{accepted[1], rejected[0], accepted[1], rejected[1], accepted[0]} {
				veth.send(t, frame)
			}
			require.Eventually(t, func() bool {
				stat, err := os.Stat(out)
				return err == nil && stat.Size() >= int64(24+2*16+len(accepted[0])+len(accepted[1]))
			}, 5*time.Second, 20*time.Millisecond, "tap did not write the selected fragments")
			stop()

			result, err := os.Open(out)
			require.NoError(t, err)
			defer func() { require.NoError(t, result.Close()) }()
			reader, err := pcapgo.NewReader(result)
			require.NoError(t, err)
			require.Equal(t, layers.LinkTypeEthernet, reader.LinkType())
			var expected []fragmentCaptureRecord
			for _, want := range [][]byte{accepted[1], accepted[0]} {
				frame, info, err := reader.ReadPacketData()
				require.NoError(t, err)
				require.Equal(t, want, frame)
				require.Equal(t, len(want), info.CaptureLength)
				require.Equal(t, len(want), info.Length)
				require.False(t, info.Timestamp.Before(start.Truncate(time.Microsecond)))
				require.False(t, info.Timestamp.After(time.Now()))
				expected = append(expected, fragmentCaptureRecord{frame: want, info: info})
			}
			require.False(t, expected[1].info.Timestamp.Before(expected[0].info.Timestamp))
			_, _, err = reader.ReadPacketData()
			require.ErrorIs(t, err, io.EOF)
			checkTapFragmentPCAP(t, tapFragmentPCAPIn(t, callDir), expected)
		})
	}
}

func TestTapVoIPLivePCAPWritesWholeSelectedTCPSIPRecords(t *testing.T) {
	veth := newTapLiveVeth(t)
	dir := t.TempDir()
	output, calls := filepath.Join(dir, "selected.pcap"), filepath.Join(dir, "calls")
	stop := startTapVoIPLive(t, dir, veth.receiver.Attrs().Name, output, calls, "--sip-port=5060", "--sip-user=selected")

	const callID = "live-original-tcp"
	initial := tapLocalSIPMessage("selected", callID, "INVITE", "")
	inherited := bytes.Replace(tapLocalSIPMessage("unknown", callID, "UPDATE", ""), []byte("CSeq: 1 UPDATE"), []byte("CSeq: 2 UPDATE"), 1)
	selected := bytes.Replace(tapLocalSIPMessage("selected", callID, "UPDATE", ""), []byte("CSeq: 1 UPDATE"), []byte("CSeq: 3 UPDATE"), 1)
	excluded := tapLocalSIPMessage("excluded", "excluded-neighbor", "INVITE", "")
	coalesced := append(bytes.Clone(selected), excluded...)
	cut := len(initial) / 2
	seq := uint32(100)
	var sent [][]byte
	start := time.Now().Truncate(time.Microsecond)
	for _, payload := range [][]byte{initial[:cut], initial[cut:], inherited, coalesced} {
		packet := tapLocalSIPTCP(t, seq, payload, time.Time{})
		frame := append([]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x08, 0x00}, packet.Packet.Data()...)
		seq += uint32(len(payload))
		veth.send(t, frame)
		sent = append(sent, frame)
	}
	// Do not stop while the admitted live traffic is still queued. The
	// lower bound excludes the synthetic packets' Ethernet, IP and TCP headers.
	minimum := int64(24 + 4*16 + len(sent[0]) + len(sent[1]) + len(inherited) + len(selected))
	require.Eventually(t, func() bool {
		stat, err := os.Stat(output)
		return err == nil && stat.Size() >= minimum
	}, 5*time.Second, 20*time.Millisecond, "tap did not write the whole-message records and two synthesized SIP packets")
	stop()

	out := tapLocalSIPReadOutput(t, output)
	require.Equal(t, 4, len(out), "two whole contributors and two synthesized SIP packets")
	expected := make([]fragmentCaptureRecord, len(out))
	for i, frame := range out {
		require.Equal(t, layers.LinkTypeEthernet, frame.link)
		require.GreaterOrEqual(t, frame.ci.Timestamp.UnixNano(), start.UnixNano())
		require.LessOrEqual(t, frame.ci.Timestamp.UnixNano(), time.Now().UnixNano())
		if i != 0 {
			require.False(t, frame.ci.Timestamp.Before(out[i-1].ci.Timestamp))
		}
		expected[i] = fragmentCaptureRecord{frame: frame.data, info: frame.ci}
	}
	for i, want := range sent[:2] {
		require.Equal(t, want, out[i].data, "physical TCP record %d", i)
		require.Equal(t, len(want), out[i].ci.CaptureLength)
		require.Equal(t, len(want), out[i].ci.Length)
	}
	checkTapLocalSIPSynthetic(t, out[2:3], inherited, out[2].ci.Timestamp, layers.LinkTypeEthernet)
	require.NotEqual(t, sent[2], out[2].data, "inherited admission must keep the reconstructed SIP view")
	checkTapLocalSIPSynthetic(t, out[3:], selected, out[3].ci.Timestamp, layers.LinkTypeEthernet)
	require.False(t, bytes.Contains(out[3].data, []byte("excluded-neighbor")))
	checkTapFragmentPCAP(t, tapFragmentPCAPIn(t, calls), expected)
}

func TestTapVoIPLivePCAPPreservesFragmentedTCPContributors(t *testing.T) {
	veth := newTapLiveVeth(t)
	for _, tc := range []struct {
		name            string
		ipv6, coalesced bool
	}{
		{name: "IPv4 whole segments"}, {name: "IPv6 whole segments", ipv6: true},
		{name: "IPv4 coalesced neighbor", coalesced: true}, {name: "IPv6 coalesced neighbor", ipv6: true, coalesced: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("LIPPYCAT_TAP_PACKET_DEDUP_ENABLED", "true")
			dir := t.TempDir()
			output, calls := filepath.Join(dir, "selected.pcap"), filepath.Join(dir, "calls")
			stop := startTapVoIPLive(t, dir, veth.receiver.Attrs().Name, output, calls, "--sip-port=5060", "--sip-user=selected",
				"--log-dir="+dir, "--log-streams=conn", "--log-format=json")
			const callID = "live-fragmented-tcp"
			const sequence = 100
			initial := tapLocalSIPMessage("selected", callID, "INVITE", "")
			firstCut, lastCut := len(initial)/3, 2*len(initial)/3
			first := eventfixture.TCPFragmentFrames(t, tc.ipv6, 42, sequence, initial[:firstCut])
			middle := eventfixture.TCPFragmentFixtureWholeFrame(t, tc.ipv6, 43, sequence+uint32(firstCut), initial[firstCut:lastCut])
			last := eventfixture.TCPFragmentFrames(t, tc.ipv6, 44, sequence+uint32(lastCut), initial[lastCut:])
			selected := bytes.Replace(tapLocalSIPMessage("selected", callID, "UPDATE", ""), []byte("CSeq: 1 UPDATE"), []byte("CSeq: 2 UPDATE"), 1)
			excluded := tapLocalSIPMessage("excluded", "excluded-neighbor", "INVITE", "")
			originals := [][]byte{first[1], last[1], first[0], middle, last[0]}
			minimum := int64(24)
			wantRecords := len(originals)
			start := time.Now().Truncate(time.Microsecond)
			for _, frame := range originals {
				veth.send(t, frame)
				minimum += int64(16 + len(frame))
			}
			if tc.coalesced {
				coalesced := eventfixture.TCPFragmentFrames(t, tc.ipv6, 45, sequence+uint32(len(initial)), append(bytes.Clone(selected), excluded...))
				veth.send(t, coalesced[1])
				veth.send(t, coalesced[0])
				minimum += int64(16 + len(selected))
				wantRecords++
			}
			require.Eventually(t, func() bool {
				stat, err := os.Stat(output)
				return err == nil && stat.Size() >= minimum
			}, 5*time.Second, 20*time.Millisecond, "tap did not write the selected output")
			stop()

			out := tapLocalSIPReadOutput(t, output)
			require.Len(t, out, wantRecords)
			expected := make([]fragmentCaptureRecord, len(out))
			for i, frame := range out {
				require.Equal(t, layers.LinkTypeEthernet, frame.link)
				require.False(t, frame.ci.Timestamp.Before(start))
				require.False(t, frame.ci.Timestamp.After(time.Now()))
				if i > 0 {
					require.False(t, frame.ci.Timestamp.Before(out[i-1].ci.Timestamp))
				}
				expected[i] = fragmentCaptureRecord{frame: frame.data, info: frame.ci}
			}
			for i, frame := range originals {
				require.Equal(t, frame, out[i].data, "physical TCP contributor %d", i)
				require.Equal(t, len(frame), out[i].ci.CaptureLength)
				require.Equal(t, len(frame), out[i].ci.Length)
			}
			if tc.coalesced {
				fallback := out[len(originals):]
				checkTapLocalSIPSynthetic(t, fallback, selected, fallback[0].ci.Timestamp, layers.LinkTypeEthernet)
			} else {
				checkTapTCPOriginalConnection(t, filepath.Join(dir, "conn.log"), out[0].ci.Timestamp, out[len(originals)-1].ci.Timestamp,
					len(originals), tapFragmentedSIPConnectionIPBytes(tc.ipv6, len(initial)), len(initial), 2*time.Microsecond)
			}
			checkTapFragmentPCAP(t, tapFragmentPCAPIn(t, calls), expected)
		})
	}
}

func startTapVoIPLive(t *testing.T, dir, device, out, callDir string, extra ...string) func() {
	t.Helper()
	stop, _ := startTapVoIPLiveWithStatus(t, dir, device, out, callDir, extra...)
	return stop
}

func startTapVoIPLiveWithStatus(t *testing.T, dir, device, out, callDir string, extra ...string) (func(), management.ManagementServiceClient) {
	t.Helper()
	path := filepath.Join(dir, "filters", "managed.yaml")
	store := filtering.NewYAMLPersistence()
	require.NoError(t, store.Save(path, map[string]*management.Filter{
		"selected": {Id: "selected", Type: management.FilterType_FILTER_SIP_USER, Enabled: true, Pattern: "selected", Revision: 1},
	}))
	require.NoError(t, store.Close())
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	address := listener.Addr().String()
	require.NoError(t, listener.Close())
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestTapVoIPNegotiatedMediaFileReplay$", "--", tapVoIPReplayChild,
		"voip", "--interface="+device, "--filter=ip or ip6", "--write-file="+out, "--per-call-pcap-dir="+callDir,
		"--filter-file="+path, "--no-filter-policy=deny", "--listen="+address, "--insecure")
	cmd.Args = append(cmd.Args, extra...)
	cmd.Dir = dir
	cmd.Env = append(cmd.Environ(), "LIPPYCAT_PRODUCTION=false")
	logPath := filepath.Join(dir, "tap.log")
	log, err := os.Create(logPath)
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, log.Close())
		if t.Failed() {
			contents, err := os.ReadFile(logPath)
			require.NoError(t, err)
			t.Logf("tap output:\n%s", contents)
		}
	})
	cmd.Stdout, cmd.Stderr = log, log
	require.NoError(t, cmd.Start())
	stopped := false
	stop := func() {
		if !stopped {
			stopped = true
			signalErr := cmd.Process.Signal(syscall.SIGTERM)
			waitErr := cmd.Wait()
			require.NoError(t, signalErr)
			require.NoError(t, waitErr)
		}
	}
	t.Cleanup(stop)
	conn, err := grpc.NewClient(address, grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, conn.Close()) })
	client := management.NewManagementServiceClient(conn)
	require.Eventually(t, func() bool {
		query, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
		defer cancel()
		status, err := client.GetHunterStatus(query, &management.StatusRequest{})
		return err == nil && len(status.GetHunters()) == 1 && status.GetHunters()[0].GetStatus() == management.HunterStatus_STATUS_HEALTHY
	}, 8*time.Second, 20*time.Millisecond, "live tap did not start")
	return stop, client
}
