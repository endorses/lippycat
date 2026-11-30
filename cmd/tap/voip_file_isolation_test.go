//go:build tap || all

package tap

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/processor/filtering"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func tapFileIsolationFrames(t *testing.T) []capture.PacketInfo {
	t.Helper()
	body := "v=0\r\nc=IN IP4 192.0.2.1\r\nm=audio 10000 RTP/AVP 0\r\n"
	sip := []byte(fmt.Sprintf("INVITE sip:b@example.test SIP/2.0\r\nVia: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK-file\r\nFrom: <sip:alice@example.test>;tag=a\r\nTo: <sip:b@example.test>\r\nCall-ID: file-call\r\nCSeq: 1 INVITE\r\nContent-Type: application/sdp\r\nContent-Length: %d\r\n\r\n%s", len(body), body))
	rtp := []byte{0x80, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1}
	orphan := append([]byte(nil), rtp...)
	orphan[3] = 2 // Distinct bytes prevent duplicate suppression from hiding attribution leakage.
	frames := []capture.PacketInfo{tapAdmissionPacket(t, "same-name", sip, false), tapAdmissionPacket(t, "same-name", rtp, true), tapAdmissionPacket(t, "same-name", orphan, true)}
	for i := range frames {
		frames[i].Packet.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: time.Unix(100+int64(i), 0), CaptureLength: len(frames[i].Packet.Data()), Length: len(frames[i].Packet.Data())}
	}
	return frames
}

func tapFileIsolationPCAP(t *testing.T, frames []capture.PacketInfo) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "input.pcap")
	file, err := os.Create(path)
	require.NoError(t, err)
	writer := pcapgo.NewWriterNanos(file)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeRaw))
	for _, frame := range frames {
		require.NoError(t, writer.WritePacket(frame.Packet.Metadata().CaptureInfo, frame.Packet.Data()))
	}
	require.NoError(t, file.Close())
	return path
}

func tapFileIsolationNG(t *testing.T, frames []capture.PacketInfo, sections bool) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "input.pcapng")
	file, err := os.Create(path)
	require.NoError(t, err)
	iface := pcapgo.NgInterface{Name: "same-name", LinkType: layers.LinkTypeRaw, SnapLength: 65535}
	writer, err := pcapgo.NewNgWriterInterface(file, iface, pcapgo.DefaultNgWriterOptions)
	require.NoError(t, err)
	for _, frame := range frames[:2] {
		require.NoError(t, writer.WritePacket(frame.Packet.Metadata().CaptureInfo, frame.Packet.Data()))
	}
	if sections {
		require.NoError(t, writer.Flush())
		writer, err = pcapgo.NewNgWriterInterface(file, iface, pcapgo.DefaultNgWriterOptions)
		require.NoError(t, err)
	} else {
		id, err := writer.AddInterface(iface)
		require.NoError(t, err)
		require.Equal(t, 1, id)
	}
	ci := frames[2].Packet.Metadata().CaptureInfo
	if !sections {
		ci.InterfaceIndex = 1
	}
	require.NoError(t, writer.WritePacket(ci, frames[2].Packet.Data()))
	require.NoError(t, writer.Flush())
	require.NoError(t, file.Close())
	return path
}

// Exercise the command's real runtime factory and source admission; the orphan
// media record must be refused before it can inherit a different file's SIP hit.
func TestTapVoIPCommandIsolatesNativeFileMediaBeforeSelection(t *testing.T) {
	for _, mode := range []string{"files", "interfaces", "sections", "duplicate arguments", "duplicate arguments repeated", "split TCP files", "complete TCP files"} {
		t.Run(mode, func(t *testing.T) {
			defaults := viper.AllSettings()
			if tapDefaults, ok := defaults["tap"].(map[string]any); ok {
				delete(tapDefaults, "offline")
				delete(tapDefaults, "interfaces")
				delete(tapDefaults, "promiscuous")
				delete(tapDefaults, "pcap_buffer_size")
				if captureDefaults, ok := tapDefaults["capture"].(map[string]any); ok {
					delete(captureDefaults, "snaplen")
				}
			}
			delete(defaults, "promiscuous")
			delete(defaults, "pcap_buffer_size")
			_, flags := tapOfflineFixture(t)
			for key, value := range defaults {
				viper.SetDefault(key, value)
			}
			flags.String("filter-file", "", "test filter snapshot")
			flags.AddFlagSet(TapCmd.PersistentFlags())
			t.Setenv("LIPPYCAT_PRODUCTION", "false")
			previousListen := listenAddr
			listenAddr = "127.0.0.1:0"
			t.Cleanup(func() { listenAddr = previousListen })
			frames := tapFileIsolationFrames(t)
			want := 2
			var paths []string
			switch mode {
			case "files":
				paths = []string{tapFileIsolationPCAP(t, frames[:2]), tapFileIsolationPCAP(t, frames[2:])}
			case "interfaces", "sections":
				paths = []string{tapFileIsolationNG(t, frames, mode == "sections")}
			case "duplicate arguments", "duplicate arguments repeated":
				path := tapFileIsolationPCAP(t, frames[:2])
				paths, want = []string{path, path}, 4
				if mode == "duplicate arguments repeated" {
					viper.Set("tap.offline.repeat_count", 2)
					want = 8
				}
			case "split TCP files", "complete TCP files":
				message := frames[0].Packet.TransportLayer().LayerPayload()
				first, second := message, message
				secondSequence := uint32(100)
				if mode == "split TCP files" {
					cut := len(message) / 2
					first, second = message[:cut], message[cut:]
					secondSequence += uint32(cut)
					want = 0
				}
				left := tapTCPPacket(t, "same-name", 100, first, time.Unix(100, 0))
				right := tapTCPPacket(t, "same-name", secondSequence, second, time.Unix(101, 0))
				for _, frame := range []capture.PacketInfo{left, right} {
					frame.Packet.Metadata().CaptureLength = len(frame.Packet.Data())
					frame.Packet.Metadata().Length = len(frame.Packet.Data())
				}
				paths = []string{tapFileIsolationPCAP(t, []capture.PacketInfo{left}), tapFileIsolationPCAP(t, []capture.PacketInfo{right})}
			}
			for _, path := range paths {
				require.NoError(t, flags.Set("read-file", path))
			}
			filterPath := filepath.Join(t.TempDir(), "managed", "filters.yaml")
			store := filtering.NewYAMLPersistence()
			require.NoError(t, store.Save(filterPath, map[string]*management.Filter{"alice": {Id: "alice", Type: management.FilterType_FILTER_SIP_USER, Pattern: "alice", Enabled: true, Revision: 1}}))
			require.NoError(t, store.Close())
			require.NoError(t, flags.Set("filter-file", filterPath))
			output := filepath.Join(t.TempDir(), "selected.pcap")
			viper.Set("tap.insecure", true)
			viper.Set("tap.listen_addr", "127.0.0.1:0")
			viper.Set("tap.filter_file", filterPath)
			viper.Set("tap.no_filter_policy", "deny")
			viper.Set("tap.write_file", output)
			viper.Set("tap.per_call_pcap.enabled", false)
			require.NoError(t, runVoIPTap(voipTapCmd, nil))
			file, err := os.Open(output)
			require.NoError(t, err)
			defer func() { require.NoError(t, file.Close()) }()
			reader, err := pcapgo.NewReader(file)
			if err == io.EOF {
				// The unified writer publishes its header with the first packet.
				// Two incomplete streams therefore leave an empty output file.
				require.Zero(t, want)
				return
			}
			require.NoError(t, err)
			if mode == "complete TCP files" {
				require.Equal(t, layers.LinkTypeEthernet, reader.LinkType(), "multiple raw IP inputs retain synthesized TCP framing")
			}
			count := 0
			for {
				_, _, err := reader.ReadPacketData()
				if err == io.EOF {
					break
				}
				require.NoError(t, err)
				count++
			}
			require.Equal(t, want, count, "only same-file SIP-selected media may reach output")
		})
	}
}
