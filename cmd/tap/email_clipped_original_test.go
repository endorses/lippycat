//go:build tap || all

package tap

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/bpfutil"
	"github.com/endorses/lippycat/internal/pkg/email"
	"github.com/endorses/lippycat/internal/pkg/filtering"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func TestTapEmailRetainsClippedOriginalOnlyUnderIndependentIPSelection(t *testing.T) {
	const child = "tap-email-clipped-original-child"
	if i := slices.Index(os.Args, "--"); i >= 0 && i+1 < len(os.Args) && os.Args[i+1] == child {
		TapCmd.SetArgs(os.Args[i+2:])
		require.NoError(t, TapCmd.Execute())
		return
	}
	dir := t.TempDir()
	input := filepath.Join(dir, "input.pcap")
	records := tapEmailOriginals(t, 2025, 40000, []tapEmailTestPart{{syn: true}, {text: "Subject: selected clipped content\r\n"}})
	frames := make([][]byte, len(records))
	captures := make([]gopacket.CaptureInfo, len(records))
	file, err := os.Create(input)
	require.NoError(t, err)
	writer := pcapgo.NewWriterNanos(file)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
	bpf := email.NewFilterBuilder().Build(email.FilterConfig{Ports: []uint16{2025}})
	predicate, err := (bpfutil.Predicate{All: []string{bpf}}).CompileOffline(layers.LinkTypeEthernet, 65535)
	require.NoError(t, err)
	for i, record := range records {
		frames[i], captures[i] = record.Packet.Data(), record.Packet.Metadata().CaptureInfo
		if i == 1 {
			frames[i] = frames[i][:len(frames[i])-6]
			captures[i].CaptureLength = len(frames[i])
			view := packetview.Decode(frames[i], layers.LinkTypeEthernet)
			require.Equal(t, packetview.Opaque, view.Status)
			require.NotNil(t, view.Packet.NetworkLayer())
			require.Nil(t, view.Packet.TransportLayer())
		}
		require.True(t, predicate.Matches(captures[i], frames[i]))
		require.NoError(t, writer.WritePacket(captures[i], frames[i]))
	}
	require.NoError(t, file.Close())

	for _, test := range []struct {
		name        string
		filterType  management.FilterType
		pattern     string
		local       []string
		wantPackets int
	}{
		{"independent IP", management.FilterType_FILTER_IP_ADDRESS, "192.0.2.1", nil, len(frames)},
		{"managed subject", management.FilterType_FILTER_EMAIL_SUBJECT, "selected*", nil, 0},
		{"mandatory local subject", management.FilterType_FILTER_IP_ADDRESS, "192.0.2.1", []string{"--subject=selected*"}, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			output, filterPath := filepath.Join(dir, "output.pcap"), filepath.Join(dir, "filters", "managed.yaml")
			require.NoError(t, os.Mkdir(filepath.Dir(filterPath), 0700))
			require.NoError(t, filtering.WriteFile(filterPath, map[string]*management.Filter{
				"selected": {Id: "selected", Type: test.filterType, Pattern: test.pattern, Enabled: true, Revision: 1},
			}))
			ctx, stop := context.WithTimeout(t.Context(), 15*time.Second)
			defer stop()
			args := []string{"-test.run=^TestTapEmailRetainsClippedOriginalOnlyUnderIndependentIPSelection$", "--", child, "email",
				"--read-file=" + input, "--write-file=" + output, "--auto-rotate-pcap=false", "--protocol=smtp", "--smtp-port=2025",
				"--log-dir=" + dir, "--log-streams=conn", "--filter-file=" + filterPath, "--no-filter-policy=deny", "--listen=127.0.0.1:0", "--insecure"}
			cmd := exec.CommandContext(ctx, os.Args[0], append(args, test.local...)...)
			cmd.Dir = dir
			cmd.Env = append(cmd.Environ(), "LIPPYCAT_PRODUCTION=false")
			log, err := cmd.CombinedOutput()
			require.NoError(t, err, "%s", log)
			file, err := os.Open(output)
			if test.wantPackets == 0 && errors.Is(err, os.ErrNotExist) {
				return
			}
			require.NoError(t, err)
			defer func() { require.NoError(t, file.Close()) }()
			reader, err := pcapgo.NewReader(file)
			if test.wantPackets == 0 && errors.Is(err, io.EOF) {
				size, statErr := file.Stat()
				require.NoError(t, statErr)
				require.Zero(t, size.Size())
				return
			}
			require.NoError(t, err)
			require.Equal(t, layers.LinkTypeEthernet, reader.LinkType())
			for i := range test.wantPackets {
				frame, ci, err := reader.ReadPacketData()
				require.NoError(t, err)
				require.Equal(t, frames[i], frame)
				require.True(t, captures[i].Timestamp.Equal(ci.Timestamp))
				require.Equal(t, captures[i].CaptureLength, ci.CaptureLength)
				require.Equal(t, captures[i].Length, ci.Length)
			}
			_, _, err = reader.ReadPacketData()
			require.ErrorIs(t, err, io.EOF)
		})
	}
}
