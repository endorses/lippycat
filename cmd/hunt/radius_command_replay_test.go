//go:build all

package hunt

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/cmd/tap"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/processor/filtering"
	"github.com/endorses/lippycat/internal/pkg/radius"
	"github.com/endorses/lippycat/internal/pkg/testutil/radiusfixture"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestHuntRADIUSReplayAtProcessor(t *testing.T) {
	const tapChild = "radius-replay-tap"
	if i := slices.Index(os.Args, "--"); i >= 0 && i+1 < len(os.Args) && os.Args[i+1] == tapChild {
		tap.TapCmd.SetArgs(os.Args[i+2:])
		require.NoError(t, tap.TapCmd.Execute())
		return
	}
	const hunterID = "radius-file-hunter"
	dir := t.TempDir()
	input := filepath.Join(dir, "radius.pcap")
	output := filepath.Join(dir, "received.pcap")
	selected := writeSelectedRADIUSReplay(t, input)
	cert, key := voipReplayCertificate(t, dir, hunterID)
	filter := &management.Filter{Id: "radius-user", Type: management.FilterType_FILTER_RADIUS_USERNAME, Pattern: "alice@example.test", Enabled: true, Revision: 1}
	receiver := newVoIPReplayReceiver(t, dir, output, cert, key, filter)
	batches := observeVoIPReplay(t, receiver)

	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestHuntVoIPRuntimeRepeatedFileBestEffortMTLS$", "--", voipReplayChild, "radius",
		"--id="+hunterID, "--processor="+receiver.ListenAddr(), "--read-file="+input, "--no-filter-policy=deny",
		"--radius-operator-scope=operator-a", "--radius-profile-revision=v1",
		"--tls-ca="+cert, "--tls-cert="+cert, "--tls-key="+key)
	cmd.Dir = dir
	cmd.Env = append(cmd.Environ(), "LIPPYCAT_PRODUCTION=true")
	log, err := cmd.CombinedOutput()
	require.NoError(t, err, "%s", log)
	require.EqualValues(t, len(selected), receiver.GetStats().PacketWorkCounters.GetProcessedPacketProducts())

	var observations []*data.RADIUSObservation
	for len(observations) < len(selected) {
		select {
		case batch := <-batches:
			require.Equal(t, hunterID, batch.GetHunterId())
			for _, packet := range batch.GetPackets() {
				require.Less(t, len(observations), len(selected))
				want := selected[len(observations)]
				info, err := packetwire.PacketOutputCaptureInfo(packet)
				require.NoError(t, err)
				require.Equal(t, want.data, packet.GetData())
				require.Equal(t, want.info.Timestamp.UnixNano(), info.Timestamp.UnixNano())
				require.Equal(t, want.info.CaptureLength, info.CaptureLength)
				require.Equal(t, want.info.Length, info.Length)
				require.EqualValues(t, layers.LinkTypeEthernet, packet.GetLinkType())
				provenance := packet.GetOfflineProvenance()
				require.Equal(t, input, provenance.GetInputFile())
				require.NotEmpty(t, provenance.GetCaptureEpoch())
				require.False(t, provenance.GetDerived())

				// The processor derives its own observational identities from the file
				// bytes. Hunter-side selection references do not authorize imported files.
				observation := packet.GetRadius()
				require.NotNil(t, observation)
				require.Equal(t, "RADIUS", packet.GetMetadata().GetProtocol())
				require.Equal(t, "processor:voip-file-receiver", observation.GetScope().GetOriginNodeId())
				require.NotEmpty(t, observation.GetScope().GetSourceId())
				require.Empty(t, observation.GetDirect())
				require.Empty(t, observation.GetInherited())
				observations = append(observations, observation)
			}
		case <-ctx.Done():
			t.Fatalf("received %d of %d RADIUS originals", len(observations), len(selected))
		}
	}
	request, response := observations[0], observations[1]
	require.Equal(t, string(radius.AssociationRequest), request.GetAssociationStatus())
	require.Equal(t, string(radius.AssociationUnique), response.GetAssociationStatus())
	require.NotEmpty(t, request.GetObservationId().GetEpoch())
	require.Positive(t, request.GetObservationId().GetSequence())
	require.True(t, proto.Equal(request.GetScope(), response.GetScope()))
	require.False(t, proto.Equal(request.GetObservationId(), response.GetObservationId()))
	require.True(t, proto.Equal(request.GetObservationId(), request.GetRequestInstanceId()))
	require.True(t, proto.Equal(request.GetObservationId(), response.GetRequestObservationId()))
	require.True(t, proto.Equal(request.GetRequestInstanceId(), response.GetRequestInstanceId()))
	require.Equal(t, selected[0].info.Timestamp.UnixNano(), response.GetRequestFirstSeenNs())
	checkHTTPCommandReplayPCAP(t, output, selected)

	t.Run("native tap", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "tap.pcap")
		filterPath := filepath.Join(dir, "filters", "filters.yaml")
		store := filtering.NewYAMLPersistence()
		require.NoError(t, store.Save(filterPath, map[string]*management.Filter{filter.Id: filter}))
		require.NoError(t, store.Close())
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestHuntRADIUSReplayAtProcessor$", "--", tapChild, "radius",
			"--id=radius-file-tap", "--read-file="+input, "--write-file="+path, "--auto-rotate-pcap=false",
			"--radius-operator-scope=operator-a", "--radius-profile-revision=v1", "--no-filter-policy=deny", "--filter-file="+filterPath,
			"--log-dir="+dir, "--log-streams=radius", "--log-format=json", "--listen=127.0.0.1:0", "--insecure")
		cmd.Dir = dir
		cmd.Env = append(cmd.Environ(), "LIPPYCAT_PRODUCTION=false")
		log, err := cmd.CombinedOutput()
		require.NoError(t, err, "%s", log)
		checkHTTPCommandReplayPCAP(t, path, selected)
		checkTapRADIUSAssociations(t, filepath.Join(dir, "radius.log"), selected, observations)
	})
}

func checkTapRADIUSAssociations(t *testing.T, path string, originals []tcpReplayRecord, receiver []*data.RADIUSObservation) {
	t.Helper()
	f, err := os.Open(path)
	require.NoError(t, err)
	defer func() { require.NoError(t, f.Close()) }()
	decoder := json.NewDecoder(f)
	type radiusRow struct {
		Code, Identifier int
		ObservationID    string  `json:"observation_id"`
		RequestID        string  `json:"request_instance_id"`
		Association      string  `json:"association"`
		Source           string  `json:"id.orig_h"`
		SourcePort       int     `json:"id.orig_p"`
		Destination      string  `json:"id.resp_h"`
		DestinationPort  int     `json:"id.resp_p"`
		Time             float64 `json:"ts"`
	}
	var requestID string
	for i, want := range receiver {
		var row radiusRow
		require.NoError(t, decoder.Decode(&row))
		require.GreaterOrEqual(t, len(want.GetMessage()), 2)
		require.EqualValues(t, want.GetMessage()[0], row.Code)
		require.EqualValues(t, want.GetMessage()[1], row.Identifier)
		require.Equal(t, want.GetAssociationStatus(), row.Association)
		require.InDelta(t, float64(originals[i].info.Timestamp.UnixNano())/1e9, row.Time, 1e-6)
		require.NotEmpty(t, row.ObservationID)
		if i == 0 {
			requestID = row.ObservationID
			require.Equal(t, "192.0.2.1", row.Source)
			require.Equal(t, 40000, row.SourcePort)
			require.Equal(t, "198.51.100.10", row.Destination)
			require.Equal(t, 1812, row.DestinationPort)
		} else {
			require.NotEqual(t, requestID, row.ObservationID)
			require.Equal(t, "198.51.100.10", row.Source)
			require.Equal(t, 1812, row.SourcePort)
			require.Equal(t, "192.0.2.1", row.Destination)
			require.Equal(t, 40000, row.DestinationPort)
		}
		require.Equal(t, requestID, row.RequestID)
	}
	require.ErrorIs(t, decoder.Decode(&radiusRow{}), io.EOF)
}

// The first exchange in the independent fixture is an Access-Request for Alice
// and its Access-Accept. The binary User-Name is a valid, unselected request
// on the same standard service port.
func writeSelectedRADIUSReplay(t *testing.T, path string) []tcpReplayRecord {
	t.Helper()
	fixture := radiusfixture.Write(t)
	f, err := os.Open(filepath.Join(fixture, "acceptance.pcap"))
	require.NoError(t, err)
	defer func() { require.NoError(t, f.Close()) }()
	reader, err := pcapgo.NewReader(f)
	require.NoError(t, err)
	excluded, err := os.ReadFile(filepath.Join(fixture, "raw", "binary-user-name.bin"))
	require.NoError(t, err)
	var file bytes.Buffer
	writer := pcapgo.NewWriterNanos(&file)
	require.NoError(t, writer.WriteFileHeader(reader.Snaplen(), reader.LinkType()))
	var selected []tcpReplayRecord
	for {
		frame, info, err := reader.ReadPacketData()
		require.NotErrorIs(t, err, io.EOF, "fixture lacks the negative RADIUS request")
		require.NoError(t, err)
		if len(selected) < 2 {
			selected = append(selected, tcpReplayRecord{data: frame, info: info})
		} else if !bytes.HasSuffix(frame, excluded) {
			continue
		}
		require.NoError(t, writer.WritePacket(info, frame))
		if bytes.HasSuffix(frame, excluded) {
			break
		}
	}
	require.NoError(t, os.WriteFile(path, file.Bytes(), 0600))
	return selected
}
