//go:build all

package hunt

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

const voipReplayChild = "hunt-voip-replay-test-child"
const voipReplayConfigEnvironment = "LIPPYCAT_TEST_HUNT_VOIP_REPLAY_CONFIG"

func TestHuntVoIPRuntimeRepeatedFileBestEffortMTLS(t *testing.T) {
	if separator := slices.Index(os.Args, "--"); separator >= 0 && separator+1 < len(os.Args) && os.Args[separator+1] == voipReplayChild {
		if path := os.Getenv(voipReplayConfigEnvironment); path != "" {
			require.NoError(t, cmdutil.LoadConfigFile(viper.GetViper(), path))
		}
		HuntCmd.SetArgs(os.Args[separator+2:])
		require.NoError(t, HuntCmd.Execute())
		return
	}

	const hunterID = "voip-file-edge"
	const passes = 3
	dir := t.TempDir()
	input := filepath.Join(dir, "input.pcap")
	output := filepath.Join(dir, "processor.pcap")
	certificate, key := voipReplayCertificate(t, dir, hunterID)

	message := admissionMessage(retirementSDP("192.0.2.1", 10000))
	unselected := bytes.ReplaceAll(message, []byte("alice"), []byte("carol"))
	unselected = bytes.ReplaceAll(unselected, []byte("shared-id"), []byte("other-id"))
	ethernet := []byte{0x02, 0, 0, 0, 0, 2, 0x02, 0, 0, 0, 0, 1, 0x08, 0x00}
	frames := [][]byte{
		append(bytes.Clone(ethernet), admissionUDPPacket(t, "file", unselected).Packet.Data()...),
		append(bytes.Clone(ethernet), admissionUDPPacket(t, "file", message).Packet.Data()...),
		append(bytes.Clone(ethernet), retirementRTPPacket(t).Packet.Data()...),
	}
	timestamps := []time.Time{time.Unix(1700000000, 11), time.Unix(1700000000, 22), time.Unix(1700000000, 33)}
	file, err := os.Create(input)
	require.NoError(t, err)
	writer := pcapgo.NewWriterNanos(file)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
	for i, frame := range frames {
		ci := gopacket.CaptureInfo{Timestamp: timestamps[i], CaptureLength: len(frame), Length: len(frame)}
		require.NoError(t, writer.WritePacket(ci, frame))
	}
	require.NoError(t, file.Close())

	receiver := newVoIPReplayReceiver(t, dir, output, certificate, key, &management.Filter{
		Id: "alice-only", Type: management.FilterType_FILTER_SIP_USER, Pattern: "alice", Enabled: true,
	})
	runVoIPFileReplay(t, hunterID, receiver.ListenAddr(), input, certificate, key, passes)
	require.EqualValues(t, 2*passes, receiver.GetStats().PacketWorkCounters.GetProcessedPacketProducts())

	// Successful command runtime already joined each replay EOF, so output is
	// readable while the real processor is still serving other clients.
	file, err = os.Open(output)
	require.NoError(t, err)
	defer func() { require.NoError(t, file.Close()) }()
	reader, err := pcapgo.NewReader(file)
	require.NoError(t, err)
	require.Equal(t, layers.LinkTypeEthernet, reader.LinkType())
	for pass := range passes {
		for _, i := range []int{1, 2} {
			data, ci, err := reader.ReadPacketData()
			require.NoError(t, err, "pass %d frame %d", pass+1, i)
			require.Equal(t, frames[i], data, "pass %d frame %d", pass+1, i)
			require.True(t, timestamps[i].Equal(ci.Timestamp), "pass %d frame %d timestamp", pass+1, i)
			require.Equal(t, len(frames[i]), ci.CaptureLength)
			require.Equal(t, len(frames[i]), ci.Length)
		}
	}
	_, _, err = reader.ReadPacketData()
	require.ErrorIs(t, err, io.EOF)
}

func voipReplayCertificate(t *testing.T, dir, hunterID string) (string, string) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	now := time.Now()
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{hunterID}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, public, private)
	require.NoError(t, err)
	keyDER, err := x509.MarshalPKCS8PrivateKey(private)
	require.NoError(t, err)
	certificate, key := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	require.NoError(t, os.WriteFile(certificate, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600))
	require.NoError(t, os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0600))
	return certificate, key
}

func newVoIPReplayReceiver(t *testing.T, dir, output, certificate, key string, filters ...*management.Filter) *processor.Processor {
	t.Helper()
	receiver, err := processor.New(processor.Config{
		ProcessorID: "voip-file-receiver", ListenAddr: "127.0.0.1:0", WriteFile: output,
		FilterFile: filepath.Join(dir, "filters", "filters.yaml"),
		TLSEnabled: true, TLSClientAuth: true, TLSCAFile: certificate, TLSCertFile: certificate, TLSKeyFile: key,
	})
	require.NoError(t, err)
	startVoIPReplayProcessor(t, receiver, filters...)
	return receiver
}

func startVoIPReplayProcessor(t *testing.T, receiver *processor.Processor, filters ...*management.Filter) func() {
	t.Helper()
	for _, f := range filters {
		result, err := receiver.UpdateFilter(t.Context(), f)
		require.NoError(t, err)
		require.True(t, result.GetSuccess())
	}
	receiverCtx, stopReceiver := context.WithCancel(t.Context())
	receiverDone := make(chan error, 1)
	go func() { receiverDone <- receiver.Start(receiverCtx) }()
	join := sync.OnceFunc(func() {
		stopReceiver()
		select {
		case err := <-receiverDone:
			require.NoError(t, err)
		case <-time.After(5 * time.Second):
			t.Error("processor did not join")
		}
	})
	t.Cleanup(join)
	require.Eventually(t, func() bool { return receiver.ListenAddr() != "" }, 3*time.Second, time.Millisecond)
	return join
}

func runVoIPFileReplay(t *testing.T, hunterID, address, input, certificate, key string, passes int, extra ...string) {
	t.Helper()
	log, err := executeVoIPFileReplay(t, hunterID, address, input, certificate, key, passes, extra...)
	require.NoError(t, err, "%s", log)
}

func executeVoIPFileReplay(t *testing.T, hunterID, address, input, certificate, key string, passes int, extra ...string) ([]byte, error) {
	t.Helper()
	// Execute the real CLI with fresh Cobra and Viper state and bound the
	// lifetime of the subprocess if finite replay fails to exit.
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	command := voipFileReplayCommand(ctx, hunterID, address, input, certificate, key, passes, extra...)
	log, err := command.CombinedOutput()
	require.NoError(t, ctx.Err(), "%s", log)
	return log, err
}

func voipFileReplayCommand(ctx context.Context, hunterID, address, input, certificate, key string, passes int, extra ...string) *exec.Cmd {
	command := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestHuntVoIPRuntimeRepeatedFileBestEffortMTLS$", "--", voipReplayChild, "voip",
		"--id="+hunterID, "--processor="+address, "--read-file="+input, "--replay-count="+strconv.Itoa(passes),
		"--tls-ca="+certificate, "--tls-cert="+certificate, "--tls-key="+key,
		"--sip-port=5060", "--rtp-port-range=10000-32768", "--no-filter-policy=deny",
		"--batch-size=3", "--batch-timeout=3600000", "--batch-queue-size=1", "--buffer-size=2")
	command.Args = append(command.Args, extra...)
	command.Env = append(command.Environ(), "LIPPYCAT_PRODUCTION=true")
	return command
}
