//go:build all

package hunter

import (
	"context"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/filterpolicy"
	policyfixture "github.com/endorses/lippycat/internal/pkg/filterpolicy/testutil"
	huntercapture "github.com/endorses/lippycat/internal/pkg/hunter/capture"
	"github.com/endorses/lippycat/internal/pkg/hunter/filtering"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

// This exercises the internal activation seam with a real verified original
// lease and a real completed source pass. It does not enable LI event forwarding
// or install another revision to make the next pass eligible.
func TestFinitePassActivationRefusesUnavailableOriginalLeaseBeforeReading(t *testing.T) {
	config, signer := policyfixture.Config(t)
	config.Owner = "li"
	config = policyfixture.Encrypted(t, config)
	verifier, err := filterpolicy.NewVerifier(config)
	require.NoError(t, err)
	now := time.Now()
	signed, err := verifier.SignSnapshot(signer, &management.PolicySnapshot{ProtocolVersion: 1, OwnerKind: "li", Domain: config.Domain, AuthorityId: config.AuthorityID, Revision: 1,
		Filters: []*management.Filter{{Id: "li-original-task-0", Type: management.FilterType_FILTER_BPF, Pattern: "udp", Enabled: true}}, SourceIds: []string{"edge"}, CaptureAuthority: []byte("test-installed-authority"), AllowOfflineCapture: false,
		ValidFromNs: now.Add(-time.Minute).UnixNano(), ValidUntilNs: now.Add(time.Hour).UnixNano()})
	require.NoError(t, err)
	config.SigningKeyFile = ""
	policy := filtering.New("edge", replayExpiryPolicyInstaller{}, replayExpiryPolicyInstaller{})
	require.NoError(t, policy.InitializeSharedPolicy(config, []string{"bpf"}))
	t.Cleanup(func() { require.NoError(t, policy.CloseSharedPolicy()) })
	require.NoError(t, policy.InitializePolicy(t.Context(), replayExpirySnapshotConnection{signed}))
	require.True(t, policy.CaptureAllowed(time.Now()))
	original := policy.EffectiveCapturePolicy()
	require.NotEmpty(t, original)
	path := filepath.Join(t.TempDir(), "one-record.pcap")
	file, err := os.Create(path)
	require.NoError(t, err)
	writer := pcapgo.NewWriterNanos(file)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
	packet := offlineRawPacket(t, 1)
	require.NoError(t, writer.WritePacket(packet.Packet.Metadata().CaptureInfo, packet.Packet.Data()))
	require.NoError(t, file.Close())
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	var records atomic.Uint64
	manager := huntercapture.New(huntercapture.Config{HunterID: "edge", OfflineFiles: []string{path}, BufferSize: 2, OnOriginalRecord: func() { records.Add(1) }}, ctx)
	t.Cleanup(manager.Stop)
	h := &Hunter{ctx: ctx, cancel: cancel, config: Config{HunterID: "edge", OfflineFiles: []string{path}}, captureManager: manager, filterManager: policy}
	h.finitePolicyMu.Lock()
	err = h.startFiniteCaptureWithAuthority()
	h.finitePolicyMu.Unlock()
	require.NoError(t, err)
	previous := manager.Completion()
	require.NotNil(t, previous)
	var drained int
	for info := range manager.GetPacketBuffer().Receive() {
		drained++
		info.ReleaseForwardingPayload()
	}
	require.NoError(t, previous.Wait(t.Context()))
	require.Equal(t, 1, drained)
	require.EqualValues(t, 1, records.Load())
	epoch := manager.ActiveCaptureEpoch()
	require.NotEmpty(t, epoch)
	joined := make(chan struct{})
	close(joined)
	require.NoError(t, manager.PrepareNextOfflinePass(t.Context(), previous, joined))
	prepared := manager.GetPacketBuffer()
	require.Empty(t, manager.ActiveCaptureEpoch())
	require.False(t, manager.OwnsCaptureEpoch(epoch))
	// Disconnection cannot renew or replace an online-only original lease. This
	// independently changes wall-clock authority without touching replay time.
	policy.PolicyDisconnected()
	status := policy.CaptureAuthorityStatus(time.Now())
	require.False(t, status.Allowed)
	require.Equal(t, "disconnected", status.Reason)
	h.finitePolicyMu.Lock()
	err = h.startFiniteCaptureWithAuthority()
	h.finitePolicyMu.Unlock()
	require.ErrorContains(t, err, "capture authority is unavailable")
	require.NoError(t, ctx.Err())
	require.EqualValues(t, 1, records.Load(), "denial must happen before the next source reads")
	require.Empty(t, manager.ActiveCaptureEpoch(), "denial cannot publish a replacement capture epoch")
	require.Same(t, prepared, manager.GetPacketBuffer())
	require.Equal(t, previous.Done(), manager.Completion().Done(), "denial cannot create another source generation")
	require.NoError(t, previous.Wait(t.Context()))
	_, known := manager.FinalObservationTime()
	require.False(t, known, "denied input cannot manufacture replay progress")
	require.Equal(t, original, policy.EffectiveCapturePolicy())
	require.EqualValues(t, 1, policy.PolicyRevision())
	require.Equal(t, signed.Snapshot.ValidUntilNs, now.Add(time.Hour).UnixNano())
	require.Equal(t, "disconnected", policy.CaptureAuthorityStatus(time.Now()).Reason)
}
