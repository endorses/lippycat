//go:build all

package hunter

import (
	"context"
	"errors"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	sharedcapture "github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	sharedfilter "github.com/endorses/lippycat/internal/pkg/filtering"
	huntercapture "github.com/endorses/lippycat/internal/pkg/hunter/capture"
	hunterfilter "github.com/endorses/lippycat/internal/pkg/hunter/filtering"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

// File-backed handles exercise real libpcap installation without opening a live
// receiver. The first record holds its source until generation cancellation.
type publicationHeldInstaller struct {
	ctx     context.Context
	entered chan struct{}
	once    sync.Once
}

func (i *publicationHeldInstaller) Prepare(ctx context.Context, h *pcap.Handle, _, expression string) (sharedcapture.PreparedFilter, error) {
	i.ctx = ctx
	if err := h.SetBPFFilter(expression); err != nil {
		return nil, errors.New("fixture filter installation failed")
	}
	return publicationFixtureAttachment{}, nil
}
func (i *publicationHeldInstaller) RecordObservedPacket(string, []byte) {
	i.once.Do(func() { close(i.entered) })
	<-i.ctx.Done()
}

type publicationFixtureAttachment struct{}

func (publicationFixtureAttachment) Activate() error { return nil }
func (publicationFixtureAttachment) Close() error    { return nil }

func TestRealCapturePublicationFailureAndRetryPreserveCommittedLifetime(t *testing.T) {
	packet := offlineRawPacket(t, 1).Packet
	file, err := os.CreateTemp(t.TempDir(), "publication-*.pcap")
	require.NoError(t, err)
	writer := pcapgo.NewWriter(file)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
	require.NoError(t, writer.WritePacket(packet.Metadata().CaptureInfo, packet.Data()))
	require.NoError(t, file.Close())
	af, err := NewApplicationFilter(nil)
	require.NoError(t, err)
	t.Cleanup(af.Close)
	installer := &publicationHeldInstaller{entered: make(chan struct{})}
	var opens atomic.Int32
	var checkPublication func()
	var oldSource *lifecycleCaptureInterface
	capture := huntercapture.New(huntercapture.Config{HunterID: "edge", BufferSize: 8, FilterInstaller: installer, CaptureInterfaces: func() []pcaptypes.PcapInterface {
		attempt := opens.Add(1)
		if attempt > 1 {
			checkPublication()
		}
		if attempt == 2 {
			return []pcaptypes.PcapInterface{&publicationFailedSource{}}
		}
		source := &lifecycleCaptureInterface{path: file.Name()}
		if attempt == 1 {
			oldSource = source
		}
		return []pcaptypes.PcapInterface{source}
	}}, t.Context())
	t.Cleanup(capture.Stop)
	manager := hunterfilter.New("edge", capture, publicationDisconnect{})
	manager.SetApplicationFilterUpdater(af)
	bpf := &management.Filter{Id: "capture", Type: management.FilterType_FILTER_BPF, Pattern: "udp", Enabled: true}
	old := []*management.Filter{bpf, {Id: "ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.1", Enabled: true}}
	next := []*management.Filter{bpf, {Id: "ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "0.0.0.0/0", Enabled: true}}
	require.NoError(t, manager.SetInitialFilters(old))
	selected, _, oldProof := af.MatchPacketWithSelectionProof(packet)
	require.True(t, selected)
	require.NoError(t, capture.Start(old))
	<-installer.entered
	checkPublication = func() {
		selected, _ := af.CurrentSelection(oldProof)
		require.False(t, selected, "replacement opens only after new application authority commits")
		require.ErrorIs(t, oldSource.handle.SetBPFFilter("udp"), io.EOF, "old source must close before replacement opens")
		require.False(t, manager.CaptureAllowed(time.Now()), "published authority stays gated until installation finishes")
	}
	err = manager.SetInitialFilters(next)
	require.ErrorIs(t, err, os.ErrPermission)
	require.True(t, sharedfilter.IsPolicyPublished(err))
	require.False(t, capture.CaptureActive())
	require.Empty(t, capture.ActiveCaptureEpoch())
	require.Equal(t, next, manager.GetFilters())
	require.False(t, manager.CaptureAllowed(time.Now()))
	selected, _, committedProof := af.MatchPacketWithSelectionProof(packet)
	require.True(t, selected)
	require.NoError(t, manager.SetInitialFilters(next))
	require.True(t, manager.CaptureAllowed(time.Now()))
	selected, _ = af.CurrentSelection(committedProof)
	require.True(t, selected, "same-policy capture retry must preserve its committed selection lifetime")
	selected, _ = af.CurrentSelection(oldProof)
	require.False(t, selected)
	require.EqualValues(t, 3, opens.Load())
}

type publicationFailedSource struct{}

func (*publicationFailedSource) Name() string                  { return "publication-failed" }
func (*publicationFailedSource) IsOffline() bool               { return false }
func (*publicationFailedSource) Handle() (*pcap.Handle, error) { return nil, os.ErrPermission }
func (f *publicationFailedSource) SetCaptureFileHandle() error { return f.SetHandle() }

func (*publicationFailedSource) SetHandle() error { return os.ErrPermission }

type publicationContractOwner struct {
	publicationCaptureOwner
	skip bool
}

func (c *publicationContractOwner) PublishCapturePolicy(_ []*management.Filter, publish func() error) error {
	if !c.skip {
		_ = publish() // Deliberately broken owner: the manager must retain this error.
	}
	return c.after
}

type publicationFailingUpdater struct {
	*ApplicationFilter
	commitErr error
}

func (u *publicationFailingUpdater) PrepareFiltersStateChecked(filters []*management.Filter, initialized bool) (sharedfilter.PreparedApplicationPolicy, error) {
	p, err := u.ApplicationFilter.PrepareFiltersStateChecked(filters, initialized)
	if err != nil || u.commitErr == nil {
		return p, err
	}
	return publicationFailingCandidate{PreparedApplicationPolicy: p, err: u.commitErr}, nil
}

type publicationFailingCandidate struct {
	sharedfilter.PreparedApplicationPolicy
	err error
}

func (p publicationFailingCandidate) Commit() error { return p.err }

func TestPublicationOwnerCannotHideCommitFailure(t *testing.T) {
	af, err := NewApplicationFilter(nil)
	require.NoError(t, err)
	t.Cleanup(af.Close)
	updater := &publicationFailingUpdater{ApplicationFilter: af}
	owner := &publicationContractOwner{}
	m := hunterfilter.New("edge", owner, publicationDisconnect{})
	m.SetApplicationFilterUpdater(updater)
	bpf := &management.Filter{Id: "bpf", Type: management.FilterType_FILTER_BPF, Pattern: "udp", Enabled: true}
	old := []*management.Filter{bpf, {Id: "ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.1", Enabled: true}}
	next := []*management.Filter{bpf, {Id: "ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "0.0.0.0/0", Enabled: true}}
	require.NoError(t, m.SetInitialFilters(old))
	packet := offlineRawPacket(t, 1).Packet
	_, _, proof := af.MatchPacketWithSelectionProof(packet)
	updater.commitErr = errors.New("application commit refused")
	err = m.SetInitialFilters(next)
	require.ErrorIs(t, err, updater.commitErr)
	require.False(t, sharedfilter.IsPolicyPublished(err))
	require.Equal(t, old, m.GetFilters())
	selected, _ := af.CurrentSelection(proof)
	require.True(t, selected)
}

func TestPublicationOwnerMissingRetryCallbackCannotClearPendingGate(t *testing.T) {
	af, err := NewApplicationFilter(nil)
	require.NoError(t, err)
	t.Cleanup(af.Close)
	owner := &publicationContractOwner{}
	m := hunterfilter.New("edge", owner, publicationDisconnect{})
	m.SetApplicationFilterUpdater(af)
	bpf := &management.Filter{Id: "bpf", Type: management.FilterType_FILTER_BPF, Pattern: "udp", Enabled: true}
	old := []*management.Filter{bpf, {Id: "ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.1", Enabled: true}}
	next := []*management.Filter{bpf, {Id: "ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "0.0.0.0/0", Enabled: true}}
	require.NoError(t, m.SetInitialFilters(old))
	owner.after = errors.New("source install failed")
	require.True(t, sharedfilter.IsPolicyPublished(m.SetInitialFilters(next)))
	require.False(t, m.CaptureAllowed(time.Now()))
	packet := offlineRawPacket(t, 1).Packet
	_, _, proof := af.MatchPacketWithSelectionProof(packet)
	owner.after, owner.skip = nil, true
	require.Error(t, m.SetInitialFilters(next))
	require.False(t, m.CaptureAllowed(time.Now()), "an owner that skips publication cannot complete recovery")
	selected, _ := af.CurrentSelection(proof)
	require.True(t, selected, "failed recovery must retain the committed application lifetime")
	owner.skip = false
	require.NoError(t, m.SetInitialFilters(next))
	require.True(t, m.CaptureAllowed(time.Now()))
	selected, _ = af.CurrentSelection(proof)
	require.True(t, selected)
}
