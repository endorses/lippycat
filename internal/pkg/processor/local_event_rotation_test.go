//go:build tap || all

package processor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/events"
	sharedfilter "github.com/endorses/lippycat/internal/pkg/filtering"
	"github.com/endorses/lippycat/internal/pkg/hunter"
	localfilter "github.com/endorses/lippycat/internal/pkg/processor/filtering"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/google/gopacket/pcap"
	"github.com/stretchr/testify/require"
)

type rotationCommitFilter struct {
	*hunter.ApplicationFilter
	fail         error
	beforeCommit func()
}

func (f *rotationCommitFilter) PrepareFiltersStateChecked(filters []*management.Filter, initialized bool) (sharedfilter.PreparedApplicationPolicy, error) {
	token, err := f.ApplicationFilter.PrepareFiltersStateChecked(filters, initialized)
	if err != nil {
		return token, err
	}
	return &rotationCommitToken{PreparedApplicationPolicy: token, owner: f}, nil
}

type rotationCommitToken struct {
	sharedfilter.PreparedApplicationPolicy
	owner *rotationCommitFilter
}

func (p *rotationCommitToken) Commit() error {
	if p.owner.beforeCommit != nil {
		p.owner.beforeCommit()
	}
	if p.owner.fail != nil {
		return p.owner.fail
	}
	return p.PreparedApplicationPolicy.Commit()
}
func (p *rotationCommitToken) ValidateBaseline() error {
	if baseline, ok := p.PreparedApplicationPolicy.(sharedfilter.PreparedApplicationPolicyBaseline); ok {
		return baseline.ValidateBaseline()
	}
	return nil
}

type rotationCaptureInstaller struct{ closeInput func() error }

func (i rotationCaptureInstaller) Prepare(ctx context.Context, _ *pcap.Handle, _, _ string) (capture.PreparedFilter, error) {
	stop := context.AfterFunc(ctx, func() { _ = i.closeInput() })
	return rotationCaptureInput{closeInput: i.closeInput, stop: stop}, nil
}

type rotationCaptureInput struct {
	closeInput func() error
	stop       func() bool
}

func (rotationCaptureInput) Activate() error { return nil }
func (i rotationCaptureInput) Close() error {
	i.stop()
	return i.closeInput()
}

func TestTapProducerIdentityPublishesOnlyAfterApplicationCommit(t *testing.T) {
	p, err := newTestProcessor(t, Config{ProcessorID: "rotation-tap", ListenAddr: "127.0.0.1:0"})
	require.NoError(t, err)
	local, target, app := localPolicyTestOwners(t, p, hunter.NoFilterPolicyDeny)
	first := &management.Filter{Id: "ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.1", Enabled: true}
	_, err = target.ApplyFilter(first)
	require.NoError(t, err)
	old := p.eventProducers.Assign(events.NewDNSEvent(events.Envelope{NodeID: p.config.ProcessorID})).Envelope()
	p.config.UpstreamForwardMode = "events"
	probe := &rotationCommitFilter{ApplicationFilter: app, fail: errors.New("application commit rejected")}
	target.SetApplicationFilter(probe)
	local.SetApplicationFilter(probe)
	probe.beforeCommit = func() {
		observed := p.eventProducers.Assign(events.NewDNSEvent(events.Envelope{NodeID: p.config.ProcessorID})).Envelope()
		require.Equal(t, old.ProducerSessionID, observed.ProducerSessionID, "new producer cannot publish before application authority")
	}
	next := &management.Filter{Id: "ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.2", Enabled: true}
	_, err = target.ApplyFilter(next)
	require.ErrorIs(t, err, probe.fail)
	require.False(t, sharedfilter.IsPolicyPublished(err))
	require.Equal(t, "192.0.2.1", target.GetActiveFilters()[0].Pattern)
	unchanged := p.eventProducers.Assign(events.NewDNSEvent(events.Envelope{NodeID: p.config.ProcessorID})).Envelope()
	require.Equal(t, old.ProducerSessionID, unchanged.ProducerSessionID)
	require.EqualValues(t, 3, unchanged.EventSequence)
	probe.fail = nil
	_, err = target.ApplyFilter(next)
	require.NoError(t, err)
	replacement := p.eventProducers.Assign(events.NewDNSEvent(events.Envelope{NodeID: p.config.ProcessorID})).Envelope()
	require.NotEqual(t, old.ProducerSessionID, replacement.ProducerSessionID)
	require.EqualValues(t, 1, replacement.EventSequence)
	require.Equal(t, "192.0.2.2", target.GetActiveFilters()[0].Pattern)
}

func TestRunningTapRejectedApplicationDoesNotPublishNewEventIdentity(t *testing.T) {
	p, err := newTestProcessor(t, Config{ProcessorID: "running-rotation-tap", ListenAddr: "127.0.0.1:0", UpstreamForwardMode: "events"})
	require.NoError(t, err)
	app, err := hunter.NewApplicationFilter(nil)
	require.NoError(t, err)
	t.Cleanup(app.Close)
	probe := &rotationCommitFilter{ApplicationFilter: app}
	config := source.DefaultLocalSourceConfig()
	config.ProcessorID = p.config.ProcessorID
	config.BufferSize = 8
	config.BatchBuffer = 1
	input, err := os.ReadFile(processorFinitePCAP(t, false))
	require.NoError(t, err)
	reader, writer, err := os.Pipe()
	require.NoError(t, err)
	closeInput := sync.OnceValue(writer.Close)
	t.Cleanup(func() {
		require.NoError(t, closeInput())
		require.NoError(t, reader.Close())
	})
	// Hold the pcap reader open through policy validation. The capture
	// generation's cancellation closes the writer to unblock quiescence.
	_, err = writer.Write(input)
	require.NoError(t, err)
	config.FilterInstaller = rotationCaptureInstaller{closeInput: closeInput}
	var opens atomic.Int32
	config.CaptureInterfaces = func() []pcaptypes.PcapInterface {
		if opens.Add(1) != 1 {
			return nil
		}
		// The fixture participates in live generation setup while opening only
		// a pcap file handle. Libpcap owns a separate descriptor for the pipe.
		return []pcaptypes.PcapInterface{&phase9CaptureInterface{path: fmt.Sprintf("/dev/fd/%d", reader.Fd())}}
	}
	local := source.NewLocalSource(config)
	require.NoError(t, app.SetSourceID(local.SourceID()))
	local.SetApplicationFilter(probe)
	target := localfilter.NewLocalTarget(localfilter.LocalTargetConfig{SourceID: local.SourceID()})
	target.SetApplicationFilter(probe)
	target.SetBPFUpdater(local)
	p.SetPacketSource(local)
	p.SetFilterTarget(target)
	require.NoError(t, p.filterManager.Initialize())
	_, err = p.filterManager.Update(&management.Filter{Id: "ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.1", Enabled: true})
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- p.Start(ctx) }()
	joined := false
	t.Cleanup(func() {
		cancel()
		if !joined {
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Error("tap did not join")
			}
		}
	})
	select {
	case <-local.InitialCaptureReady():
	case <-time.After(5 * time.Second):
		t.Fatal("tap did not activate capture")
	}
	require.Eventually(t, func() bool { return local.Stats().PacketsCaptured == 3 }, 5*time.Second, time.Millisecond)
	require.True(t, local.CaptureReady())
	old := p.eventProducers.Assign(events.NewDNSEvent(events.Envelope{NodeID: p.config.ProcessorID})).Envelope()
	probe.fail = errors.New("running application commit rejected")
	probe.beforeCommit = func() {
		observed := p.eventProducers.Assign(events.NewDNSEvent(events.Envelope{NodeID: p.config.ProcessorID})).Envelope()
		require.Equal(t, old.ProducerSessionID, observed.ProducerSessionID)
	}
	_, err = target.ApplyFilter(&management.Filter{Id: "ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.2", Enabled: true})
	require.ErrorIs(t, err, probe.fail)
	require.False(t, sharedfilter.IsPolicyPublished(err))
	require.Equal(t, "192.0.2.1", target.GetActiveFilters()[0].Pattern)
	select {
	case err := <-done:
		joined = true
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("failed policy did not fence tap")
	}
	unchanged := p.eventProducers.Assign(events.NewDNSEvent(events.Envelope{NodeID: p.config.ProcessorID})).Envelope()
	require.Equal(t, old.ProducerSessionID, unchanged.ProducerSessionID)
	require.EqualValues(t, 1, opens.Load(), "rejected application cannot open replacement capture")
}
