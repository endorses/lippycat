//go:build hunter || all

package hunter

import (
	"context"
	"errors"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/capture"
	huntercapture "github.com/endorses/lippycat/internal/pkg/hunter/capture"
	"github.com/google/gopacket/pcap"
	"github.com/stretchr/testify/require"
)

func TestHunterTerminalFaultFencesCaptureBeforeProducerCancellation(t *testing.T) {
	m := huntercapture.New(huntercapture.Config{BufferSize: 8}, t.Context())
	t.Cleanup(m.Stop)
	h := &Hunter{captureManager: m}
	cancelled := false
	h.cancel = func() {
		cancelled = true
		require.ErrorIs(t, m.Start(nil), huntercapture.ErrCaptureAdmissionStopped)
	}
	failure := errors.New("actual terminal fault")
	h.failTerminal(failure)
	require.True(t, cancelled)
	require.Same(t, failure, h.terminalError())
}

func TestHunterDeliberateAdmissionStopDoesNotInventTerminalFault(t *testing.T) {
	for _, contextAlreadyCancelled := range []bool{false, true} {
		ctx, cancel := context.WithCancel(t.Context())
		if contextAlreadyCancelled {
			cancel()
		}
		m := huntercapture.New(huntercapture.Config{BufferSize: 8}, t.Context())
		t.Cleanup(m.Stop)
		h := &Hunter{captureManager: m, ctx: ctx, cancel: cancel}
		m.StopAdmission()
		refused := m.Start(nil)
		require.ErrorIs(t, refused, context.Canceled)
		h.failPolicyBoundary(refused)
		require.Nil(t, h.terminalError(), "gate may become visible before producer cancellation")
		require.ErrorIs(t, h.startError(refused), huntercapture.ErrCaptureAdmissionStopped)
		require.Nil(t, h.terminalError())
		storage := errors.New("real storage failure during stop")
		h.failPolicyBoundary(errors.Join(refused, storage))
		require.ErrorIs(t, h.terminalError(), storage, "deliberate stop must not hide a joined real fault")
		cancel()
	}
}

func TestHunterEarlyCancelledStartupFencesUnstartedCaptureWithoutFault(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	m := huntercapture.New(huntercapture.Config{BufferSize: 8}, t.Context())
	t.Cleanup(m.Stop)
	h := &Hunter{captureManager: m, ctx: ctx, cancel: cancel}
	require.ErrorIs(t, h.startError(ctx.Err()), context.Canceled)
	require.Nil(t, h.terminalError())
	require.ErrorIs(t, m.Start(nil), huntercapture.ErrCaptureAdmissionStopped)
	require.Nil(t, m.GetPacketBuffer())
}

// Trigger a terminal fault only after source ownership actually exists.
type stopAdmissionFaultInstaller struct {
	capture.FilterInstaller
	fail func()
}

func (i stopAdmissionFaultInstaller) Prepare(ctx context.Context, handle *pcap.Handle, name, expression string) (capture.PreparedFilter, error) {
	attachment, err := i.FilterInstaller.Prepare(ctx, handle, name, expression)
	i.fail()
	return attachment, err
}
