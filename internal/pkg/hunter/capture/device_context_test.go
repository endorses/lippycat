//go:build hunter || all

package capture

import (
	"errors"
	"runtime"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/bpfutil"
	sharedcapture "github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	"github.com/stretchr/testify/require"
)

func configuredContextTestDevice(t *testing.T) string {
	t.Helper()
	devices, err := pcap.FindAllDevs()
	require.NoError(t, err)
	for _, device := range devices {
		for _, address := range device.Addresses {
			if address.IP.To4() == nil {
				continue
			}
			if _, bits := address.Netmask.Size(); bits != 32 {
				continue
			}
			// Metadata proves this host has a concrete IPv4 device/mask. A defect in
			// actual-context compilation must fail here rather than be skipped.
			require.NoError(t, bpfutil.ValidateExpressionForDevice("ip broadcast", []layers.LinkType{layers.LinkTypeEthernet}, device.Name))
			return device.Name
		}
	}
	t.Skip("host exposes no named IPv4 device with netmask metadata")
	return ""
}

func TestConfiguredCapturePreflightUsesActualDeviceContextWithoutActivation(t *testing.T) {
	device := configuredContextTestDevice(t)
	// Exercise the exact normalization used by Start, without changing the
	// immutable configured names during this observational validation.
	configured := []string{device + "," + device}
	manager := New(Config{HunterID: "edge", Interfaces: configured, BufferSize: 8}, t.Context())
	require.NoError(t, manager.ValidateCaptureFilters(preflightBPF("ip broadcast")), "device netmask resolves provisional framing compilation")
	manager.confirmedLinks = []layers.LinkType{layers.LinkTypeEthernet}
	require.NoError(t, manager.ValidateCaptureFilters(preflightBPF("ip broadcast")))
	require.Error(t, manager.ValidateCaptureFilters(preflightBPF("ip broadcast and (")), "real context lets the compiler reach a malformed tail")
	err := manager.ValidateCaptureFilters(preflightBPF("host edge-private.invalid"))
	require.Error(t, err, "default provider resolution occurs on the actual hunter host")
	require.NotContains(t, err.Error(), "edge-private")
	require.Equal(t, configured, manager.interfaces)
	require.Nil(t, manager.packetBuffer)
	require.Nil(t, manager.captureDone)
	require.Nil(t, manager.captureCtx)
	require.Empty(t, manager.ActiveCaptureEpoch())
}

func TestConfiguredContextFailurePreservesCurrentGeneration(t *testing.T) {
	device := configuredContextTestDevice(t)
	for _, operation := range []string{"validate", "start", "restart", "initial"} {
		t.Run(operation, func(t *testing.T) {
			manager := New(Config{HunterID: "edge", Interfaces: []string{device}, BufferSize: 8}, t.Context())
			require.NoError(t, manager.PrepareBuffer())
			defer manager.packetBuffer.Close()
			require.True(t, manager.packetBuffer.Send(sharedcapture.PacketInfo{Interface: "old-queued"}))
			previousBuffer := manager.packetBuffer
			previousDone := make(chan struct{})
			manager.captureDone = previousDone
			canceled := false
			manager.captureCancel = func() { canceled = true }
			epoch := "old-epoch"
			require.NoError(t, manager.publishCaptureEpoch(&epoch))
			manager.confirmedLinks = []layers.LinkType{layers.LinkTypeEthernet}
			candidate := preflightBPF("ip broadcast and (")
			var err error
			switch operation {
			case "validate":
				err = manager.ValidateCaptureFilters(candidate)
			case "start":
				err = manager.Start(candidate)
			case "restart":
				err = manager.Restart(candidate)
			case "initial":
				err = manager.ApplyInitialFilters(candidate)
			}
			require.Error(t, err)
			require.False(t, canceled)
			require.Same(t, previousBuffer, manager.packetBuffer)
			require.Equal(t, previousDone, manager.captureDone)
			require.Equal(t, epoch, manager.ActiveCaptureEpoch())
			require.True(t, manager.CaptureBoundary().IsZero())
			select {
			case packet := <-manager.packetBuffer.Receive():
				require.Equal(t, "old-queued", packet.Interface)
			case <-time.After(time.Second):
				t.Fatal("context preflight consumed old queued observation")
			}
		})
	}
}

func TestInjectedCaptureContextDoesNotEnumerateProvider(t *testing.T) {
	called := false
	manager := New(Config{HunterID: "edge", Interfaces: []string{"injected-context-not-a-device"}, CaptureInterfaces: func() []pcaptypes.PcapInterface { called = true; return nil }}, t.Context())
	manager.confirmedLinks = []layers.LinkType{layers.LinkTypeEthernet}
	require.NoError(t, manager.ValidateCaptureFilters(preflightBPF("ip broadcast")))
	require.NoError(t, manager.ValidateCaptureFilters(preflightBPF("host edge-private.invalid")))
	require.NoError(t, manager.ValidateCaptureFilters(preflightBPF("ip broadcast and (")), "injected provider remains indeterminate until backend setup")
	if runtime.GOOS == "linux" {
		require.NoError(t, manager.ValidateCaptureFilters(preflightBPF("ifindex 17")))
	}
	require.False(t, called, "observation must not create or query provider-owned handles")
	require.Nil(t, manager.packetBuffer)
	require.Nil(t, manager.captureDone)
	require.Error(t, manager.ValidateCaptureFilters(preflightBPF("tcp and (")), "definite syntax failure is not deferred")
}

func TestConfiguredCaptureLiveExtensionsRemainDeferredWithoutActivation(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux live-capture extensions")
	}
	device := configuredContextTestDevice(t)
	manager := New(Config{HunterID: "edge", Interfaces: []string{device}, BufferSize: 8}, t.Context())
	manager.confirmedLinks = []layers.LinkType{layers.LinkTypeEthernet}
	require.NoError(t, manager.PrepareBuffer())
	defer manager.packetBuffer.Close()
	previousBuffer := manager.packetBuffer
	require.True(t, previousBuffer.Send(sharedcapture.PacketInfo{Interface: "old-queued"}))
	previousDone := make(chan struct{})
	manager.captureDone = previousDone
	canceled := false
	manager.captureCancel = func() { canceled = true }
	epoch := "old-epoch"
	require.NoError(t, manager.publishCaptureEpoch(&epoch))
	for _, expression := range []string{"ifindex 17", "inbound", "outbound"} {
		err := bpfutil.ValidateExpressionForDevice(expression, manager.confirmedLinks, device)
		require.ErrorIs(t, err, bpfutil.ErrLiveCaptureRequired)
		require.NotErrorIs(t, err, bpfutil.ErrContextRequired)
		require.NoError(t, manager.ValidateCaptureFilters(preflightBPF(expression)))
	}
	const malformed = "ifindex 17 and ("
	err := bpfutil.ValidateExpressionForDevice(malformed, manager.confirmedLinks, device)
	require.Error(t, err)
	if errors.Is(err, bpfutil.ErrLiveCaptureRequired) {
		require.NoError(t, manager.ValidateCaptureFilters(preflightBPF(malformed)), "the live handle must validate syntax the dead compiler never reached")
	} else {
		require.Error(t, manager.ValidateCaptureFilters(preflightBPF(malformed)), "reject syntax the dead compiler conclusively failed")
	}
	require.False(t, canceled)
	require.Same(t, previousBuffer, manager.packetBuffer)
	require.Equal(t, previousDone, manager.captureDone)
	require.Equal(t, epoch, manager.ActiveCaptureEpoch())
	require.True(t, manager.CaptureBoundary().IsZero())
	select {
	case packet := <-previousBuffer.Receive():
		require.Equal(t, "old-queued", packet.Interface)
	case <-time.After(time.Second):
		t.Fatal("live-extension preflight consumed old queued observation")
	}
}
