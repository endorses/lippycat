package source

import (
	"errors"
	"runtime"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/bpfutil"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestLocalBPFValidationSharesProvisionalAndConfirmedSemantics(t *testing.T) {
	require.NoError(t, validateLocalBPFFilter("", nil))
	require.NoError(t, validateLocalBPFFilter("wlan type mgt", nil))
	require.NoError(t, validateLocalBPFFilter("ifname em0", nil))
	require.NoError(t, validateLocalBPFFilter("wlan type mgt", []layers.LinkType{layers.LinkTypeIEEE802_11}))
	require.Error(t, validateLocalBPFFilter("wlan type mgt", []layers.LinkType{layers.LinkTypeIEEE802_11, layers.LinkTypeEthernet}))
	err := validateLocalBPFFilter("invalid-sensitive-bpf-selector", nil)
	require.Error(t, err)
	require.NotContains(t, err.Error(), "sensitive-bpf-selector")
}

func TestNamedLiveDeviceDefersExtensionsThatRequireActualHandle(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux live BPF extensions")
	}
	source := NewLocalSource(LocalSourceConfig{Interfaces: []string{"lippycat-no-such-interface"}, BPFFilter: "udp"})
	source.captureLinks = []layers.LinkType{layers.LinkTypeEthernet}
	for _, expression := range []string{"ifindex 17", "inbound", "outbound"} {
		require.NoError(t, source.ValidateBPFFilter(expression), "a dead handle cannot establish validity of a live-only extension")
		require.ErrorIs(t, validateLocalBPFFilter(expression, source.captureLinks), bpfutil.ErrLiveCaptureRequired, "offline execution cannot supply the missing live context")
	}
	const malformed = "ifindex 17 and ("
	err := validateLocalBPFFilter(malformed, source.captureLinks)
	require.Error(t, err)
	if errors.Is(err, bpfutil.ErrLiveCaptureRequired) {
		require.NoError(t, source.ValidateBPFFilter(malformed), "the live handle must validate syntax the dead compiler never reached")
	} else {
		require.Error(t, source.ValidateBPFFilter(malformed), "reject syntax the dead compiler conclusively failed")
	}
	require.Equal(t, "udp", source.config.BPFFilter)
	require.Nil(t, source.captureDone)
}

func TestConfiguredLiveDeviceRejectsUnavailableContextBeforeMutation(t *testing.T) {
	source := NewLocalSource(LocalSourceConfig{Interfaces: []string{"lippycat-no-such-interface"}, BPFFilter: "udp"})
	source.learnedBaseUnrestricted = true
	require.ErrorIs(t, source.ValidateBPFFilter("ip broadcast"), bpfutil.ErrContextRequired)
	require.ErrorIs(t, source.SetBPFFilter("ip broadcast"), bpfutil.ErrContextRequired)
	require.Equal(t, "udp", source.config.BPFFilter)
	require.True(t, source.learnedBaseUnrestricted, "rejected capture policy cannot change learned-base state")
	called := false
	require.ErrorIs(t, source.ApplyPolicyBoundary(t.Context(), "ip broadcast", func() error { called = true; return nil }), bpfutil.ErrContextRequired)
	require.False(t, called)
	require.Equal(t, "udp", source.config.BPFFilter)

	opened := false
	source.config.CaptureInterfaces = func() []pcaptypes.PcapInterface { opened = true; return nil }
	require.NoError(t, source.ValidateBPFFilter("ip broadcast"), "an injected provider's context cannot be inferred from configuration names")
	require.False(t, opened)
}

func TestLocalLiveContextDefersWhileOfflineCompilerRemainsStrict(t *testing.T) {
	live := NewLocalSource(DefaultLocalSourceConfig())
	offline := NewLocalSource(LocalSourceConfig{OfflineFiles: []string{"not-opened.pcap"}})
	for _, expression := range []string{"ip broadcast", "host edge-private.invalid", "ip broadcast and ("} {
		require.NoError(t, live.ValidateBPFFilter(expression), "actual live handle supplies context and must validate before activation")
		require.ErrorIs(t, offline.ValidateBPFFilter(expression), bpfutil.ErrContextRequired, "offline execution has the same dead compiler and cannot supply live context")
		require.ErrorIs(t, validateLocalBPFFilter(expression, []layers.LinkType{layers.LinkTypeEthernet}), bpfutil.ErrContextRequired)
	}
	require.Error(t, live.ValidateBPFFilter("tcp and ("))
	require.Error(t, offline.ValidateBPFFilter("tcp and ("))
}
