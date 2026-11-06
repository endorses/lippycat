package source

import (
	"testing"

	"github.com/endorses/lippycat/internal/pkg/bpfutil"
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
