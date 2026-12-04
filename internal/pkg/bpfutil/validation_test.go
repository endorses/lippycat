package bpfutil

import (
	"errors"
	"runtime"
	"testing"

	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	"github.com/stretchr/testify/require"
)

func TestValidateExpressionAcceptsClearingAndCommonSyntax(t *testing.T) {
	for _, links := range [][]layers.LinkType{nil, {layers.LinkTypeEthernet}, {layers.LinkTypeEthernet, layers.LinkTypeLinuxSLL2}} {
		require.NoError(t, ValidateExpression("", links))
		require.NoError(t, ValidateExpression("udp and port 5060", links))
	}
	for _, expression := range []string{"tcp and (", "invalid sensitive-selector-value", "ip\x00and invalid-sensitive-selector"} {
		err := ValidateExpression(expression, nil)
		require.Error(t, err)
		require.NotContains(t, err.Error(), "sensitive-selector")
		require.NotContains(t, err.Error(), expression)
	}
}

func TestLiveOnlyExpressionRemainsIndeterminateOnDeadDeviceCompiler(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux live BPF extensions")
	}
	for _, expression := range []string{"ifindex 17", "inbound", "outbound"} {
		err := ValidateExpression(expression, []layers.LinkType{layers.LinkTypeEthernet})
		require.ErrorIs(t, err, ErrLiveCaptureRequired)
		require.NotErrorIs(t, err, ErrContextRequired)
		require.ErrorIs(t, ValidateExpressionForDevice(expression, []layers.LinkType{layers.LinkTypeEthernet}, "lippycat-no-such-interface"), ErrLiveCaptureRequired)
		predicate := Predicate{All: []string{"udp", expression}}
		require.ErrorIs(t, ValidateLivePredicate(&predicate, []layers.LinkType{layers.LinkTypeEthernet}, ""), ErrLiveCaptureRequired)
		_, err = predicate.CompileOffline(layers.LinkTypeEthernet, 65535)
		require.ErrorIs(t, err, ErrLiveCaptureRequired)
		_, err = predicate.CompileOffline(layers.LinkTypeLinuxSLL2, 65535)
		require.NoError(t, err, "cooked v2 captures retain direction and interface index in their packet headers")
	}
	err := validateExpression("independent test expression", []layers.LinkType{layers.LinkTypeEthernet, layers.LinkTypeLinuxSLL2}, func(link layers.LinkType, _ int, _ string) ([]pcap.BPFInstruction, error) {
		if link == layers.LinkTypeEthernet {
			return nil, errors.New("unknown host 'private.example'")
		}
		return nil, errors.New("not a live capture, 'inbound' not supported")
	})
	require.ErrorIs(t, err, ErrContextRequired)
	require.ErrorIs(t, err, ErrLiveCaptureRequired, "a live-only failure must not hide a separate unresolved source context")
}

func TestDeadCompilerRejectsSocketMetadataLoadsButNotLargeConstants(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux classic BPF socket ancillary offsets")
	}
	links := []layers.LinkType{layers.LinkTypeEthernet}
	compile := func(instruction pcap.BPFInstruction) func(layers.LinkType, int, string) ([]pcap.BPFInstruction, error) {
		return func(_ layers.LinkType, _ int, _ string) ([]pcap.BPFInstruction, error) {
			return []pcap.BPFInstruction{instruction, {Code: bpfRetK, K: 65535}}, nil
		}
	}
	for _, code := range []uint16{loadWord, loadHalf, loadByte} {
		require.ErrorIs(t, validateExpression("compiled", links, compile(pcap.BPFInstruction{Code: code, K: linuxSocketAncillaryOffset + 8})), ErrLiveCaptureRequired)
	}
	require.NoError(t, validateExpression("compiled", links, compile(pcap.BPFInstruction{Code: bpfLoadImm, K: linuxSocketAncillaryOffset + 8})))
}

func TestDeviceExpressionValidationUsesRealNetmaskAndRejectsMaskedSyntax(t *testing.T) {
	links := []layers.LinkType{layers.LinkTypeEthernet}
	require.ErrorIs(t, ValidateExpressionForDevice("ip broadcast", links, "lippycat-no-such-interface"), ErrContextRequired)
	require.NoError(t, ValidateExpressionForDevice("udp", links, "lippycat-no-such-interface"), "lookup failure must not reject expressions independent of a netmask")
	devices, err := pcap.FindAllDevs()
	require.NoError(t, err)
	for _, device := range devices {
		hasIPv4 := false
		for _, address := range device.Addresses {
			hasIPv4 = hasIPv4 || address.IP.To4() != nil
		}
		if !hasIPv4 {
			continue
		}
		err := ValidateExpressionForDevice("ip broadcast", links, device.Name)
		if errors.Is(err, ErrContextRequired) {
			continue // Some capture devices expose IPv4 but no retrievable netmask.
		}
		require.NoError(t, err)
		require.NoError(t, ValidateExpressionForDevice("ip broadcast", nil, device.Name))
		err = ValidateExpressionForDevice("ip broadcast and (", links, device.Name)
		require.Error(t, err)
		require.NotErrorIs(t, err, ErrContextRequired, "actual netmask must expose the malformed tail")
		require.NotContains(t, err.Error(), device.Name)
		t.Logf("validated actual netmask context without capture on %s", device.Name)
		return
	}
	t.Skip("no IPv4 capture device has a retrievable netmask")
}

func TestValidateExpressionProvisionalCatalogIncludesNonEthernetSyntax(t *testing.T) {
	for _, tc := range []struct {
		name, expression string
		link             layers.LinkType
	}{
		{"802.11", "wlan type mgt", layers.LinkTypeIEEE802_11},
		{"pflog", "ifname em0", layers.LinkTypePFLog},
		{"atm", "vpi 3", layers.LinkTypeSunATM},
		{"ss7", "sio 3", layers.LinkTypeMTP2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.NoError(t, ValidateExpression(tc.expression, []layers.LinkType{tc.link}), "confirmed native source accepts its own syntax")
			require.Error(t, ValidateExpression(tc.expression, []layers.LinkType{layers.LinkTypeEthernet}), "Ethernet-only preflight would reject valid source syntax")
			require.NoError(t, ValidateExpression(tc.expression, nil), "unconfirmed policy admission must allow non-Ethernet syntax")
			require.Error(t, ValidateExpression(tc.expression, []layers.LinkType{tc.link, layers.LinkTypeEthernet}), "every confirmed source must compile")
		})
	}
}

func TestValidateExpressionDoesNotPretendUnknownLinkCanCompile(t *testing.T) {
	err := ValidateExpression("ip", []layers.LinkType{layers.LinkType(1 << 30)})
	require.Error(t, err)
	require.Equal(t, "capture filter is invalid for a configured interface", err.Error())
}

func TestValidateExpressionDistinguishesContextFromDefiniteFailure(t *testing.T) {
	for _, expression := range []string{"ip broadcast", "host edge-private.invalid", "net edge-private.invalid", "tcp port lippycat-no-such-service"} {
		for _, links := range [][]layers.LinkType{nil, {layers.LinkTypeEthernet}} {
			err := ValidateExpression(expression, links)
			require.ErrorIs(t, err, ErrContextRequired, expression)
			require.NotContains(t, err.Error(), "edge-private")
		}
	}
	const gateway = "gateway edge-private.invalid"
	for _, links := range [][]layers.LinkType{nil, {layers.LinkTypeEthernet}} {
		_, compilerErr := pcap.CompileBPFFilter(layers.LinkTypeEthernet, 65535, gateway)
		require.Error(t, compilerErr)
		err := ValidateExpression(gateway, links)
		require.Error(t, err)
		require.NotContains(t, err.Error(), "edge-private")
		if compilerErr.Error() == "'gateway' not supported in this configuration" {
			require.NotErrorIs(t, err, ErrContextRequired, "some libpcap builds disable gateway syntax entirely")
		} else {
			require.ErrorIs(t, err, ErrContextRequired)
		}
	}
	// libpcap reports missing source context before it can reach this malformed
	// tail. Indeterminate is honest; callers must not claim syntax was validated.
	require.ErrorIs(t, ValidateExpression("ip broadcast and (", nil), ErrContextRequired)
	require.ErrorIs(t, ValidateExpression("host edge-private.invalid and (", nil), ErrContextRequired)
	err := ValidateExpression("tcp and (", nil)
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrContextRequired)
	for _, links := range [][]layers.LinkType{{layers.LinkTypeIEEE802_11, layers.LinkTypeEthernet}, {layers.LinkTypeEthernet, layers.LinkTypeIEEE802_11}} {
		err := ValidateExpression("wlan type mgt and host edge-private.invalid", links)
		require.Error(t, err)
		require.NotErrorIs(t, err, ErrContextRequired, "a definite failure on another confirmed source must win")
	}
	require.ErrorIs(t, ValidateExpression("wlan type mgt and host edge-private.invalid", nil), ErrContextRequired, "an unrelated provisional DLT cannot rule out the contextual 802.11 candidate")
	require.False(t, compilerNeedsContext(errors.New("syntax error near unknown host 'value'")), "do not classify diagnostics by arbitrary embedded text")
	require.False(t, compilerNeedsContext(errors.New("'type/subtype' not supported on DLT_EN10MB (Ethernet)")))
}
