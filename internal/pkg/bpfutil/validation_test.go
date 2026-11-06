package bpfutil

import (
	"errors"
	"testing"

	"github.com/google/gopacket/layers"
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
	for _, expression := range []string{"ip broadcast", "host edge-private.invalid", "net edge-private.invalid", "tcp port lippycat-no-such-service", "gateway edge-private.invalid"} {
		for _, links := range [][]layers.LinkType{nil, {layers.LinkTypeEthernet}} {
			err := ValidateExpression(expression, links)
			require.ErrorIs(t, err, ErrContextRequired, expression)
			require.NotContains(t, err.Error(), "edge-private")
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
