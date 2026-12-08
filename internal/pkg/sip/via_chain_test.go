package sip

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func parseViaChain(t *testing.T, start, headers string) Event {
	t.Helper()
	result, err := Parse([]byte(start+"\r\n"+headers+"\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"), ParseOptions{})
	require.NoError(t, err)
	return result
}

func TestViaChainPreservesOrderedTransactionIdentity(t *testing.T) {
	const invite = "INVITE sip:callee@example.test SIP/2.0"
	const first = "SIP/2.0/UDP Caller.Example.Test:5060;branch=z9hG4bK-caller;rport"
	const second = "SIP/2.0/UDP [2001:0db8::1]:5070;branch=z9hG4bK-proxy"
	upstream := parseViaChain(t, invite, "Via: "+first)
	require.Equal(t, "z9hG4bK-caller", upstream.ViaBranch)
	require.Equal(t, upstream.ViaBranch, upstream.ViaTopBranch)
	require.NotZero(t, upstream.ViaChain.Full)
	require.Zero(t, upstream.ViaChain.Tail)

	for _, encoded := range []struct{ headers, legacyBranch string }{
		{"Via: " + second + "\r\nv: " + first, "z9hG4bK-proxy"},
		{"Via: " + second + ", " + first, "z9hG4bK-proxy, SIP/2.0/UDP Caller.Example.Test:5060"},
		{"v: SIP/2.0/UDP [2001:db8::1]:5070\r\n\t;branch=z9hG4bK-proxy,\r\n " + first, ""},
	} {
		downstream := parseViaChain(t, invite, encoded.headers)
		require.Equal(t, encoded.legacyBranch, downstream.ViaBranch)
		require.Equal(t, "z9hG4bK-proxy", downstream.ViaTopBranch)
		require.NotEqual(t, upstream.ViaChain.Full, downstream.ViaChain.Full)
		require.Equal(t, upstream.ViaChain.Full, downstream.ViaChain.Tail)
		response := parseViaChain(t, "SIP/2.0 200 OK", "Via: "+second+";received=2001:db8::1;rport=5070, "+
			"SIP/2.0/UDP caller.example.test:5060;branch=z9hG4bK-caller;received=192.0.2.1;rport=5060")
		require.Equal(t, downstream.ViaChain, response.ViaChain)
	}
	a := parseViaChain(t, invite, "Via: "+second+", "+first)
	b := parseViaChain(t, invite, "Via: "+strings.Replace(second, "-proxy", "-sibling", 1)+", "+first)
	require.Equal(t, a.ViaChain.Tail, b.ViaChain.Tail)
	require.NotEqual(t, a.ViaChain.Full, b.ViaChain.Full)

	for _, different := range []string{
		strings.Replace(first, "UDP", "TCP", 1),
		strings.Replace(first, ":5060", ":5070", 1),
		strings.Replace(first, "Caller", "Other", 1),
		strings.Replace(first, "-caller", "-Caller", 1),
	} {
		result := parseViaChain(t, invite, "Via: "+different)
		require.NotZero(t, result.ViaChain.Full)
		require.NotEqual(t, upstream.ViaChain.Full, result.ViaChain.Full)
	}
}

func TestViaChainOmitsAmbiguousAndOverLimitEvidence(t *testing.T) {
	const invite = "INVITE sip:callee@example.test SIP/2.0"
	const first = "SIP/2.0/UDP caller.example.test;branch=z9hG4bK-caller"
	for name, header := range map[string]string{
		"duplicate parameter": "Via: " + first + ";BRANCH=z9hG4bK-other",
		"duplicate branch":    "Via: " + first + "\r\nv: SIP/2.0/UDP proxy.example.test;branch=z9hG4bK-caller",
		"missing branch":      "Via: " + first + ", SIP/2.0/UDP proxy.example.test",
		"legacy branch":       "Via: SIP/2.0/UDP caller.example.test;branch=legacy",
		"invalid received":    "Via: " + first + ";received=caller.example.test",
		"invalid port":        "Via: " + first + ";rport=65536",
		"invalid sent-by":     "Via: SIP/2.0/UDP [192.0.2.1];branch=z9hG4bK-caller",
		"empty list item":     "Via: " + first + ",",
		"quoted delimiter":    "Via: " + first + `;extension="a,b"`,
		"long hop":            "Via: " + first + ";extension=" + strings.Repeat("a", maxViaHopLength),
	} {
		t.Run(name, func(t *testing.T) {
			parsed := parseViaChain(t, invite, header)
			require.Zero(t, parsed.ViaChain)
			require.Empty(t, parsed.ViaTopBranch)
		})
	}
	var vias []string
	for i := range maxViaHops + 1 {
		vias = append(vias, fmt.Sprintf("Via: SIP/2.0/UDP proxy.example.test;branch=z9hG4bK-hop-%d", i))
	}
	require.NotZero(t, parseViaChain(t, invite, strings.Join(vias[:maxViaHops], "\r\n")).ViaChain.Full)
	require.Zero(t, parseViaChain(t, invite, strings.Join(vias, "\r\n")).ViaChain)
	legacy, err := Parse([]byte(invite+"\r\nVia: "+first), ParseOptions{})
	require.NoError(t, err)
	require.Equal(t, "z9hG4bK-caller", legacy.ViaBranch)
	require.Zero(t, legacy.ViaChain)
}
