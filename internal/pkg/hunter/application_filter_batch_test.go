//go:build hunter || tap || all

package hunter

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/detector"
	"github.com/endorses/lippycat/internal/pkg/gpuaccel"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestApplicationBatchAttributionMatchesScalar(t *testing.T) {
	const ja3 = "ea1e247991e541e39bf918cb7cfa5139"
	const ja3s = "e8c07683aecf9b16e8e33f10a5161e4e"
	const ja4 = "t12i010000_0f2cb44170f4_000000000000"
	rule := func(id string, kind management.FilterType, pattern string) *management.Filter {
		return &management.Filter{Id: id, Type: kind, Pattern: pattern, Enabled: true}
	}
	filters := []*management.Filter{
		rule("sip-ip", management.FilterType_FILTER_IP_ADDRESS, "192.0.2.10"),
		rule("sip-ip-duplicate", management.FilterType_FILTER_IP_ADDRESS, "192.0.2.10"),
		rule("sip-cidr", management.FilterType_FILTER_IP_ADDRESS, "192.0.2.0/25"),
		rule("both-cidr", management.FilterType_FILTER_IP_ADDRESS, "192.0.2.0/24"),
		rule("ipv6-exact", management.FilterType_FILTER_IP_ADDRESS, "2001:db8:1::10"),
		rule("ipv6-exact-duplicate", management.FilterType_FILTER_IP_ADDRESS, "2001:db8:1::10"),
		rule("ipv6-prefix", management.FilterType_FILTER_IP_ADDRESS, "2001:db8:1::/64"),
		rule("ipv6-overlap", management.FilterType_FILTER_IP_ADDRESS, "2001:db8::/32"),
		rule("raw-suffix", management.FilterType_FILTER_SIP_USER, "*6789"),
		rule("raw-prefix", management.FilterType_FILTER_SIP_USER, "+49*"),
		rule("raw-exact-alice", management.FilterType_FILTER_SIP_USER, "alice"),
		rule("phone-full", management.FilterType_FILTER_PHONE_NUMBER, "+49123456789"),
		rule("phone-wildcard", management.FilterType_FILTER_PHONE_NUMBER, "49*"),
		rule("phone-full-duplicate", management.FilterType_FILTER_PHONE_NUMBER, "0049123456789"),
		rule("phone-suffix", management.FilterType_FILTER_PHONE_NUMBER, "9123456789"),
		rule("phone-uri", management.FilterType_FILTER_SIP_URI, "+49123456789@example.test"),
		rule("uri-domain", management.FilterType_FILTER_SIP_URI, "*@example.test"),
		rule("ja3", management.FilterType_FILTER_TLS_JA3, ja3),
		rule("ja3-normalized", management.FilterType_FILTER_TLS_JA3, strings.ToUpper(ja3)),
		rule("ja3s", management.FilterType_FILTER_TLS_JA3S, ja3s),
		rule("ja3s-normalized", management.FilterType_FILTER_TLS_JA3S, strings.ToUpper(ja3s)),
		rule("ja4", management.FilterType_FILTER_TLS_JA4, ja4),
		rule("ja4-duplicate", management.FilterType_FILTER_TLS_JA4, ja4),
	}

	for _, algorithm := range []gpuaccel.PatternAlgorithm{gpuaccel.PatternAlgorithmLinear, gpuaccel.PatternAlgorithmAhoCorasick} {
		for _, accelerated := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/accelerated=%t", algorithm, accelerated), func(t *testing.T) {
				af := newAttributedBatchFilter(t, accelerated, algorithm, filters)
				phone := matcherSnapshotSIPPacket(t, "+49123456789")
				alice := matcherSnapshotSIPPacket(t, "ALICE")
				raw := append([]byte(nil), phone.Data()...)
				raw[9] = byte(layers.IPProtocolIPv6)
				opaque, err := packetview.Apply(raw, layers.LinkTypeIPv4, packetview.Recipe{Version: 1})
				require.NoError(t, err)
				require.NotEqual(t, packetview.Terminal, opaque.Status)
				serverBody := make([]byte, 38)
				serverBody[0], serverBody[1], serverBody[35], serverBody[36] = 3, 3, 0x13, 1
				packets := []gopacket.Packet{
					phone,
					selectorTLSPacket(t, selectorClientHello(nil)),
					nil,
					opaque.Packet,
					alice,
					selectorTLSPacket(t, selectorClientHello([]byte{0xff})),
					selectorTLSPacket(t, selectorHelloRecord(2, serverBody)),
					mediaScopePacket(t, true, rtpPayloadContainingSIPIdentity()),
					matcherSnapshotSIPPacket(t, "+00"),
				}
				matches := af.matchBatchWithIDs(packets)
				if accelerated {
					backend, ok := af.gpuAccel.Backend().(*gpuaccel.SIMDBackend)
					require.True(t, ok)
					// Each SIP packet supplies From, To and Request-URI to
					// both user and URI lanes. Only the valid numeric
					// username produces an input for the phone lane.
					require.EqualValues(t, 19, backend.GetStats().PacketsProcessed.Get())
				}

				require.Len(t, matches, len(packets))
				wantDecisions := make([]bool, len(packets))
				for i, packet := range packets {
					matched, ids := af.MatchPacketWithIDs(packet)
					require.Equal(t, packetFilterMatch{matched: matched, ids: ids}, matches[i], "packet %d", i)
					wantDecisions[i] = matched
				}
				require.Equal(t, wantDecisions, af.MatchBatch(packets))
				require.ElementsMatch(t, []string{
					"sip-ip", "sip-ip-duplicate", "sip-cidr", "both-cidr", "raw-prefix", "raw-suffix",
					"phone-wildcard", "phone-full", "phone-full-duplicate", "phone-suffix", "phone-uri", "uri-domain",
				}, matches[0].ids)
				if algorithm == gpuaccel.PatternAlgorithmLinear {
					require.Equal(t, []string{"raw-suffix", "raw-prefix"}, matches[0].ids[4:6])
				} else {
					require.Equal(t, []string{"raw-prefix", "raw-suffix"}, matches[0].ids[4:6])
				}
				require.ElementsMatch(t, []string{"sip-cidr", "both-cidr", "ja3", "ja3-normalized", "ja4", "ja4-duplicate"}, matches[1].ids)
				require.Equal(t, packetFilterMatch{}, matches[2])
				require.ElementsMatch(t, []string{"sip-ip", "sip-ip-duplicate", "sip-cidr", "both-cidr"}, matches[3].ids)
				require.ElementsMatch(t, []string{"sip-ip", "sip-ip-duplicate", "sip-cidr", "both-cidr", "raw-exact-alice", "uri-domain"}, matches[4].ids)
				require.ElementsMatch(t, []string{"sip-cidr", "both-cidr"}, matches[5].ids)
				require.ElementsMatch(t, []string{"sip-cidr", "both-cidr", "ja3s", "ja3s-normalized"}, matches[6].ids)
				require.ElementsMatch(t, []string{"ipv6-exact", "ipv6-exact-duplicate", "ipv6-prefix", "ipv6-overlap"}, matches[7].ids)
				require.ElementsMatch(t, []string{"sip-ip", "sip-ip-duplicate", "sip-cidr", "both-cidr", "uri-domain"}, matches[8].ids)
			})
		}
	}
}

func TestApplicationBatchAttributionFallsBackForIncompleteBackendResults(t *testing.T) {
	const overlapping = 20
	var filters []*management.Filter
	for i := range overlapping {
		filters = append(filters, &management.Filter{Id: fmt.Sprintf("alice-%02d", i), Type: management.FilterType_FILTER_SIP_USER, Pattern: "alice", Enabled: true})
	}
	filters = append(filters, &management.Filter{Id: "bob", Type: management.FilterType_FILTER_SIP_USER, Pattern: "bob", Enabled: true})
	af := newAttributedBatchFilter(t, true, gpuaccel.PatternAlgorithmAhoCorasick, filters)
	packets := []gopacket.Packet{matcherSnapshotSIPPacket(t, "alice"), matcherSnapshotSIPPacket(t, "bob")}
	want := make([]packetFilterMatch, len(packets))
	for i, packet := range packets {
		want[i].matched, want[i].ids = af.MatchPacketWithIDs(packet)
	}
	require.Len(t, want[0].ids, overlapping)
	require.Equal(t, []string{"bob"}, want[1].ids)
	require.Equal(t, want, af.matchBatchWithIDs(packets))

	actual := af.gpuAccel.Backend()
	for _, failure := range []string{"error", "missing input row", "extra input row", "invalid ID"} {
		t.Run(failure, func(t *testing.T) {
			calls := 0
			af.mu.RLock()
			defer af.mu.RUnlock()
			matches := af.matchBatchWithIDsLocked(packets, func(name string, inputs [][]byte) ([][]int, error) {
				calls++
				results, err := actual.MatchWithAutomaton(name, inputs)
				if err != nil {
					return nil, err
				}
				switch failure {
				case "error":
					return results, errors.New("backend unavailable")
				case "missing input row":
					return results[:len(results)-1], nil
				case "extra input row":
					return append(results, nil), nil
				default:
					// The valid (but incorrect) Bob ID must be discarded
					// along with the entire malformed Alice result row.
					results[0] = []int{overlapping, -1}
					return results, nil
				}
			})
			require.Equal(t, 1, calls)
			require.Equal(t, want, matches)
		})
	}

	t.Run("bounded backend with complete outer shape", func(t *testing.T) {
		bounded := boundedSIPBatchBackend{GPUBackend: actual}
		results, err := bounded.MatchWithAutomaton("default", [][]byte{[]byte("alice")})
		require.NoError(t, err)
		require.Len(t, results[0], 16)
		matcher := qualifiedSIPBatchMatcher(bounded)
		require.Nil(t, matcher, "a result cap can omit matches without changing the response shape")
		af.mu.RLock()
		defer af.mu.RUnlock()
		require.Equal(t, want, af.matchBatchWithIDsLocked(packets, matcher))
	})
}

func TestApplicationBatchAttributionUsesOnePolicySnapshot(t *testing.T) {
	policy := func(alice, bob string) []*management.Filter {
		return []*management.Filter{
			{Id: "first", Type: management.FilterType_FILTER_SIP_USER, Pattern: alice, Enabled: true},
			{Id: "second", Type: management.FilterType_FILTER_SIP_USER, Pattern: bob, Enabled: true},
		}
	}
	initial := policy("alice", "bob")
	replacement := policy("bob", "alice")
	af := newAttributedBatchFilter(t, true, gpuaccel.PatternAlgorithmAhoCorasick, initial)
	alice, bob := matcherSnapshotSIPPacket(t, "alice"), matcherSnapshotSIPPacket(t, "bob")
	var packets []gopacket.Packet
	for range 16 {
		packets = append(packets, alice, bob)
	}

	published := make(chan error, 1)
	go func() {
		for range 25 {
			for _, filters := range [][]*management.Filter{replacement, initial} {
				if err := af.UpdateFiltersChecked(filters); err != nil {
					published <- err
					return
				}
			}
		}
		published <- nil
	}()
	defer func() { require.NoError(t, <-published) }()

	for range 25 {
		matches := af.matchBatchWithIDs(packets)
		require.True(t, matches[0].matched && matches[1].matched)
		require.Len(t, matches[0].ids, 1)
		require.Len(t, matches[1].ids, 1)
		require.ElementsMatch(t, []string{"first", "second"}, []string{matches[0].ids[0], matches[1].ids[0]})
		for i, match := range matches[2:] {
			require.Equal(t, matches[i%2], match)
		}
	}
}

type boundedSIPBatchBackend struct {
	gpuaccel.GPUBackend
}

func (b boundedSIPBatchBackend) MatchWithAutomaton(name string, inputs [][]byte) ([][]int, error) {
	results, err := b.GPUBackend.MatchWithAutomaton(name, inputs)
	for i, row := range results {
		results[i] = row[:min(len(row), 16)]
	}
	return results, err
}

func newAttributedBatchFilter(t *testing.T, accelerated bool, algorithm gpuaccel.PatternAlgorithm, filters []*management.Filter) *ApplicationFilter {
	t.Helper()
	af, err := newApplicationFilterWithDetector(&gpuaccel.GPUConfig{
		Enabled: accelerated, Backend: "cpu-simd", PatternAlgorithm: algorithm, MaxBatchSize: 8,
	}, detector.NewWithDefaultSignatures(), true)
	require.NoError(t, err)
	t.Cleanup(af.Close)
	require.NoError(t, af.UpdateFiltersChecked(filters))
	return af
}
