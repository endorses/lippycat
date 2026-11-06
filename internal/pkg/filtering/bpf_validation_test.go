package filtering

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestManagedBPFValidationUsesProvisionalMultiLinkCompiler(t *testing.T) {
	for _, pattern := range []string{"udp and port 5060", "wlan type mgt", "ifname em0", "vpi 3", "sio 3"} {
		candidate := &management.Filter{Id: "bpf", Type: management.FilterType_FILTER_BPF, Pattern: pattern, Enabled: true}
		before := proto.Clone(candidate)
		require.NoError(t, ValidatePattern(candidate.Type, pattern))
		require.NoError(t, ValidateManagedFilter(candidate))
		require.True(t, proto.Equal(before, candidate), "syntax preflight must not alter signed filter bytes")
	}
	for _, pattern := range []string{"tcp and (", "invalid-sensitive-bpf-marker", "ip\x00and bad"} {
		candidate := &management.Filter{Id: "bpf", Type: management.FilterType_FILTER_BPF, Pattern: pattern, Enabled: true}
		err := ValidateManagedFilter(candidate)
		require.Error(t, err)
		require.NotContains(t, err.Error(), "sensitive-bpf-marker")
	}
	require.Error(t, ValidatePattern(management.FilterType_FILTER_BPF, ""), "empty managed selectors remain invalid; clearing belongs to the capture helper")
}

func TestManagedBPFContextIsDeferredWithoutRewriting(t *testing.T) {
	for _, pattern := range []string{"ip broadcast", "host edge-private.invalid", "net edge-private.invalid", "tcp port lippycat-no-such-service", "ip broadcast and ("} {
		candidate := &management.Filter{Id: "context", Type: management.FilterType_FILTER_BPF, Pattern: pattern, Enabled: true, Revision: 7}
		before := proto.Clone(candidate)
		require.NoError(t, ValidatePattern(candidate.Type, pattern), "source context remains authoritative")
		require.NoError(t, ValidateManagedFilter(candidate))
		require.True(t, proto.Equal(before, candidate))
	}
}
