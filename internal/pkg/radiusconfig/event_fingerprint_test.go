package radiusconfig

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCompiledEventMatcherDigestUsesEffectiveCriteria(t *testing.T) {
	digest := func(yaml string, args ...string) [32]byte {
		t.Helper()
		cmd, v := setup(t, yaml, args...)
		config, err := Resolve(cmd, v)
		require.NoError(t, err)
		return config.Matcher.(*matcher).RADIUSEventSelectionDigest()
	}
	first := digest("", "--radius-username", "Alice", "--radius-attribute", "01036A", "--radius-attribute", "01036B")
	require.Equal(t, first, digest("radius:\n  username: Alice\n  attribute: ['01036b','01036a']\n"))
	for _, args := range [][]string{
		{"--radius-username", "alice", "--radius-attribute", "01036A", "--radius-attribute", "01036B"},
		{"--radius-username", "Alice", "--radius-attribute", "01036A"},
		{"--radius-username", "Alice", "--radius-attribute", "01036A", "--radius-attribute", "01036B", "--radius-profile-revision", "other"},
	} {
		require.NotEqual(t, first, digest("", args...))
	}
}
