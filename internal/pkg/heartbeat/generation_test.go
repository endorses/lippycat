package heartbeat

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestValidateSelection(t *testing.T) {
	for _, tc := range []struct {
		name    string
		version uint32
		size    int
		valid   bool
	}{
		{"legacy", 0, 0, true},
		{"v1", Version, GenerationSize, true},
		{"legacy_with_nonce", 0, GenerationSize, false},
		{"v1_empty", Version, 0, false},
		{"v1_short", Version, GenerationSize - 1, false},
		{"v1_long", Version, GenerationSize + 1, false},
		{"unknown_empty", Version + 1, 0, false},
		{"unknown_nonce", Version + 1, GenerationSize, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateSelection(tc.version, bytes.Repeat([]byte{'X'}, tc.size))
			if tc.valid {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
				require.NotContains(t, err.Error(), "XXX")
			}
		})
	}
}
