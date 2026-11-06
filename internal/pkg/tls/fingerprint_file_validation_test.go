//go:build cli || hunter || tap || tui || all

package tls

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestFingerprintFilesRejectInvalidEntriesWithoutPartialSelection(t *testing.T) {
	for _, tc := range []struct {
		name, valid, canonical string
		load                   func(string) ([]string, error)
	}{
		{"ja3", "E7D705A3286E19EA42F587B344EE6865", "e7d705a3286e19ea42f587b344ee6865", LoadJA3HashesFromFile},
		{"ja3s", "E7D705A3286E19EA42F587B344EE6865", "e7d705a3286e19ea42f587b344ee6865", LoadJA3SHashesFromFile},
		{"ja4", "t13d1516h2_8daaf6152771_b186095e22bb", "t13d1516h2_8daaf6152771_b186095e22bb", LoadJA4FingerprintsFromFile},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "patterns")
			require.NoError(t, os.WriteFile(path, []byte("# comment\n\n"+tc.valid+"\n"), 0600))
			patterns, err := tc.load(path)
			require.NoError(t, err)
			require.Equal(t, []string{tc.canonical}, patterns)
			for _, content := range []string{"invalid\n", tc.valid + "\ninvalid\n"} {
				require.NoError(t, os.WriteFile(path, []byte(content), 0600))
				patterns, err = tc.load(path)
				require.Error(t, err)
				require.Nil(t, patterns, "invalid file cannot silently narrow or remove configured selection")
			}
		})
	}
}
