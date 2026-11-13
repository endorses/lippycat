//go:build processor || tap || all

package processor

import (
	"encoding/base64"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRadiusFileOwnerKeyPreservesExistingEncoding(t *testing.T) {
	for _, fields := range [][4]string{{"", "", "", ""}, {"replay/pass", "node/one", "session:one", "physical/epoch"}, {"capture\x00scope", "node", "session", "epoch"}} {
		encode := func(value string) string { return base64.RawURLEncoding.EncodeToString([]byte(value)) }
		expected := "radius-file/" + encode(fields[0]) + "/" + encode(fields[1]) + "/" + encode(fields[2]) + "/" + encode(fields[3])
		require.Equal(t, expected, radiusFileOwnerKey(fields[0], fields[1], fields[2], fields[3]))
	}
	require.NotEqual(t, radiusFileOwnerKey("a/b", "c", "d", "e"), radiusFileOwnerKey("a", "b/c", "d", "e"))
}
