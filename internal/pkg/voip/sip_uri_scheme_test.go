package voip

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestURIExtractionStripsOnlyASCIICaseInsensitiveScheme(t *testing.T) {
	for _, scheme := range []string{"sip:", "SIP:", "SiP:", "sips:", "SIPS:", "SiPs:"} {
		for _, identity := range []string{"ALICE@example.test", "ÄLICE@EXAMPLE.test", "Klice@example.test"} {
			t.Run(scheme+identity, func(t *testing.T) {
				for _, header := range []string{scheme + identity, "Display <" + scheme + identity + ">;tag=1"} {
					require.Equal(t, identity, ExtractURIFromHeader(header), "scheme normalization cannot change identity bytes")
					require.Equal(t, identity, ExtractURIFromHeaderBytes([]byte(header)))
				}
			})
		}
	}
}
