package sipretentionconfig

import (
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
	"strings"
	"testing"
)

func TestLimitsPrecedenceAndNativeTypes(t *testing.T) {
	for _, raw := range []string{"0", "-1", "1.5", "true", "null", "[]", "{}", "18446744073709551616"} {
		t.Run(raw, func(t *testing.T) {
			v := viper.New()
			v.SetConfigType("yaml")
			require.NoError(t, v.ReadConfig(strings.NewReader("voip:\n  sip_retained_payload_bytes: "+raw+"\n")))
			_, err := Read(v)
			require.ErrorContains(t, err, "voip.sip_retained_payload_bytes")
			t.Setenv("LIPPYCAT_VOIP_SIP_RETAINED_PAYLOAD_BYTES", "123")
			got, err := Read(v)
			require.NoError(t, err)
			require.EqualValues(t, 123, got.PayloadBytes)
		})
	}
	v := viper.New()
	got, err := Read(v)
	require.NoError(t, err)
	require.Equal(t, Limits{sipretention.DefaultPayloadBytes, sipretention.DefaultMetadataBytes}, got)
	t.Setenv("LIPPYCAT_VOIP_SIP_RETAINED_METADATA_BYTES", "18446744073709551615")
	got, err = Read(v)
	require.NoError(t, err)
	require.EqualValues(t, ^uint64(0), got.MetadataBytes)
}
