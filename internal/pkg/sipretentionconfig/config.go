// Package sipretentionconfig resolves the producer-wide SIP retention allowances.
package sipretentionconfig

import (
	"fmt"
	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/spf13/viper"
)

type Limits struct{ PayloadBytes, MetadataBytes uint64 }

func Read(v *viper.Viper) (Limits, error) {
	limits := Limits{}
	for _, setting := range []struct {
		spec   cmdutil.Uint64Setting
		target *uint64
	}{
		{cmdutil.Uint64Setting{Key: "voip.sip_retained_payload_bytes", Environment: "LIPPYCAT_VOIP_SIP_RETAINED_PAYLOAD_BYTES", Default: sipretention.DefaultPayloadBytes}, &limits.PayloadBytes},
		{cmdutil.Uint64Setting{Key: "voip.sip_retained_metadata_bytes", Environment: "LIPPYCAT_VOIP_SIP_RETAINED_METADATA_BYTES", Default: sipretention.DefaultMetadataBytes}, &limits.MetadataBytes},
	} {
		value, err := setting.spec.Resolve(v, nil)
		if err != nil {
			return Limits{}, err
		}
		if value == 0 {
			return Limits{}, fmt.Errorf("%s must be positive", setting.spec.Key)
		}
		*setting.target = value
	}
	return limits, nil
}
