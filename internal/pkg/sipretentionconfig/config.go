// Package sipretentionconfig resolves the producer-wide SIP retention allowances.
package sipretentionconfig

import (
	"fmt"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/spf13/viper"
)

type Limits struct{ PayloadBytes, MetadataBytes uint64 }

const PayloadKey = "voip.sip_retained_payload_bytes"
const MetadataKey = "voip.sip_retained_metadata_bytes"

type Resolution struct {
	Limits
	PayloadSource, MetadataSource cmdutil.SettingSource
}

func Read(v *viper.Viper) (Limits, error) {
	r, err := Resolve(v)
	return r.Limits, err
}

func Resolve(v *viper.Viper) (Resolution, error) {
	var result Resolution
	for _, setting := range []struct {
		spec   cmdutil.Uint64Setting
		target *uint64
		source *cmdutil.SettingSource
	}{
		{cmdutil.Uint64Setting{Key: PayloadKey, Environment: "LIPPYCAT_VOIP_SIP_RETAINED_PAYLOAD_BYTES", Default: sipretention.DefaultPayloadBytes}, &result.PayloadBytes, &result.PayloadSource},
		{cmdutil.Uint64Setting{Key: MetadataKey, Environment: "LIPPYCAT_VOIP_SIP_RETAINED_METADATA_BYTES", Default: sipretention.DefaultMetadataBytes}, &result.MetadataBytes, &result.MetadataSource},
	} {
		value, source, err := setting.spec.ResolveWithSource(v, nil)
		if err != nil {
			return Resolution{}, err
		}
		if value == 0 {
			return Resolution{}, fmt.Errorf("%s must be positive", setting.spec.Key)
		}
		*setting.target = value
		*setting.source = source
	}
	return result, nil
}
