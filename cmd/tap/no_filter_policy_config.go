//go:build tap || all

package tap

import (
	"context"
	"fmt"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/hunter"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

var tapNoFilterPolicySetting = cmdutil.StringSetting{
	Key: "tap.no_filter_policy", Flag: "no-filter-policy", Environment: "LIPPYCAT_TAP_NO_FILTER_POLICY",
	Default: string(hunter.NoFilterPolicyDeny), EnvironmentPrefix: "LIPPYCAT",
}

type tapNoFilterPolicyKey struct{}

func resolveTapNoFilterPolicy(v *viper.Viper, flags *pflag.FlagSet) (hunter.NoFilterPolicy, error) {
	value, err := tapNoFilterPolicySetting.Resolve(v, flags)
	policy := hunter.NoFilterPolicy(value)
	if err != nil || policy != hunter.NoFilterPolicyAllow && policy != hunter.NoFilterPolicyDeny {
		return "", fmt.Errorf("%s must be allow or deny", tapNoFilterPolicySetting.Key)
	}
	return policy, nil
}

func prepareTapNoFilterPolicy(cmd *cobra.Command) error {
	policy, err := resolveTapNoFilterPolicy(viper.GetViper(), filterStoreFlags)
	if err != nil {
		return err
	}
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	cmd.SetContext(context.WithValue(ctx, tapNoFilterPolicyKey{}, policy))
	return nil
}

func tapPreparedNoFilterPolicy(cmd *cobra.Command) hunter.NoFilterPolicy {
	if ctx := cmd.Context(); ctx != nil {
		if policy, ok := ctx.Value(tapNoFilterPolicyKey{}).(hunter.NoFilterPolicy); ok {
			return policy
		}
	}
	return ""
}
