//go:build hunter || all

package hunt

import (
	"fmt"
	"os"
	"strings"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/failover"
	"github.com/endorses/lippycat/internal/pkg/hunterconfig"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

const (
	hunterProcessorKey  = "hunter.processor_addr"
	hunterProcessorsKey = "hunter.processors"
)

func hunterFailoverEnvironment(key string) string {
	return "LIPPYCAT_" + strings.ToUpper(strings.ReplaceAll(key, ".", "_"))
}

func registerHunterFailoverFlags(v *viper.Viper, flags *pflag.FlagSet) error {
	flags.StringSlice("processors", nil, "Ordered processor addresses (comma-separated; one active connection)")
	flags.Duration(hunterconfig.FailoverAttemptTimeoutFlag, failover.DefaultConfig().AttemptTimeout, "Deadline for each processor connection setup attempt")
	var attempts int
	cmdutil.RegisterCountFlag(flags, &attempts, hunterconfig.FailoverReconnectAttemptsSetting, "", "Retries of the active processor before trying another (0 = advance immediately)")
	for key, name := range map[string]string{
		hunterProcessorKey:                                "processor",
		hunterProcessorsKey:                               "processors",
		hunterconfig.FailoverAttemptTimeoutKey:            hunterconfig.FailoverAttemptTimeoutFlag,
		hunterconfig.FailoverReconnectAttemptsSetting.Key: hunterconfig.FailoverReconnectAttemptsSetting.Flag,
	} {
		if err := v.BindPFlag(key, flags.Lookup(name)); err != nil {
			return fmt.Errorf("bind %s: %w", key, err)
		}
	}
	for _, key := range []string{
		hunterProcessorKey, hunterProcessorsKey,
		hunterconfig.FailoverAttemptTimeoutKey, hunterconfig.FailoverReconnectAttemptsSetting.Key,
		hunterconfig.FailoverRetryInitialKey, hunterconfig.FailoverRetryMaxKey,
	} {
		if err := v.BindEnv(key, hunterFailoverEnvironment(key)); err != nil {
			return fmt.Errorf("bind %s environment: %w", key, err)
		}
	}
	return nil
}

func resolveHunterFailover(v *viper.Viper, flags *pflag.FlagSet) ([]failover.Endpoint, failover.Config, error) {
	endpoints, err := resolveHunterProcessorSelectors(v, flags)
	if err != nil {
		return nil, failover.Config{}, err
	}
	config, _, err := hunterconfig.ResolveFailoverLimits(v, flags)
	if err != nil {
		return nil, failover.Config{}, err
	}
	return endpoints, config, nil
}

func resolveHunterProcessorSelectors(v *viper.Viper, flags *pflag.FlagSet) ([]failover.Endpoint, error) {
	var scalar, list any
	var scalarSet, listSet bool
	var err error
	if flags != nil {
		scalarSet, listSet = flags.Changed("processor"), flags.Changed("processors")
	}
	if scalarSet || listSet {
		if scalarSet && listSet {
			return nil, fmt.Errorf("cannot use both --processor and --processors")
		}
		if scalarSet {
			scalar, err = flags.GetString("processor")
		} else {
			list, err = flags.GetStringSlice("processors")
		}
		if err != nil {
			return nil, err
		}
	} else {
		scalarEnv, scalarPresent := os.LookupEnv(hunterFailoverEnvironment(hunterProcessorKey))
		listEnv, listPresent := os.LookupEnv(hunterFailoverEnvironment(hunterProcessorsKey))
		if scalarPresent || listPresent {
			scalar, scalarSet = scalarEnv, scalarPresent
			list, listSet = strings.Split(listEnv, ","), listPresent
		} else {
			scalar, scalarSet, err = selectedHunterFailoverValue(v, hunterProcessorKey)
			if err != nil {
				return nil, err
			}
			list, listSet, err = selectedHunterFailoverValue(v, hunterProcessorsKey)
			if err != nil {
				return nil, err
			}
		}
	}
	if scalarSet && listSet {
		return nil, fmt.Errorf("cannot configure both %s and %s at the same priority", hunterProcessorKey, hunterProcessorsKey)
	}
	if scalarSet {
		address, ok := scalar.(string)
		if !ok || strings.TrimSpace(address) == "" {
			return nil, fmt.Errorf("%s must be a non-empty address string", hunterProcessorKey)
		}
		return failover.NormalizeEndpoints(address, nil)
	}
	if listSet {
		endpoints, err := failover.ParseEndpoints(list)
		if err != nil {
			return nil, err
		}
		return failover.NormalizeEndpoints("", endpoints)
	}
	return nil, nil
}

func selectedHunterFailoverValue(v *viper.Viper, key string) (any, bool, error) {
	value, present, err := cmdutil.SelectedNativeSetting(v, key)
	if err != nil || present && value == nil {
		return nil, false, fmt.Errorf("%s must have a non-null value in a configuration object", key)
	}
	if present {
		return value, true, nil
	}
	if v.IsSet(key) {
		return v.Get(key), true, nil
	}
	return nil, false, nil
}
