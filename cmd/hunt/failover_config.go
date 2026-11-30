//go:build hunter || all

package hunt

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/failover"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

const (
	hunterProcessorKey         = "hunter.processor_addr"
	hunterProcessorsKey        = "hunter.processors"
	hunterAttemptTimeoutKey    = "hunter.failover.attempt_timeout"
	hunterReconnectAttemptsKey = "hunter.failover.reconnect_attempts"
	hunterRetryInitialKey      = "hunter.failover.retry_initial"
	hunterRetryMaxKey          = "hunter.failover.retry_max"
)

var hunterReconnectAttempts = cmdutil.CountSetting{
	Key: hunterReconnectAttemptsKey, Flag: "processor-reconnect-attempts", Default: failover.DefaultConfig().ReconnectAttempts,
}

func hunterFailoverEnvironment(key string) string {
	return "LIPPYCAT_" + strings.ToUpper(strings.ReplaceAll(key, ".", "_"))
}

func registerHunterFailoverFlags(v *viper.Viper, flags *pflag.FlagSet) error {
	flags.StringSlice("processors", nil, "Ordered processor addresses (comma-separated; one active connection)")
	flags.Duration("processor-attempt-timeout", failover.DefaultConfig().AttemptTimeout, "Deadline for each processor connection setup attempt")
	var attempts int
	cmdutil.RegisterCountFlag(flags, &attempts, hunterReconnectAttempts, "", "Retries of the active processor before trying another (0 = advance immediately)")
	for key, name := range map[string]string{
		hunterProcessorKey: "processor", hunterProcessorsKey: "processors", hunterAttemptTimeoutKey: "processor-attempt-timeout", hunterReconnectAttemptsKey: hunterReconnectAttempts.Flag,
	} {
		if err := v.BindPFlag(key, flags.Lookup(name)); err != nil {
			return fmt.Errorf("bind %s: %w", key, err)
		}
	}
	for _, key := range []string{hunterProcessorKey, hunterProcessorsKey, hunterAttemptTimeoutKey, hunterReconnectAttemptsKey, hunterRetryInitialKey, hunterRetryMaxKey} {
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
	config := failover.DefaultConfig()
	for _, field := range []struct {
		key, flag string
		target    *time.Duration
	}{
		{hunterAttemptTimeoutKey, "processor-attempt-timeout", &config.AttemptTimeout},
		{hunterRetryInitialKey, "", &config.RetryInitial},
		{hunterRetryMaxKey, "", &config.RetryMax},
	} {
		value, err := resolveHunterFailoverDuration(v, flags, field.key, field.flag, *field.target)
		if err != nil {
			return nil, failover.Config{}, err
		}
		*field.target = value
	}
	attempts, provided, err := hunterFailoverValue(v, flags, hunterReconnectAttempts.Key, hunterReconnectAttempts.Flag)
	if err != nil {
		return nil, failover.Config{}, err
	}
	if provided {
		config.ReconnectAttempts, err = hunterReconnectAttempts.Parse(attempts)
		if err != nil {
			return nil, failover.Config{}, err
		}
	}
	config, err = failover.NormalizeConfig(config)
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

func resolveHunterFailoverDuration(v *viper.Viper, flags *pflag.FlagSet, key, flag string, fallback time.Duration) (time.Duration, error) {
	raw, present, err := hunterFailoverValue(v, flags, key, flag)
	if err != nil {
		return 0, err
	}
	if !present {
		return fallback, nil
	}
	var duration time.Duration
	switch value := raw.(type) {
	case time.Duration:
		duration = value
	case string:
		parsed, err := time.ParseDuration(value)
		if err == nil {
			duration = parsed
		}
	}
	if duration <= 0 {
		return 0, fmt.Errorf("%s must be a positive duration with units", key)
	}
	return duration, nil
}

func hunterFailoverValue(v *viper.Viper, flags *pflag.FlagSet, key, flag string) (any, bool, error) {
	if flags != nil && flag != "" && flags.Changed(flag) {
		return flags.Lookup(flag).Value.String(), true, nil
	}
	if text, present := os.LookupEnv(hunterFailoverEnvironment(key)); present {
		return text, true, nil
	}
	return selectedHunterFailoverValue(v, key)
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
