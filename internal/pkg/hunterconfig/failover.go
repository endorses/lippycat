package hunterconfig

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
	FailoverAttemptTimeoutKey  = "hunter.failover.attempt_timeout"
	FailoverAttemptTimeoutFlag = "processor-attempt-timeout"
	FailoverRetryInitialKey    = "hunter.failover.retry_initial"
	FailoverRetryMaxKey        = "hunter.failover.retry_max"
)

var FailoverReconnectAttemptsSetting = cmdutil.CountSetting{
	Key: "hunter.failover.reconnect_attempts", Flag: "processor-reconnect-attempts",
	Default: failover.DefaultConfig().ReconnectAttempts,
}

// ResolveFailoverLimits selects the same checked selector settings for startup
// and local inspection without reading configured destinations or credentials.
func ResolveFailoverLimits(v *viper.Viper, flags *pflag.FlagSet) (failover.Config, map[string]cmdutil.SettingSource, error) {
	config := failover.DefaultConfig()
	sources := make(map[string]cmdutil.SettingSource)
	for _, field := range []struct {
		key, flag string
		target    *time.Duration
	}{
		{FailoverAttemptTimeoutKey, FailoverAttemptTimeoutFlag, &config.AttemptTimeout},
		{FailoverRetryInitialKey, "", &config.RetryInitial},
		{FailoverRetryMaxKey, "", &config.RetryMax},
	} {
		raw, source, err := failoverValue(v, flags, field.key, field.flag)
		if err != nil {
			return failover.Config{}, nil, err
		}
		sources[field.key] = source
		if source == cmdutil.SourceDefault {
			continue
		}
		var duration time.Duration
		switch value := raw.(type) {
		case time.Duration:
			duration = value
		case string:
			duration, err = time.ParseDuration(value)
		}
		if err != nil || duration <= 0 {
			return failover.Config{}, nil, fmt.Errorf("%s must be a positive duration with units", field.key)
		}
		*field.target = duration
	}
	retries := FailoverReconnectAttemptsSetting
	raw, source, err := failoverValue(v, flags, retries.Key, retries.Flag)
	if err != nil {
		return failover.Config{}, nil, err
	}
	sources[retries.Key] = source
	if source != cmdutil.SourceDefault {
		config.ReconnectAttempts, err = retries.Parse(raw)
		if err != nil {
			return failover.Config{}, nil, err
		}
	}
	config, err = failover.NormalizeConfig(config)
	return config, sources, err
}

func failoverValue(v *viper.Viper, flags *pflag.FlagSet, key, flag string) (any, cmdutil.SettingSource, error) {
	if flags != nil && flag != "" && flags.Changed(flag) {
		return flags.Lookup(flag).Value.String(), cmdutil.SourceFlag, nil
	}
	environment := "LIPPYCAT_" + strings.ToUpper(strings.ReplaceAll(key, ".", "_"))
	if value, present := os.LookupEnv(environment); present {
		return value, cmdutil.SourceEnvironment, nil
	}
	value, present, err := cmdutil.SelectedNativeSetting(v, key)
	if err != nil || present && value == nil {
		return nil, cmdutil.SourceViper, fmt.Errorf("%s must have a non-null value in a configuration object", key)
	}
	if present {
		return value, cmdutil.SourceViper, nil
	}
	if v.IsSet(key) {
		return v.Get(key), cmdutil.SourceViper, nil
	}
	return nil, cmdutil.SourceDefault, nil
}
