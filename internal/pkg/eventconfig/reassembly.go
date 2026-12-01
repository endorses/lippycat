package eventconfig

import (
	"fmt"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/spf13/viper"
)

// ReassemblyPolicy bounds shared generic TCP framing across all connections
// and capture scopes in one analysis runtime. Dedicated hunter TLS and tap
// TLS/DNS packet reconstruction use the same configured allowance for their
// native owners. Dedicated completed-message HTTP and hunter DNS profiles keep
// their independent existing retention configurations.
// Protocol-derived state and output queues have separate ownership bounds.
type ReassemblyPolicy struct {
	MaxRetainedBytes uint64
}

const (
	DefaultReassemblyRetainedBytes uint64 = 64 << 20
	ReassemblyMaxRetainedBytesKey         = "events.reassembly.max_retained_bytes"
)

func DefaultReassembly() ReassemblyPolicy {
	return ReassemblyPolicy{MaxRetainedBytes: DefaultReassemblyRetainedBytes}
}

// EffectiveReassembly preserves defaults for older embedded Config literals.
// An explicit pointer retains zero so validation rejects it rather than silently
// replacing a requested zero with the operational default.
func (c Config) EffectiveReassembly() ReassemblyPolicy {
	if c.Reassembly != nil {
		return *c.Reassembly
	}
	return DefaultReassembly()
}
func (r ReassemblyPolicy) Validate() error {
	if r.MaxRetainedBytes == 0 {
		return fmt.Errorf("%s must be positive", ReassemblyMaxRetainedBytesKey)
	}
	return nil
}

var reassemblyRetainedSetting = cmdutil.Uint64Setting{
	Key:         ReassemblyMaxRetainedBytesKey,
	Environment: "LIPPYCAT_EVENTS_REASSEMBLY_MAX_RETAINED_BYTES",
	Default:     DefaultReassemblyRetainedBytes,
}

// ResolveReassembly selects strict full-width unsigned decimal bytes from the
// exact environment variable, native selected configuration, or defaults. It
// performs no binding, file reads or runtime construction. This setting has no
// command flag; other event-policy fields retain their existing readers.
func ResolveReassembly(v *viper.Viper) (ReassemblyPolicy, error) {
	policy, _, err := ResolveReassemblyWithSource(v)
	return policy, err
}

// ResolveReassemblyWithSource reports the selected layer for configuration diagnostics.
func ResolveReassemblyWithSource(v *viper.Viper) (ReassemblyPolicy, cmdutil.SettingSource, error) {
	value, source, err := reassemblyRetainedSetting.ResolveWithSource(v, nil)
	if err != nil {
		return ReassemblyPolicy{}, source, err
	}
	policy := ReassemblyPolicy{MaxRetainedBytes: value}
	if err := policy.Validate(); err != nil {
		return ReassemblyPolicy{}, source, err
	}
	return policy, source, nil
}
