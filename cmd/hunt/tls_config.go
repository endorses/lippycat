//go:build hunter || all

package hunt

import (
	"context"

	"github.com/endorses/lippycat/internal/pkg/eventconfig"
	"github.com/endorses/lippycat/internal/pkg/hunter"
	"github.com/endorses/lippycat/internal/pkg/hunterconfig"
	tlscapture "github.com/endorses/lippycat/internal/pkg/tls"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

type hunterTLSStartup struct {
	config hunter.Config
	ports  []int
	native *tlscapture.PacketProcessorConfig
}

func resolveHunterTLSStartup(flags *pflag.FlagSet, common hunterCommonConfig) (*hunterTLSStartup, error) {
	v := viper.GetViper()
	ports, _, err := hunterconfig.ResolveTLSPorts(v, flags)
	if err != nil {
		return nil, err
	}
	reassembly, err := eventconfig.ResolveReassembly(v)
	if err != nil {
		return nil, err
	}
	filterPorts := make([]int, len(ports))
	for i, port := range ports {
		filterPorts[i] = int(port)
	}
	startup := &hunterTLSStartup{ports: filterPorts}
	if common.ForwardMode != "events" {
		native := hunterconfig.TLSNativePacketProcessorConfig(ports, reassembly.MaxRetainedBytes)
		if err := native.Validate(); err != nil {
			return nil, err
		}
		startup.native = &native
	}
	filter := tlscapture.NewFilterBuilder().Build(tlscapture.FilterConfig{Ports: filterPorts, BaseFilter: common.BPFFilter})
	spec := protocolHunterConfigSpec("tls", filter)
	spec.eventReassembly = &reassembly
	config, err := buildHunterConfigChecked(spec, common)
	if err != nil {
		return nil, err
	}
	if err := hunterconfig.ValidateTLSForwarding(config.ForwardMode, config.EventFallbackToPackets); err != nil {
		return nil, err
	}
	if config.ForwardMode == "events" {
		config.TLSEvents = &hunter.TLSEventConfig{Ports: ports}
	}
	startup.config = config
	return startup, nil
}

type hunterTLSStartupKey struct{}
type hunterTLSStartupSlot struct{ candidate *hunterTLSStartup }

// Store the checked TLS startup through the command's preflight/debug boundary.
// Consume it in RunE so native capture uses the policy validated before debug.
func storeHunterTLSStartup(cmd *cobra.Command, candidate *hunterTLSStartup) {
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	if slot, ok := ctx.Value(hunterTLSStartupKey{}).(*hunterTLSStartupSlot); ok {
		slot.candidate = candidate
	} else if candidate != nil {
		cmd.SetContext(context.WithValue(ctx, hunterTLSStartupKey{}, &hunterTLSStartupSlot{candidate}))
	}
}

func takeHunterTLSStartup(cmd *cobra.Command) *hunterTLSStartup {
	if ctx := cmd.Context(); ctx != nil {
		if slot, ok := ctx.Value(hunterTLSStartupKey{}).(*hunterTLSStartupSlot); ok {
			candidate := slot.candidate
			slot.candidate = nil
			return candidate
		}
	}
	return nil
}
