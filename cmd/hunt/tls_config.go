//go:build hunter || all

package hunt

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/eventanalysis"
	"github.com/endorses/lippycat/internal/pkg/eventconfig"
	"github.com/endorses/lippycat/internal/pkg/hunter"
	tlscapture "github.com/endorses/lippycat/internal/pkg/tls"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

var hunterTLSPortsSetting = cmdutil.StringSetting{Key: "hunter.tls.ports", Flag: "tls-port", Environment: "LIPPYCAT_HUNTER_TLS_PORTS", Default: "443"}

type hunterTLSConfig struct{ Ports []int }

// resolveHunterTLSConfig selects one native string before validating its ports.
// Flags override the canonical environment variable, selected file and default.
// It does not publish programmatic overrides or initialize capture resources.
func resolveHunterTLSConfig(v *viper.Viper, flags *pflag.FlagSet) (hunterTLSConfig, error) {
	text, err := hunterTLSPortsSetting.Resolve(v, flags)
	if err != nil {
		return hunterTLSConfig{}, err
	}
	ports, err := parseHunterTLSPorts(text)
	if err != nil {
		return hunterTLSConfig{}, err
	}
	return hunterTLSConfig{Ports: ports}, nil
}

func parseHunterTLSPorts(text string) ([]int, error) {
	invalid := func() ([]int, error) {
		return nil, fmt.Errorf("%s must contain distinct decimal ports from 1 through 65535", hunterTLSPortsSetting.Key)
	}
	count := strings.Count(text, ",") + 1
	if count > 65535 {
		return invalid()
	}
	ports := make([]int, 0, count)
	seen := make(map[int]bool, count)
	for {
		part, rest, more := strings.Cut(text, ",")
		part = strings.TrimSpace(part)
		if part == "" || strings.ContainsFunc(part, func(r rune) bool { return r < '0' || r > '9' }) {
			return invalid()
		}
		port, err := strconv.ParseUint(part, 10, 16)
		if err != nil || port == 0 || seen[int(port)] {
			return invalid()
		}
		ports = append(ports, int(port))
		seen[int(port)] = true
		if !more {
			break
		}
		text = rest
	}
	return ports, nil
}

func (c hunterTLSConfig) applyForwardingConfig(config *hunter.Config) {
	if config.ForwardMode != "events" {
		return
	}
	ports := make([]uint16, len(c.Ports))
	for i, port := range c.Ports {
		ports[i] = uint16(port)
	}
	config.TLSEvents = &hunter.TLSEventConfig{Ports: ports}
}

type hunterTLSStartup struct {
	config hunter.Config
	ports  []int
	native *tlscapture.PacketProcessorConfig
}

func resolveHunterTLSStartup(flags *pflag.FlagSet, common hunterCommonConfig) (*hunterTLSStartup, error) {
	v := viper.GetViper()
	effective, err := resolveHunterTLSConfig(v, flags)
	if err != nil {
		return nil, err
	}
	reassembly, err := eventconfig.ResolveReassembly(v)
	if err != nil {
		return nil, err
	}
	startup := &hunterTLSStartup{ports: effective.Ports}
	if common.ForwardMode != "events" {
		native := effective.packetProcessorConfig(reassembly.MaxRetainedBytes)
		if err := native.Validate(); err != nil {
			return nil, err
		}
		startup.native = &native
	}
	filter := tlscapture.NewFilterBuilder().Build(tlscapture.FilterConfig{Ports: effective.Ports, BaseFilter: common.BPFFilter})
	spec := protocolHunterConfigSpec("tls", filter)
	spec.eventReassembly = &reassembly
	config, err := buildHunterConfigChecked(spec, common)
	if err != nil {
		return nil, err
	}
	if config.ForwardMode == "events" && config.EventFallbackToPackets {
		return nil, fmt.Errorf("TLS event selection does not support packet fallback")
	}
	effective.applyForwardingConfig(&config)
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

func (c hunterTLSConfig) packetProcessorConfig(bytes uint64) tlscapture.PacketProcessorConfig {
	ports := make([]uint16, len(c.Ports))
	for i, port := range c.Ports {
		ports[i] = uint16(port)
	}
	return tlscapture.PacketProcessorConfig{
		MaxBytes: bytes, MaxSessions: eventanalysis.DefaultMaxConnections,
		MaxAge:              eventanalysis.DefaultConnectionIdleTimeout,
		MaxApplicationBytes: eventanalysis.MaxReassembledApplicationBytes,
		Ports:               ports,
	}
}
