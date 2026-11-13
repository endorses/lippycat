//go:build hunter || all

package hunt

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/eventanalysis"
	"github.com/endorses/lippycat/internal/pkg/eventconfig"
	"github.com/endorses/lippycat/internal/pkg/hunter"
	tlscapture "github.com/endorses/lippycat/internal/pkg/tls"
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

func validateHunterTLSMode(v *viper.Viper, flags *pflag.FlagSet) error {
	effective, err := resolveHunterTLSConfig(v, flags)
	if err != nil {
		return err
	}
	mode, err := hunterForwardModeSetting.Resolve(v, flags)
	if err != nil {
		return err
	}
	if !strings.EqualFold(mode, "events") {
		retention, err := eventconfig.ResolveReassembly(v)
		if err != nil {
			return err
		}
		return effective.packetProcessorConfig(retention.MaxRetainedBytes).Validate()
	}
	fallback, err := eventFallbackSetting.Resolve(v, flags)
	if err != nil {
		return err
	}
	if fallback {
		return fmt.Errorf("TLS event selection does not support packet fallback")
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
