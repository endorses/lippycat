package hunterconfig

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/eventanalysis"
	tlscapture "github.com/endorses/lippycat/internal/pkg/tls"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

var TLSPortsSetting = cmdutil.StringSetting{Key: "hunter.tls.ports", Flag: "tls-port", Environment: "LIPPYCAT_HUNTER_TLS_PORTS", EnvironmentPrefix: "LIPPYCAT", Default: "443"}

// ResolveTLSPorts selects and parses the TLS server ports for capture and diagnostics.
func ResolveTLSPorts(v *viper.Viper, flags *pflag.FlagSet) ([]uint16, cmdutil.SettingSource, error) {
	requested, source, err := TLSPortsSetting.ResolveWithSource(v, flags)
	if err != nil {
		return nil, source, err
	}
	ports, err := parseTLSPorts(requested)
	return ports, source, err
}

func parseTLSPorts(text string) ([]uint16, error) {
	invalid := func() ([]uint16, error) {
		return nil, fmt.Errorf("%s must contain distinct decimal ports from 1 through 65535", TLSPortsSetting.Key)
	}
	count := strings.Count(text, ",") + 1
	if count > 65535 {
		return invalid()
	}
	ports := make([]uint16, 0, count)
	seen := make(map[uint16]bool, count)
	for {
		part, rest, more := strings.Cut(text, ",")
		part = strings.TrimSpace(part)
		if part == "" || strings.ContainsFunc(part, func(r rune) bool { return r < '0' || r > '9' }) {
			return invalid()
		}
		port, err := strconv.ParseUint(part, 10, 16)
		if err != nil || port == 0 || seen[uint16(port)] {
			return invalid()
		}
		ports = append(ports, uint16(port))
		seen[uint16(port)] = true
		if !more {
			break
		}
		text = rest
	}
	return ports, nil
}

// ValidateTLSForwarding checks the completed-hello selection's event fallback policy.
func ValidateTLSForwarding(mode string, fallback bool) error {
	if mode == "events" && fallback {
		return fmt.Errorf("TLS event selection does not support packet fallback")
	}
	return nil
}

// TLSNativePacketProcessorConfig maps the shared reassembly allowance and fixed
// connection limits to the native TLS packet owner.
func TLSNativePacketProcessorConfig(ports []uint16, retainedBytes uint64) tlscapture.PacketProcessorConfig {
	return tlscapture.PacketProcessorConfig{
		MaxBytes:            retainedBytes,
		MaxSessions:         eventanalysis.DefaultMaxConnections,
		MaxAge:              eventanalysis.DefaultConnectionIdleTimeout,
		MaxApplicationBytes: eventanalysis.MaxReassembledApplicationBytes,
		Ports:               slices.Clone(ports),
	}
}
