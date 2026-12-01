package hunterconfig

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

var HTTPPortsSetting = cmdutil.StringSetting{Key: "hunter.http.ports", Flag: "http-port", Environment: "LIPPYCAT_HUNTER_HTTP_PORTS", Default: "80,8080,8000,3000,8888"}
var HTTPMaxSessionsSetting = cmdutil.CountSetting{Key: "hunter.http.max_sessions", Flag: "http-max-sessions", Environment: "LIPPYCAT_HUNTER_HTTP_MAX_SESSIONS", Default: 1000}

type HTTPResources struct {
	Ports       []int
	MaxSessions int
	Sources     map[string]cmdutil.SettingSource
}

// ResolveHTTPResources selects the ports and session limit used by the dedicated HTTP hunter.
func ResolveHTTPResources(v *viper.Viper, flags *pflag.FlagSet) (HTTPResources, error) {
	requested, portsSource, err := HTTPPortsSetting.ResolveWithSource(v, flags)
	if err != nil {
		return HTTPResources{}, err
	}
	ports, err := parseHTTPPorts(requested)
	if err != nil {
		return HTTPResources{}, err
	}
	sessions, sessionsSource, err := HTTPMaxSessionsSetting.ResolveWithSource(v, flags)
	if err != nil {
		return HTTPResources{}, err
	}
	if sessions <= 0 {
		return HTTPResources{}, fmt.Errorf("%s must be positive", HTTPMaxSessionsSetting.Key)
	}
	return HTTPResources{
		Ports: ports, MaxSessions: sessions,
		Sources: map[string]cmdutil.SettingSource{
			HTTPPortsSetting.Key:       portsSource,
			HTTPMaxSessionsSetting.Key: sessionsSource,
		},
	}, nil
}

func parseHTTPPorts(text string) ([]int, error) {
	invalid := func() ([]int, error) {
		return nil, fmt.Errorf("%s must contain distinct decimal ports from 1 through 65535", HTTPPortsSetting.Key)
	}
	if strings.Count(text, ",") >= 65535 {
		return invalid()
	}
	parts := strings.Split(text, ",")
	result := make([]int, 0, len(parts))
	seen := make(map[int]bool, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" || strings.ContainsFunc(part, func(r rune) bool { return r < '0' || r > '9' }) {
			return invalid()
		}
		port, err := strconv.ParseUint(part, 10, 16)
		if err != nil || port == 0 || seen[int(port)] {
			return invalid()
		}
		result = append(result, int(port))
		seen[int(port)] = true
	}
	return result, nil
}
