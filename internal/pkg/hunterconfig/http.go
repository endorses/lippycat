package hunterconfig

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/http"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

var HTTPPortsSetting = cmdutil.StringSetting{Key: "hunter.http.ports", Flag: "http-port", Environment: "LIPPYCAT_HUNTER_HTTP_PORTS", EnvironmentPrefix: "LIPPYCAT", Default: "80,8080,8000,3000,8888"}
var HTTPMaxSessionsSetting = cmdutil.CountSetting{Key: "hunter.http.max_sessions", Flag: "http-max-sessions", Environment: "LIPPYCAT_HUNTER_HTTP_MAX_SESSIONS", EnvironmentPrefix: "LIPPYCAT", Default: 1000}

var HTTPCaptureBodySetting = cmdutil.BoolSetting{Key: "hunter.http.capture_body", Flag: "capture-body", Environment: "LIPPYCAT_HUNTER_HTTP_CAPTURE_BODY", EnvironmentPrefix: "LIPPYCAT"}
var HTTPMaxBodySizeSetting = cmdutil.CountSetting{Key: "hunter.http.max_body_size", Flag: "max-body-size", Environment: "LIPPYCAT_HUNTER_HTTP_MAX_BODY_SIZE", EnvironmentPrefix: "LIPPYCAT", Default: 65536}
var HTTPBufferBytesSetting = cmdutil.CountSetting{Key: "hunter.http.buffer_bytes", Flag: "http-buffer-bytes", Environment: "LIPPYCAT_HUNTER_HTTP_BUFFER_BYTES", EnvironmentPrefix: "LIPPYCAT", Default: 64 << 20}
var HTTPMaxHeaderBytesSetting = cmdutil.CountSetting{Key: "hunter.http.max_header_bytes", Flag: "http-max-header-bytes", Environment: "LIPPYCAT_HUNTER_HTTP_MAX_HEADER_BYTES", EnvironmentPrefix: "LIPPYCAT", Default: http.DefaultMaxHeaderBytes}

type HTTPResources struct {
	Ports                                    []int
	MaxSessions                              int
	CaptureBody                              bool
	MaxBodySize, BufferBytes, MaxHeaderBytes int
	Sources                                  map[string]cmdutil.SettingSource
}

// ResolveHTTPResources selects the ports, framing and retention settings shared
// by the dedicated HTTP hunter and its effective configuration report.
func ResolveHTTPResources(v *viper.Viper, flags *pflag.FlagSet) (HTTPResources, error) {
	requested, portsSource, err := HTTPPortsSetting.ResolveWithSource(v, flags)
	if err != nil {
		return HTTPResources{}, err
	}
	ports, err := parseHTTPPorts(requested)
	if err != nil {
		return HTTPResources{}, err
	}
	r := HTTPResources{Ports: ports, Sources: map[string]cmdutil.SettingSource{HTTPPortsSetting.Key: portsSource}}
	resolveCount := func(setting cmdutil.CountSetting, target *int) error {
		value, source, err := setting.ResolveWithSource(v, flags)
		if err != nil {
			return err
		}
		if value <= 0 {
			return fmt.Errorf("%s must be positive", setting.Key)
		}
		*target, r.Sources[setting.Key] = value, source
		return nil
	}
	if err := resolveCount(HTTPMaxSessionsSetting, &r.MaxSessions); err != nil {
		return HTTPResources{}, err
	}
	r.CaptureBody, r.Sources[HTTPCaptureBodySetting.Key], err = HTTPCaptureBodySetting.ResolveWithSource(v, flags)
	if err != nil {
		return HTTPResources{}, err
	}
	for _, field := range []struct {
		setting cmdutil.CountSetting
		target  *int
	}{
		{HTTPMaxBodySizeSetting, &r.MaxBodySize},
		{HTTPBufferBytesSetting, &r.BufferBytes},
		{HTTPMaxHeaderBytesSetting, &r.MaxHeaderBytes},
	} {
		if err := resolveCount(field.setting, field.target); err != nil {
			return HTTPResources{}, err
		}
	}
	return r, nil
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
