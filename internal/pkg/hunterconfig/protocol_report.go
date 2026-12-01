package hunterconfig

import (
	"github.com/endorses/lippycat/internal/pkg/eventanalysis"
	"github.com/endorses/lippycat/internal/pkg/radiusconfig"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

// ResolveDNS applies the dedicated DNS startup limits to local diagnostics.
func ResolveDNS(v *viper.Viper, flags *pflag.FlagSet) (Resources, error) {
	r, err := Resolve(v, flags)
	if err != nil {
		return Resources{}, err
	}
	dns, err := ResolveDNSResources(v, flags)
	if err != nil {
		return Resources{}, err
	}
	if err := dns.ValidateAnalysisPorts(v, flags); err != nil {
		return Resources{}, err
	}
	if err := dns.ValidateForForwarding(v, flags, r.forwardMode.effective); err != nil {
		return Resources{}, err
	}
	r.dns = &dns
	for key, source := range dns.Sources {
		r.sources[key] = source
	}
	return r, nil
}

// ResolveHTTP adds the dedicated HTTP port, framing, and retention settings.
func ResolveHTTP(v *viper.Viper, flags *pflag.FlagSet) (Resources, error) {
	r, err := Resolve(v, flags)
	if err != nil {
		return Resources{}, err
	}
	http, err := ResolveHTTPResources(v, flags)
	if err != nil {
		return Resources{}, err
	}
	if r.forwardMode.effective == "events" {
		ports := make([]uint16, len(http.Ports))
		for i, port := range http.Ports {
			ports[i] = uint16(port)
		}
		parser := eventanalysis.HTTPConfig{
			Ports: ports, MaxHeaderBytes: http.MaxHeaderBytes, CaptureBody: http.CaptureBody,
			MaxBodySize: http.MaxBodySize, MaxRetainedBytes: uint64(http.BufferBytes),
		}
		if err := parser.Validate(); err != nil {
			return Resources{}, err
		}
	}
	r.http = &http
	for key, source := range http.Sources {
		r.sources[key] = source
	}
	return r, nil
}

// ResolveRADIUS adds capture ports and ordinary transaction association limits.
func ResolveRADIUS(v *viper.Viper, flags *pflag.FlagSet) (Resources, error) {
	r, err := Resolve(v, flags)
	if err != nil {
		return Resources{}, err
	}
	radius, err := radiusconfig.ResolveResources(v, flags)
	if err != nil {
		return Resources{}, err
	}
	r.radius = &radius
	for key, source := range radius.Sources {
		r.sources[key] = source
	}
	return r, nil
}

// ResolveTLS applies the dedicated TLS capture settings to local diagnostics.
func ResolveTLS(v *viper.Viper, flags *pflag.FlagSet) (Resources, error) {
	r, err := Resolve(v, flags)
	if err != nil {
		return Resources{}, err
	}
	ports, source, err := ResolveTLSPorts(v, flags)
	if err != nil {
		return Resources{}, err
	}
	if r.forwardMode.effective == "events" {
		fallback, err := EventFallbackSetting.Resolve(v, flags)
		if err != nil {
			return Resources{}, err
		}
		if err := ValidateTLSForwarding(r.forwardMode.effective, fallback); err != nil {
			return Resources{}, err
		}
	} else if err := TLSNativePacketProcessorConfig(ports, r.reassembly.MaxRetainedBytes).Validate(); err != nil {
		return Resources{}, err
	}
	r.tlsPorts, r.sources[TLSPortsSetting.Key] = ports, source
	return r, nil
}
