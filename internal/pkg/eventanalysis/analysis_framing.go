package eventanalysis

import "github.com/google/gopacket"

func (r *Runtime) retainedFramingFlow(flow gopacket.Flow) bool {
	if r.httpRetention != nil {
		return r.configuredHTTPFlow(flow)
	}
	return r.dnsRetention != nil && r.configuredDNSFlow(flow)
}
func (r *Runtime) framingWorkspace() uint64 {
	if r.httpRetention != nil {
		return r.httpWorkspace
	}
	return 0 // DNS reserves decode workspace per complete message, before allocation.
}
func (r *Runtime) refuseFramingContinuity() {
	if r.httpRetention != nil {
		r.httpRequireSYN = true
	}
	if r.dnsRetention != nil {
		r.dnsRequireSYN = true
	}
}
func (r *Runtime) requiresFramingSYN() bool {
	return r.httpRetention != nil && r.httpRequireSYN || r.dnsRetention != nil && r.dnsRequireSYN
}
