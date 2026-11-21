package hunterconfig

import (
	"fmt"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/cmdutil"
)

// Report contains only this fixed resource allowlist. It is a local resolved
// configuration projection, not a report of an attached backend or remote node.
type Report struct {
	Version   int        `json:"version"`
	Role      string     `json:"role"`
	Source    string     `json:"source"`
	Resources []Resource `json:"resources"`
}
type Backend struct {
	Availability string `json:"availability"`
	Reason       string `json:"reason"`
}
type Resource struct {
	Key           string                `json:"key"`
	Requested     any                   `json:"requested"`
	RequestedUnit string                `json:"requested_unit"`
	Effective     any                   `json:"effective"`
	Unit          string                `json:"unit"`
	Scope         string                `json:"scope"`
	Status        string                `json:"status"`
	Source        cmdutil.SettingSource `json:"source"`
	Backend       *Backend              `json:"backend,omitempty"`
}

func (r Resources) Report(source string) (Report, error) {
	if source != "live" && source != "offline" {
		return Report{}, fmt.Errorf("hunter resource source must be live or offline")
	}
	report := Report{Version: 1, Role: "hunter", Source: source}
	add := func(key string, requested, effective any, requestedUnit, unit, scope string, liveOnly, active bool) {
		status := "active"
		if !active {
			status = "inactive"
			effective = nil
		}
		if liveOnly && source == "offline" {
			status = "inapplicable"
			effective = nil
		}
		provenance := r.sources[key]
		if provenance == "" {
			provenance = cmdutil.SourceViper
		}
		item := Resource{Key: key, Requested: requested, RequestedUnit: requestedUnit, Effective: effective, Unit: unit, Scope: scope, Status: status, Source: provenance}
		if liveOnly {
			if source == "live" {
				item.Backend = &Backend{Availability: "unavailable", Reason: "capture_not_started"}
			} else {
				item.Backend = &Backend{Availability: "inapplicable", Reason: "offline_source"}
			}
		}
		report.Resources = append(report.Resources, item)
	}
	sip := r.SIPBufferSize
	if sip == 0 {
		sip = r.BufferSize
	}
	queue := r.BatchQueueSize
	if queue == 0 {
		queue = 1000
	}
	kernel := r.KernelBufferBytes
	if kernel <= 0 {
		kernel = pcaptypes.DefaultPcapBufferSize
	}
	timeout, err := pcaptypes.ResolveReadTimeout(r.ReadTimeoutMS)
	if err != nil {
		return Report{}, err
	}
	disk := uint64(r.DiskMaxMB) * 1024 * 1024
	if disk == 0 {
		disk = 1 << 30
	}
	add(BufferSetting.Key, r.BufferSize, r.BufferSize, "packets", "packets", "regular_input_lane", false, true)
	add(SIPSetting.Key, r.SIPBufferSize, sip, "packets", "packets", "sip_priority_input_lane", false, true)
	add(BatchSetting.Key, r.BatchSize, r.BatchSize, "packet_products", "packet_products", "forwarding_batch", false, true)
	add(BatchTimeoutSetting.Key, int64(r.BatchTimeout/time.Millisecond), int64(r.BatchTimeout/time.Millisecond), "milliseconds", "milliseconds", "forwarding_batch", false, true)
	add(BatchQueueSetting.Key, r.BatchQueueSize, queue, "batches", "batches", "capture_forwarding_queue", false, true)
	add(SlowIntervalSetting.Key, int64(r.SlowInterval/time.Millisecond), int64(r.SlowInterval/time.Millisecond), "milliseconds", "milliseconds", "sender_slow_admission", false, true)
	add(SnaplenSetting.Key, r.Snaplen, r.Snaplen, "bytes", "bytes", "live_capture_backend", true, true)
	add(PCAPBufferSetting.Key, r.KernelBufferBytes, kernel, "bytes", "bytes", "per_live_capture_handle", true, true)
	add(ReadTimeoutSetting.Key, r.ReadTimeoutMS, int64(timeout/time.Millisecond), "milliseconds", "milliseconds", "per_live_capture_handle", true, true)
	add(CapturePayloadSetting.Key, r.CapturePayloadBytes, r.CapturePayloadBytes, "bytes", "bytes", "source_admission_lanes_merger_inflight", false, true)
	add(ForwardingPayloadSetting.Key, r.ForwardingPayloadBytes, r.ForwardingPayloadBytes, "bytes", "bytes", "queue_batch_sender_payload", false, true)
	add(DiskEnabledSetting.Key, r.DiskEnabled, r.DiskEnabled, "boolean", "boolean", "generation_disk_overflow", false, true)
	add(DiskBufferSetting.Key, r.DiskMaxMB, disk, "MiB", "bytes", "generation_disk_overflow", false, r.DiskEnabled)
	sipPriority := r.SIPPriority.Config
	add(SIPPromotionFlowsSetting.Key, sipPriority.PromotionMaxFlows, sipPriority.PromotionMaxFlows, "flows", "flows", "producer_bidirectional_sip_promotions", false, true)
	add(SIPPromotionIdleSetting.Key, sipPriority.PromotionIdleTimeout.String(), int64(sipPriority.PromotionIdleTimeout), "Go_duration", "nanoseconds", "producer_bidirectional_sip_promotions", false, true)
	add(SIPPortHintsSetting.Key, sipPriority.PortHints, sipPriority.PortHints, "boolean", "boolean", "sip_scheduling_only", false, true)
	add(SIPPartialHintsSetting.Key, sipPriority.PartialPrefixHints, sipPriority.PartialPrefixHints, "boolean", "boolean", "sip_scheduling_only", false, true)
	add(SIPCleartextPortsSetting.Key, append([]string{}, r.SIPPriority.RequestedPorts...), append([]uint16{}, sipPriority.CleartextPorts...), "decimal_port_strings", "ports", "optional_cleartext_sip_port_hints", false, sipPriority.PortHints)
	for _, family := range []struct {
		name, scope, datagramScope               string
		datagrams, fragments, bytes, perDatagram int
		age                                      time.Duration
	}{
		{"ipv4_defrag", "per_ipv4_reassembler", "per_ipv4_datagram", r.IPv4Defrag.MaxDatagrams, r.IPv4Defrag.MaxFragments, r.IPv4Defrag.MaxPayloadBytes, r.IPv4Defrag.MaxFragmentsPerDatagram, r.IPv4Defrag.StaleAge},
		{"ipv6_defrag", "shared_ipv6_pool", "per_ipv6_datagram", r.IPv6Defrag.MaxDatagrams, r.IPv6Defrag.MaxFragments, r.IPv6Defrag.MaxPayloadBytes, r.IPv6Defrag.MaxFragmentsPerDatagram, r.IPv6Defrag.StaleAge},
	} {
		add(family.name+".max_datagrams", family.datagrams, family.datagrams, "datagrams", "datagrams", family.scope, false, true)
		add(family.name+".max_fragments", family.fragments, family.fragments, "fragments", "fragments", family.scope, false, true)
		add(family.name+".max_payload_bytes", family.bytes, family.bytes, "bytes", "bytes", family.scope, false, true)
		add(family.name+".max_fragments_per_datagram", family.perDatagram, family.perDatagram, "fragments", "fragments", family.datagramScope, false, true)
		add(family.name+".stale_age", family.age.String(), int64(family.age), "Go_duration", "nanoseconds", family.scope, false, true)
	}
	add("ipv4_defrag.sweep_interval", r.IPv4Defrag.SweepInterval.String(), int64(r.IPv4Defrag.SweepInterval), "Go_duration", "nanoseconds", "per_ipv4_reassembler", false, true)
	add(ShutdownDrainTimeoutSetting.Key, int64(r.Shutdown.DrainTimeout/time.Millisecond), int64(r.Shutdown.DrainTimeout/time.Millisecond), "milliseconds", "milliseconds", "hunter_run_shutdown_drain_subbudget", false, true)
	add(ShutdownTimeoutSetting.Key, int64(r.Shutdown.Timeout/time.Millisecond), int64(r.Shutdown.Timeout/time.Millisecond), "milliseconds", "milliseconds", "hunter_run_shutdown_total_budget", false, true)
	return report, nil
}
