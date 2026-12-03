package hunterconfig

import (
	"fmt"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/eventconfig"
	"github.com/endorses/lippycat/internal/pkg/protocolcatalog"
	"github.com/endorses/lippycat/internal/pkg/sipretentionconfig"
	"github.com/endorses/lippycat/internal/pkg/voip/capturepolicy"
)

// Report contains only this fixed resource allowlist. It is a local resolved
// configuration projection, not a report of an attached backend or remote node.
type Report struct {
	Version   int        `json:"version"`
	Role      string     `json:"role"`
	Protocol  string     `json:"protocol,omitempty"`
	Source    string     `json:"source"`
	Resources []Resource `json:"resources"`
}
type Backend struct {
	Availability string `json:"availability"`
	Reason       string `json:"reason"`
}
type Resource struct {
	Key                           string                `json:"key"`
	Requested                     any                   `json:"requested"`
	RequestedUnit                 string                `json:"requested_unit"`
	Effective                     any                   `json:"effective"`
	Unit                          string                `json:"unit"`
	Scope                         string                `json:"scope"`
	Status                        string                `json:"status"`
	Source                        cmdutil.SettingSource `json:"source"`
	RegularInputPayloadLimitBytes *uint64               `json:"regular_input_payload_limit_bytes,omitempty"`
	Backend                       *Backend              `json:"backend,omitempty"`
}

func (r Resources) Report(source string) (Report, error) {
	if source != "live" && source != "offline" {
		return Report{}, fmt.Errorf("hunter resource source must be live or offline")
	}
	if err := r.validateTransportPolicy(source); err != nil {
		return Report{}, err
	}
	fallbackAvailable, err := r.eventFallbackAvailable(source)
	if err != nil {
		return Report{}, err
	}
	eventMode := r.forwardMode.effective == "events"
	diskAvailable := true
	if !eventMode {
		err := CheckPacketDiskOverflow(r.packetProfile.effective, source == "offline", r.tcpSIP != nil && r.preserveFragmentOriginals)
		if r.DiskEnabled && err != nil {
			return Report{}, err
		}
		diskAvailable = err == nil
	}
	report := Report{Version: 1, Role: "hunter", Source: source}
	add := func(key string, requested, effective any, requestedUnit, unit, scope, requiredSource string, active bool) *Resource {
		status := "active"
		if !active {
			status = "inactive"
			effective = nil
		}
		if requiredSource != "" && source != requiredSource {
			status = "inapplicable"
			effective = nil
		}
		provenance := r.sources[key]
		if provenance == "" {
			provenance = cmdutil.SourceViper
		}
		item := Resource{Key: key, Requested: requested, RequestedUnit: requestedUnit, Effective: effective, Unit: unit, Scope: scope, Status: status, Source: provenance}
		if requiredSource == "live" {
			if source == "live" {
				item.Backend = &Backend{Availability: "unavailable", Reason: "capture_not_started"}
			} else {
				item.Backend = &Backend{Availability: "inapplicable", Reason: "offline_source"}
			}
		}
		report.Resources = append(report.Resources, item)
		return &report.Resources[len(report.Resources)-1]
	}
	sip := r.SIPBufferSize
	if sip == 0 {
		sip = r.BufferSize
	}
	queue := r.BatchQueueSize
	if queue == 0 {
		queue = 1000
	}
	kernel, err := pcaptypes.ResolveKernelBufferBytes(r.KernelBufferBytes)
	if err != nil {
		return Report{}, err
	}
	timeout, err := pcaptypes.ResolveReadTimeout(r.ReadTimeoutMS)
	if err != nil {
		return Report{}, err
	}
	disk := uint64(r.DiskMaxMB) * 1024 * 1024
	if disk == 0 {
		disk = 1 << 30
	}
	add(BufferSetting.Key, r.BufferSize, r.BufferSize, "packets", "packets", "regular_input_lane", "", true)
	add(SIPSetting.Key, r.SIPBufferSize, sip, "packets", "packets", "sip_priority_input_lane", "", true)
	add(BatchSetting.Key, r.BatchSize, r.BatchSize, "packet_products", "packet_products", "forwarding_batch", "", true)
	add(BatchTimeoutSetting.Key, int64(r.BatchTimeout/time.Millisecond), int64(r.BatchTimeout/time.Millisecond), "milliseconds", "milliseconds", "forwarding_batch", "", true)
	add(BatchQueueSetting.Key, r.BatchQueueSize, queue, "batches", "batches", "capture_forwarding_queue", "", true)
	add(SlowIntervalSetting.Key, int64(r.SlowInterval/time.Millisecond), int64(r.SlowInterval/time.Millisecond), "milliseconds", "milliseconds", "sender_slow_admission", "", true)
	add(NoFilterPolicySetting.Key, r.NoFilterPolicy, r.NoFilterPolicy, "policy", "policy", "empty_application_selection", "", true)
	add("hunter.filter_policy.mode", r.filterPolicyMode, r.filterPolicyMode, "mode", "mode", "hunter_filter_authority", "", true)
	add(PromiscuousSetting.Key, r.Promiscuous, r.Promiscuous, "boolean", "boolean", "per_live_capture_handle", "live", true)
	esp := r.esp.Config
	add(ESPNullSetting.Key, esp.Explicit, esp.Explicit, "boolean", "boolean", "capture_esp_normalization", "", true)
	add(ESPHeuristicSetting.Key, r.esp.Heuristic, r.esp.Heuristic, "boolean", "boolean", "capture_esp_normalization", "", !esp.Explicit)
	add(ESPICVSetting.Key, esp.ICVSize, esp.ICVSize, "bytes", "bytes", "capture_esp_normalization", "", esp.Enabled)
	add(SnaplenSetting.Key, r.Snaplen, r.Snaplen, "bytes", "bytes", "live_capture_backend", "live", true)
	add(PCAPBufferSetting.Key, r.KernelBufferBytes, kernel, "bytes", "bytes", "per_live_capture_handle", "live", true)
	add(ReadTimeoutSetting.Key, r.ReadTimeoutMS, int64(timeout/time.Millisecond), "milliseconds", "milliseconds", "per_live_capture_handle", "live", true)
	capturePayload := add(CapturePayloadSetting.Key, r.CapturePayloadBytes, r.CapturePayloadBytes, "bytes", "bytes", "source_admission_lanes_merger_inflight", "", true)
	regularLimit := capture.RegularInputPayloadLimit(r.CapturePayloadBytes)
	capturePayload.RegularInputPayloadLimitBytes = &regularLimit
	add(ForwardingPayloadSetting.Key, r.ForwardingPayloadBytes, r.ForwardingPayloadBytes, "bytes", "bytes", "queue_batch_sender_payload", "", true)
	reassemblyScope := "shared_event_reassembly"
	if r.tlsPorts != nil && !eventMode {
		reassemblyScope = "hunter_tls_packet_retention"
	}
	add(eventconfig.ReassemblyMaxRetainedBytesKey, r.reassembly.MaxRetainedBytes, r.reassembly.MaxRetainedBytes, "bytes", "bytes", reassemblyScope, "", true)
	add("LIPPYCAT_PRODUCTION", r.transport.Production, r.transport.Production, "boolean", "boolean", "hunter_transport_policy", "", true)
	add("hunter.insecure", r.transport.Insecure, r.transport.Insecure, "boolean", "boolean", "hunter_processor_transport", "", true)
	add("hunter.tls.skip_verify", r.transport.SkipVerify, r.transport.SkipVerify, "boolean", "boolean", "hunter_processor_tls_server_verification", "", !r.transport.Insecure)
	add(FailoverAttemptTimeoutKey, r.failover.AttemptTimeout.String(), int64(r.failover.AttemptTimeout), "Go_duration", "nanoseconds", "processor_connection_attempt", "", true)
	add(FailoverReconnectAttemptsSetting.Key, r.failover.ReconnectAttempts, r.failover.ReconnectAttempts, "attempts", "attempts", "active_processor_reconnect", "", true)
	add(FailoverRetryInitialKey, r.failover.RetryInitial.String(), int64(r.failover.RetryInitial), "Go_duration", "nanoseconds", "per_processor_cooldown", "", true)
	add(FailoverRetryMaxKey, r.failover.RetryMax.String(), int64(r.failover.RetryMax), "Go_duration", "nanoseconds", "per_processor_cooldown", "", true)
	add(ForwardModeSetting.Key, r.forwardMode.requested, r.forwardMode.effective, "mode", "mode", "hunter_forwarding", "", true)
	add(EventDeliveryProfileSetting.Key, r.eventProfile.requested, r.eventProfile.effective, "profile", "profile", "hunter_event_forwarding", "", eventMode)
	fallback := add(EventFallbackSetting.Key, r.eventFallback, r.eventFallback, "boolean", "boolean", "event_negotiation_packet_fallback_permission", "", fallbackAvailable)
	if eventMode && !fallbackAvailable {
		fallback.Status = "inapplicable"
	}
	add(PacketDeliveryProfileSetting.Key, r.packetProfile.requested, r.packetProfile.effective, "profile", "profile", "hunter_packet_forwarding", "", !eventMode)
	add(PacketAckScopeSetting.Key, r.packetAckScope.requested, r.packetAckScope.effective, "receipt_scope", "receipt_scope", "hunter_reliable_packet_custody", "", r.packetSpool.active)
	voipContext := r.tcpSIP != nil
	addVoIPPreservation := func(key string, requested bool, scope string, active bool) *Resource {
		item := add(key, requested, requested, "boolean", "boolean", scope, "", active && voipContext)
		if !voipContext {
			item.Status = "unsupported"
		}
		return item
	}
	originalsTransport := !eventMode && !r.transport.Insecure && !r.transport.SkipVerify
	fragmentOriginalsAvailable := originalsTransport && (source != "live" || !r.DiskEnabled)
	addVoIPPreservation(PreserveFragmentOriginalsSetting.Key, r.preserveFragmentOriginals, "voip_fragment_capture", fragmentOriginalsAvailable)
	tcpScope := "voip_tcp_file_replay"
	if source == "live" {
		tcpScope = "voip_tcp_live_capture"
	}
	tcpOriginalsAvailable := originalsTransport && !r.DiskEnabled && !r.preserveFragmentOriginals
	tcpOriginals := addVoIPPreservation(PreserveTCPOriginalsSetting.Key, r.preserveTCPOriginals, tcpScope, tcpOriginalsAvailable && !r.preserveFragmentedTCPOriginals)
	if source == "live" && tcpOriginals.Status == "active" {
		tcpOriginals.Backend = &Backend{Availability: "unavailable", Reason: "capture_not_started"}
	}
	fragmentedTCP := addVoIPPreservation(PreserveFragmentedTCPOriginalsSetting.Key, r.preserveFragmentedTCPOriginals, tcpScope, tcpOriginalsAvailable)
	if source == "live" && fragmentedTCP.Status == "active" {
		fragmentedTCP.Backend = &Backend{Availability: "unavailable", Reason: "capture_not_started"}
	}
	add(EventSpoolBytesSetting.Key, r.EventSpoolMaxBytes, r.EventSpoolMaxBytes, "bytes", "bytes", "hunter_event_spool", "", eventMode)
	add(EventSpoolMaxAgeKey, r.EventSpoolMaxAge.String(), int64(r.EventSpoolMaxAge), "Go_duration", "nanoseconds", "hunter_event_spool", "", eventMode)
	add(EventSpoolExhaustionPolicySetting.Key, r.requestedSpoolPolicy, r.effectiveSpoolPolicy, "policy", "policy", "hunter_event_spool", "", eventMode)
	requested, effective := r.packetSpool.requested, r.packetSpool.Effective
	add(packetSpoolPrefix+"max_bytes", requested.MaxBytes, effective.MaxBytes, "bytes", "bytes", "hunter_packet_spool", "", r.packetSpool.active)
	add(packetSpoolPrefix+"max_record_bytes", requested.MaxRecordBytes, effective.MaxRecordBytes, "bytes", "bytes", "hunter_packet_spool", "", r.packetSpool.active)
	add(packetSpoolPrefix+"max_read_bytes", requested.MaxReadBytes, effective.MaxReadBytes, "bytes", "bytes", "hunter_packet_spool", "", r.packetSpool.active)
	add(packetSpoolPrefix+"max_age", requested.MaxAge.String(), int64(effective.MaxAge), "Go_duration", "nanoseconds", "hunter_packet_spool", "", r.packetSpool.active)
	add(packetSpoolPrefix+"max_records", requested.MaxRecords, effective.MaxRecords, "records", "records", "hunter_packet_spool", "", r.packetSpool.active)
	add(packetSpoolPrefix+"max_loss_ranges", requested.MaxLossRanges, effective.MaxLossRanges, "ranges", "ranges", "hunter_packet_spool", "", r.packetSpool.active)
	add(DiskEnabledSetting.Key, r.DiskEnabled, r.DiskEnabled, "boolean", "boolean", "generation_disk_overflow", "", diskAvailable)
	add(DiskBufferSetting.Key, r.DiskMaxMB, disk, "MiB", "bytes", "generation_disk_overflow", "", r.DiskEnabled)
	add("detector.max_flows", r.detector.MaxFlows, r.detector.MaxFlows, "flows", "flows", "protocol_detector", "", true)
	add("detector.max_cache_entries", r.detector.MaxCacheEntries, r.detector.MaxCacheEntries, "entries", "entries", "protocol_detector", "", true)
	add("detector.max_sip_ip_pairs", r.detector.MaxSIPIPPairs, r.detector.MaxSIPIPPairs, "ip_pairs", "ip_pairs", "protocol_detector", "", true)
	add(sipretentionconfig.PayloadKey, r.sipRetention.PayloadBytes, r.sipRetention.PayloadBytes, "bytes", "bytes", "producer_sip_retention", "", true)
	add(sipretentionconfig.MetadataKey, r.sipRetention.MetadataBytes, r.sipRetention.MetadataBytes, "bytes", "bytes", "producer_sip_retention", "", true)
	algorithm := string(r.patternAlgorithm)
	add(PatternAlgorithmSetting.Key, algorithm, algorithm, "algorithm", "algorithm", "hunter_sip_pattern_matching", "", true)
	var requestedBuffer any
	if r.patternBufferRequest != nil {
		requestedBuffer = *r.patternBufferRequest
	}
	patternBuffer := add(PatternBufferSetting.Key, requestedBuffer, nil, "MiB", "bytes", "hunter_sip_pattern_matching", "", false)
	patternBuffer.Status = "unsupported"
	if tcp := r.tcpSIP; tcp != nil {
		report.Protocol = "voip"
		sms := tcp.sms
		const smsPrefix = "hunter.voip.sms."
		assemble := tcp.signalling != capturepolicy.SignallingNone
		add(smsPrefix+"max_assemblies", sms.Assembly.MaxAssemblies, sms.Assembly.MaxAssemblies, "assemblies", "assemblies", "hunter_voip_sms_assembly", "", assemble)
		add(smsPrefix+"max_bytes", sms.Assembly.MaxBytes, sms.Assembly.MaxBytes, "bytes", "bytes", "hunter_voip_sms_assembly", "", assemble)
		add(smsPrefix+"max_segments", sms.Assembly.MaxSegments, sms.Assembly.MaxSegments, "segments", "segments", "per_multipart_sms", "", assemble)
		add(smsPrefix+"lifetime", sms.Assembly.Lifetime.String(), int64(sms.Assembly.Lifetime), "Go_duration", "nanoseconds", "hunter_voip_sms_retention", "", assemble)
		for _, field := range []struct {
			key, unit string
			limit     int
		}{{"max_pending_messages", "messages", sms.MaxPendingMessages}, {"max_pending_bytes", "bytes", sms.MaxPendingBytes}} {
			row := add(smsPrefix+field.key, field.limit, field.limit, field.unit, field.unit, "hunter_voip_sms_keyword_selection", "", assemble && sms.HasInlineKeywords)
			if assemble && !sms.HasInlineKeywords && sms.HasKeywordFile {
				row.Status = "conditional"
			}
		}
		add(VoIPUDPOnlySetting.Key, tcp.udpOnly, tcp.udpOnly, "boolean", "boolean", "hunter_voip_capture_transport", "", true)
		add(CallExpirationKey, tcp.callExpiration.String(), int64(tcp.callExpiration), "Go_duration", "nanoseconds", "hunter_voip_inactive_calls", "", true)
		ports := tcp.ports
		add(VoIPSIPPortsSetting.Key, ports.SIPPorts, append([]int{}, ports.Ports...), "port_list_text", "ports", "hunter_voip_sip_port_restriction", "", true)
		ranges := make([][2]int, 0, len(ports.Ranges))
		for _, portRange := range ports.Ranges {
			ranges = append(ranges, [2]int{portRange.Start, portRange.End})
		}
		add(VoIPRTPPortRangesSetting.Key, ports.RTPPortRanges, ranges, "port_range_list_text", "inclusive_port_pairs", "hunter_voip_rtp_port_restriction", "", true)
		// In packet mode even a UDP outer frame can carry a TCP analysis
		// view. The buffered factory enforces its limit on the admitted view.
		tcpEnabled := !eventMode || !tcp.udpOnly
		add(TCPSIPStreamLimitSetting.Key, tcp.streamLimit, tcp.streamLimit, "connections", "connections", "hunter_voip_buffered_tcp_connections", "", tcpEnabled)
		idle := add(TCPSIPIdleKey, time.Duration(tcp.idle).String(), int64(tcp.idle.Effective()), "Go_duration", "nanoseconds", "hunter_voip_live_tcp_sip_reader_after_data", "", tcpEnabled)
		// The recorded-time assembler owns replay retention; a replay parser
		// has no wall read timer. This is independent of backend measurements.
		if source == "offline" {
			idle.Status, idle.Effective = "inapplicable", nil
		}
	}
	if mail := r.email; mail != nil {
		report.Protocol = "email"
		add(EmailProtocolSetting.Key, mail.Protocol, mail.Protocol, "protocol", "protocol", "hunter_email_protocols", "", true)
		for _, field := range []struct {
			key, protocol string
			ports         []uint16
		}{
			{EmailSMTPPortsSetting.Key, "smtp", mail.SMTPPorts},
			{EmailIMAPPortsSetting.Key, "imap", mail.IMAPPorts},
			{EmailPOP3PortsSetting.Key, "pop3", mail.POP3Ports},
		} {
			ports := append([]uint16{}, field.ports...)
			add(field.key, ports, ports, "ports", "ports", "hunter_email_server_ports", "", mail.ProtocolActive(field.protocol))
		}
		bodyPreviewSupported := mail.ProtocolActive("smtp") || mail.ProtocolActive("pop3")
		add(EmailCaptureBodySetting.Key, mail.CaptureBody, mail.CaptureBody, "boolean", "boolean", "hunter_email_body_preview", "", bodyPreviewSupported)
		add(EmailMaxBodySizeSetting.Key, mail.MaxBodySize, mail.MaxBodySize, "bytes", "bytes", "per_email_body_preview", "", bodyPreviewSupported && mail.CaptureBody)
	}
	if dns := r.dns; dns != nil {
		report.Protocol = "dns"
		ports := append([]uint16{}, dns.Ports...)
		add(DNSPortsSetting.Key, ports, ports, "ports", "ports", "hunter_dns_server_ports", "", true)
		add(DNSUDPOnlySetting.Key, dns.UDPOnly, dns.UDPOnly, "boolean", "boolean", "hunter_dns_transport", "", true)
		add(DNSBufferBytesSetting.Key, dns.BufferBytes, dns.BufferBytes, "bytes", "bytes", "hunter_dns_retained_payload", "", true)
		add(DNSMaxSessionsSetting.Key, dns.MaxSessions, dns.MaxSessions, "sessions", "sessions", "hunter_dns_tcp_sessions", "", !dns.UDPOnly)
	}
	if http := r.http; http != nil {
		report.Protocol = "http"
		ports := append([]int{}, http.Ports...)
		add(HTTPPortsSetting.Key, ports, ports, "ports", "ports", "hunter_http_server_ports", "", true)
		add(HTTPMaxSessionsSetting.Key, http.MaxSessions, http.MaxSessions, "sessions", "sessions", "hunter_http_sessions", "", true)
		retentionScope := "hunter_http_packet_retention"
		if eventMode {
			retentionScope = "hunter_http_event_retention"
		}
		add(HTTPBufferBytesSetting.Key, http.BufferBytes, http.BufferBytes, "bytes", "bytes", retentionScope, "", true)
		add(HTTPMaxHeaderBytesSetting.Key, http.MaxHeaderBytes, http.MaxHeaderBytes, "bytes", "bytes", "per_http_message_framing", "", true)
		add(HTTPCaptureBodySetting.Key, http.CaptureBody, http.CaptureBody, "boolean", "boolean", "hunter_http_body_preview", "", true)
		add(HTTPMaxBodySizeSetting.Key, http.MaxBodySize, http.MaxBodySize, "bytes", "bytes", "per_http_body_preview", "", http.CaptureBody)
	}
	if radius := r.radius; radius != nil {
		report.Protocol = "radius"
		requested, effective := radius.Requested, radius.Effective
		add("radius.ports", append([]uint16{}, requested.Ports...), append([]uint16{}, effective.Ports...), "ports", "ports", "hunter_radius_udp_capture", "", true)
		for _, field := range []struct {
			key                  string
			requested, effective time.Duration
		}{
			{"radius.transaction_timeout", requested.TransactionTimeout, effective.TransactionTimeout},
			{"radius.quiet_guard", requested.QuietGuard, effective.QuietGuard},
			{"radius.cleanup_interval", requested.CleanupInterval, effective.CleanupInterval},
		} {
			add(field.key, field.requested.String(), int64(field.effective), "Go_duration", "nanoseconds", "hunter_radius_correlation", "", true)
		}
		for _, field := range []struct {
			key, unit            string
			requested, effective int64
		}{
			{"radius.max_candidates", "candidates", int64(requested.MaxCandidates), int64(effective.MaxCandidates)},
			{"radius.max_per_key", "candidates_per_key", int64(requested.MaxPerKey), int64(effective.MaxPerKey)},
			{"radius.max_suppression_keys", "keys", int64(requested.MaxSuppressionKeys), int64(effective.MaxSuppressionKeys)},
			{"radius.candidate_bytes", "bytes", requested.CandidateBytes, effective.CandidateBytes},
			{"radius.total_bytes", "bytes", requested.TotalBytes, effective.TotalBytes},
		} {
			add(field.key, field.requested, field.effective, field.unit, field.unit, "hunter_radius_correlation", "", true)
		}
	}
	if r.tlsPorts != nil {
		report.Protocol = "tls"
		ports := append([]uint16{}, r.tlsPorts...)
		add(TLSPortsSetting.Key, ports, ports, "ports", "ports", "hunter_tls_server_ports", "", true)
	}
	sipPriority := r.SIPPriority.Config
	protocolName := report.Protocol
	if protocolName == "" {
		protocolName = "generic"
	}
	gpuPolicy := protocolcatalog.MustLookup(protocolName).Hunter
	gpu, err := ProjectGPUSelection(r.gpu, gpuPolicy)
	if err != nil {
		return Report{}, err
	}
	request := r.gpu.Requested
	// These are the arguments supplied to the matcher. Whether a backend
	// initializes or uses the batch setting is only known at runtime.
	acceleration := gpu.EnableVoIPFilter && gpu.GPUBackend != ""
	addGPU := func(name string, requested, effective any, unit, scope string, active, usesBackend bool) {
		row := add("hunter.voip_filter."+name, requested, effective, unit, unit, scope, "", active)
		if !gpuPolicy.UseGPUConfig {
			row.Status = "unsupported"
		} else if usesBackend && active {
			row.Backend = &Backend{Availability: "unavailable", Reason: "matcher_not_started"}
		}
	}
	addGPU("enabled", request.EnableVoIPFilter, gpu.EnableVoIPFilter, "boolean", "hunter_voip_filter_enablement", gpuPolicy.UseGPUConfig, false)
	addGPU("gpu_backend", request.GPUBackend, gpu.GPUBackend, "backend", "hunter_accelerator_backend_preference", acceleration, true)
	addGPU("gpu_batch_size", request.GPUBatchSize, gpu.GPUBatchSize, "packets", "hunter_accelerator_batch_configuration", acceleration, true)
	add(SIPPromotionFlowsSetting.Key, sipPriority.PromotionMaxFlows, sipPriority.PromotionMaxFlows, "flows", "flows", "producer_bidirectional_sip_promotions", "", true)
	add(SIPPromotionIdleSetting.Key, sipPriority.PromotionIdleTimeout.String(), int64(sipPriority.PromotionIdleTimeout), "Go_duration", "nanoseconds", "producer_bidirectional_sip_promotions", "", true)
	add(SIPPortHintsSetting.Key, sipPriority.PortHints, sipPriority.PortHints, "boolean", "boolean", "sip_scheduling_only", "", true)
	add(SIPPartialHintsSetting.Key, sipPriority.PartialPrefixHints, sipPriority.PartialPrefixHints, "boolean", "boolean", "sip_scheduling_only", "", true)
	add(SIPCleartextPortsSetting.Key, append([]string{}, r.SIPPriority.RequestedPorts...), append([]uint16{}, sipPriority.CleartextPorts...), "decimal_port_strings", "ports", "optional_cleartext_sip_port_hints", "", sipPriority.PortHints)
	for _, family := range []struct {
		name, scope, datagramScope               string
		datagrams, fragments, bytes, perDatagram int
		age                                      time.Duration
	}{
		{"ipv4_defrag", "shared_ipv4_pool", "per_ipv4_datagram", r.IPv4Defrag.MaxDatagrams, r.IPv4Defrag.MaxFragments, r.IPv4Defrag.MaxPayloadBytes, r.IPv4Defrag.MaxFragmentsPerDatagram, r.IPv4Defrag.StaleAge},
		{"ipv6_defrag", "shared_ipv6_pool", "per_ipv6_datagram", r.IPv6Defrag.MaxDatagrams, r.IPv6Defrag.MaxFragments, r.IPv6Defrag.MaxPayloadBytes, r.IPv6Defrag.MaxFragmentsPerDatagram, r.IPv6Defrag.StaleAge},
	} {
		add(family.name+".max_datagrams", family.datagrams, family.datagrams, "datagrams", "datagrams", family.scope, "", true)
		add(family.name+".max_fragments", family.fragments, family.fragments, "fragments", "fragments", family.scope, "", true)
		add(family.name+".max_payload_bytes", family.bytes, family.bytes, "bytes", "bytes", family.scope, "", true)
		add(family.name+".max_fragments_per_datagram", family.perDatagram, family.perDatagram, "fragments", "fragments", family.datagramScope, "", true)
		add(family.name+".stale_age", family.age.String(), int64(family.age), "Go_duration", "nanoseconds", family.scope, "", true)
	}
	add("ipv4_defrag.sweep_interval", r.IPv4Defrag.SweepInterval.String(), int64(r.IPv4Defrag.SweepInterval), "Go_duration", "nanoseconds", "shared_ipv4_pool", "", true)
	add(ShutdownDrainTimeoutSetting.Key, int64(r.Shutdown.DrainTimeout/time.Millisecond), int64(r.Shutdown.DrainTimeout/time.Millisecond), "milliseconds", "milliseconds", "hunter_run_shutdown_drain_subbudget", "", true)
	add(ShutdownTimeoutSetting.Key, int64(r.Shutdown.Timeout/time.Millisecond), int64(r.Shutdown.Timeout/time.Millisecond), "milliseconds", "milliseconds", "hunter_run_shutdown_total_budget", "", true)
	add(OfflinePassesSetting.Key, r.OfflinePasses, r.OfflinePasses, "passes", "passes", "offline_replay_run", "offline", true)
	add(OfflinePaceSetting.Key, r.OfflinePace, r.OfflinePace, "boolean", "boolean", "offline_replay_pacing", "offline", true)
	limits := r.OfflineReader
	for _, field := range []struct {
		name, unit, scope string
		value             uint64
	}{
		{"max_packet_bytes", "bytes", "offline_captured_packet", limits.MaxPacketBytes},
		{"max_record_bytes", "bytes", "offline_decoded_record", limits.MaxRecordBytes},
		{"max_reader_bytes", "bytes", "offline_reader_aggregate", limits.MaxReaderBytes},
		{"max_temp_bytes", "bytes", "offline_temporary_storage", limits.MaxTempBytes},
		{"max_files", "arguments", "offline_file_arguments_per_pass", uint64(limits.MaxFiles)},
		{"max_interfaces", "descriptors", "offline_active_interfaces_aggregate", uint64(limits.MaxInterfaces)},
	} {
		key := OfflineReaderSettings.Prefix + "." + field.name
		add(key, field.value, field.value, field.unit, field.unit, field.scope, "offline", field.name != "max_temp_bytes")
	}
	return report, nil
}

// Check only contradictions that follow from the reported policy. Certificate
// files, destination identities and credentials belong to startup validation.
func (r Resources) validateTransportPolicy(source string) error {
	if !r.transport.Insecure && !r.transport.SkipVerify {
		return nil
	}
	if r.transport.Insecure && r.transport.SkipVerify {
		return fmt.Errorf("hunter TLS settings require TLS (cannot use with --insecure)")
	}
	if r.forwardMode.effective == "events" {
		if r.eventProfile.effective == "reliable" {
			return fmt.Errorf("reliable event destinations require verified mutual TLS")
		}
		return nil
	}
	if r.packetProfile.effective == "reliable" {
		return fmt.Errorf("reliable raw packets require verified mutual TLS")
	}
	if source == "offline" {
		return fmt.Errorf("best-effort file replay requires verified mutual TLS")
	}
	if r.tcpSIP != nil {
		// In live best-effort packet mode it is the requested VoIP originals
		// profile itself that requires verified mutual TLS.
		switch {
		case r.preserveFragmentedTCPOriginals:
			return fmt.Errorf("%s: %w", PreserveFragmentedTCPOriginalsSetting.Key, ErrTCPOriginalsTLS)
		case r.preserveTCPOriginals:
			return fmt.Errorf("%s: %w", PreserveTCPOriginalsSetting.Key, ErrTCPOriginalsTLS)
		case r.preserveFragmentOriginals:
			return fmt.Errorf("%s: %w", PreserveFragmentOriginalsSetting.Key, ErrLiveFragmentOriginalsTLS)
		}
	}
	return nil
}

// ValidateEventFallbackRoute checks the source and mode restrictions shared by
// packet forwarding startup and its local configuration report.
func ValidateEventFallbackRoute(mode string, offline, enabled bool) error {
	if !enabled {
		return nil
	}
	if offline {
		return fmt.Errorf("hunter.offline.files does not support event fallback to packets")
	}
	if mode != "events" {
		return fmt.Errorf("event fallback to packets is only valid with --forward-mode=events")
	}
	return nil
}

// eventFallbackAvailable describes permission at negotiation. Actual packet
// handoff and current negotiation state belong to connection diagnostics.
func (r Resources) eventFallbackAvailable(source string) (bool, error) {
	offline := source == "offline"
	if err := ValidateEventFallbackRoute(r.forwardMode.effective, offline, r.eventFallback); err != nil {
		return false, err
	}
	if offline || r.forwardMode.effective != "events" {
		return false, nil
	}
	if r.dns != nil || r.http != nil || r.tlsPorts != nil || r.email != nil || r.tcpSIP != nil {
		if r.eventFallback {
			return false, fmt.Errorf("dedicated protocol event selection does not support packet fallback")
		}
		return false, nil
	}
	if r.eventProfile.effective != "memory_only" || r.eventFallbackRequiresBinding {
		if r.eventFallback {
			return false, fmt.Errorf("authenticated event destination does not support packet fallback")
		}
		return false, nil
	}
	return true, nil
}
