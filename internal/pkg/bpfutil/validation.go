package bpfutil

import (
	"errors"
	"runtime"
	"strings"

	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

// ErrContextRequired means dead-handle compilation cannot resolve source-local
// names/services or interface netmask. It is indeterminate, not proof of valid
// syntax: libpcap may report missing context before parsing a malformed tail.
// Use errors.Is to distinguish it from definite syntax/DLT rejection. Actual
// capture installation remains responsible for validating the original text.
var ErrContextRequired = errors.New("capture filter validation requires source context")

// ErrLiveCaptureRequired identifies expressions using live-only libpcap
// extensions. A dead compiler cannot validate them even with a device netmask.
// Like ErrContextRequired, this can hide later syntax errors. Offline callers
// must reject it; live callers defer to actual backend installation.
var ErrLiveCaptureRequired = errors.New("capture filter validation requires a live capture handle")

// ValidateExpression preflights classic BPF without changing a capture handle.
// Empty expressions clear a filter. Every confirmed link must compile; before
// links are known, compilation on any entry in the provisional catalog suffices.
// Actual source activation still validates its concrete DLT. The catalog covers
// named gopacket link families, not every future or platform-specific libpcap DLT.
// Compiler diagnostics are deliberately scrubbed because they may contain input.
func ValidateExpression(expression string, links []layers.LinkType) error {
	return validateExpression(expression, links, pcap.CompileBPFFilter)
}

// ValidateExpressionForDevice uses the local resolver and the real device's
// IPv4 netmask lookup, matching live-handle compilation without opening a
// receiving socket. Missing device context remains ErrContextRequired. Callers
// with a known live device must reject that indeterminate result: the backend
// would use the same unavailable context. Unknown link types still require the
// provisional catalog; source installation remains authoritative.
func ValidateExpressionForDevice(expression string, links []layers.LinkType, device string) error {
	return validateExpression(expression, links, func(link layers.LinkType, snaplen int, expression string) ([]pcap.BPFInstruction, error) {
		return pcap.CompileBPFFilterForDevice(device, link, snaplen, expression)
	})
}

func validateExpression(expression string, links []layers.LinkType, compile func(layers.LinkType, int, string) ([]pcap.BPFInstruction, error)) error {
	if expression == "" {
		return nil
	}
	// libpcap accepts a C string: embedded NUL must not hide an invalid suffix.
	if strings.IndexByte(expression, 0) >= 0 {
		return errors.New("capture filter syntax is invalid")
	}
	contextRequired := false
	liveRequired := false
	contextError := func() error {
		var err error
		if contextRequired {
			err = ErrContextRequired
		}
		if liveRequired {
			err = errors.Join(err, ErrLiveCaptureRequired)
		}
		return err
	}
	if len(links) > 0 {
		for _, link := range links {
			if _, err := checkedDeadProgram(compile(link, pcaptypes.MaxPcapSnapshotLen, expression)); err != nil {
				if compilerNeedsContext(err) {
					contextRequired = true
					continue
				}
				if compilerNeedsLiveCapture(err) {
					liveRequired = true
					continue
				}
				return errors.New("capture filter is invalid for a configured interface")
			}
		}
		return contextError()
	}
	for _, link := range provisionalLinkTypes() {
		if _, err := checkedDeadProgram(compile(link, pcaptypes.MaxPcapSnapshotLen, expression)); err == nil {
			return nil
		} else if compilerNeedsContext(err) {
			contextRequired = true
		} else if compilerNeedsLiveCapture(err) {
			liveRequired = true
		}
	}
	if err := contextError(); err != nil {
		return err
	}
	return errors.New("capture filter syntax is invalid")
}

func compilerNeedsLiveCapture(err error) bool {
	return errors.Is(err, ErrLiveCaptureRequired) || err != nil && strings.HasPrefix(err.Error(), "not a live capture, ")
}

func checkedDeadProgram(program []pcap.BPFInstruction, err error) ([]pcap.BPFInstruction, error) {
	if err == nil && runtime.GOOS == "linux" && hasSocketAncillaryLoads(program) {
		return nil, ErrLiveCaptureRequired
	}
	return program, err
}

// Some libpcap versions emit socket ancillary loads on a dead handle. Those
// loads require Linux's in-kernel interpreter. Packet-backed metadata, such as
// the interface index stored in a Linux cooked v2 header, remains usable offline.
func hasSocketAncillaryLoads(program []pcap.BPFInstruction) bool {
	for _, instruction := range program {
		switch instruction.Code {
		case loadWord, loadHalf, loadByte:
			if instruction.K >= linuxSocketAncillaryOffset {
				return true
			}
		}
	}
	return false
}

// Recognize only explicit libpcap context diagnostics, never a caller-provided
// substring inside a general syntax error. Do not expose these raw diagnostics.
func compilerNeedsContext(err error) bool {
	if err == nil {
		return false
	}
	message := err.Error()
	for _, prefix := range []string{"unknown host '", "unknown network '", "unknown port '", "unknown Ethernet-like host '", "unknown ether host '", "unknown ether host: ", "netmask not known,"} {
		if strings.HasPrefix(message, prefix) {
			return true
		}
	}
	return false
}

func provisionalLinkTypes() []layers.LinkType {
	links := []layers.LinkType{
		layers.LinkTypeEthernet, layers.LinkTypeLinuxSLL, layers.LinkTypeLinuxSLL2,
		layers.LinkTypeIEEE802_11, layers.LinkTypeIEEE80211Radio, layers.LinkTypeRaw, layers.LinkTypeNull, layers.LinkTypePPP,
		layers.LinkTypeAX25, layers.LinkTypeTokenRing, layers.LinkTypeArcNet, layers.LinkTypeSLIP, layers.LinkTypeFDDI,
		layers.LinkTypePPP_HDLC, layers.LinkTypePPPEthernet, layers.LinkTypeATM_RFC1483, layers.LinkTypeC_HDLC, layers.LinkTypeFRelay,
		layers.LinkTypeLoop, layers.LinkTypeLTalk, layers.LinkTypePFLog, layers.LinkTypePrismHeader, layers.LinkTypeIPOverFC, layers.LinkTypeSunATM,
		layers.LinkTypeARCNetLinux, layers.LinkTypeIPOver1394, layers.LinkTypeMTP2Phdr, layers.LinkTypeMTP2, layers.LinkTypeMTP3, layers.LinkTypeSCCP,
		layers.LinkTypeDOCSIS, layers.LinkTypeLinuxIRDA, layers.LinkTypeLinuxLAPD, layers.LinkTypeLinuxUSB, layers.LinkTypeFC2, layers.LinkTypeFC2Framed,
		layers.LinkTypeIPv4, layers.LinkTypeIPv6,
	}
	// DLT_RAW uses platform-specific native values unlike LINKTYPE_RAW in files.
	if native := pcap.DatalinkNameToVal("RAW"); native >= 0 {
		links = append(links, layers.LinkType(native))
	}
	return links
}

// ValidateLivePredicate preflights the exact source program. All confirmed
// links must work. With unknown framing, a provisional success suffices and
// an otherwise valid but unproved composition defers to the actual handle.
func ValidateLivePredicate(p *Predicate, links []layers.LinkType, device string) error {
	if p == nil || len(p.All)+len(p.Any) == 0 {
		return nil
	}
	compile := pcap.CompileBPFFilter
	if device != "" {
		compile = func(link layers.LinkType, snaplen int, clause string) ([]pcap.BPFInstruction, error) {
			return pcap.CompileBPFFilterForDevice(device, link, snaplen, clause)
		}
	}
	if len(p.All)+len(p.Any) == 1 {
		var clause string
		if len(p.All) == 1 {
			clause = p.All[0]
		} else {
			clause = p.Any[0]
		}
		if strings.TrimSpace(clause) == "" {
			return errors.New("empty capture predicate")
		}
		return validateExpression(clause, links, compile)
	}
	provisional := len(links) == 0
	if provisional {
		links = provisionalLinkTypes()
	}
	var contextErr error
	var unproved bool
	for _, link := range links {
		_, err := p.CompileLive(func(clause string) ([]pcap.BPFInstruction, error) {
			return checkedDeadProgram(compile(link, pcaptypes.MaxPcapSnapshotLen, clause))
		})
		switch {
		case err == nil:
			if provisional {
				return nil
			}
		case errors.Is(err, ErrContextRequired), errors.Is(err, ErrLiveCaptureRequired):
			contextErr = errors.Join(contextErr, err)
		case !provisional:
			return err
		case errors.Is(err, ErrLivePredicateUnsupported):
			unproved = true
		}
	}
	if contextErr != nil {
		return contextErr
	}
	if provisional && !unproved {
		return errors.New("capture filter syntax is invalid")
	}
	return nil
}
