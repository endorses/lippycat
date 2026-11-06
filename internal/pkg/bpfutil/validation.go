package bpfutil

import (
	"errors"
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

// ValidateExpression preflights classic BPF without changing a capture handle.
// Empty expressions clear a filter. Every confirmed link must compile; before
// links are known, compilation on any entry in the provisional catalog suffices.
// Actual source activation still validates its concrete DLT. The catalog covers
// named gopacket link families, not every future or platform-specific libpcap DLT.
// Compiler diagnostics are deliberately scrubbed because they may contain input.
func ValidateExpression(expression string, links []layers.LinkType) error {
	if expression == "" {
		return nil
	}
	// libpcap accepts a C string: embedded NUL must not hide an invalid suffix.
	if strings.IndexByte(expression, 0) >= 0 {
		return errors.New("capture filter syntax is invalid")
	}
	contextRequired := false
	if len(links) > 0 {
		for _, link := range links {
			if _, err := pcap.CompileBPFFilter(link, pcaptypes.MaxPcapSnapshotLen, expression); err != nil {
				if compilerNeedsContext(err) {
					contextRequired = true
					continue
				}
				return errors.New("capture filter is invalid for a configured interface")
			}
		}
		if contextRequired {
			return ErrContextRequired
		}
		return nil
	}
	for _, link := range provisionalLinkTypes() {
		if _, err := pcap.CompileBPFFilter(link, pcaptypes.MaxPcapSnapshotLen, expression); err == nil {
			return nil
		} else if compilerNeedsContext(err) {
			contextRequired = true
		}
	}
	if contextRequired {
		return ErrContextRequired
	}
	return errors.New("capture filter syntax is invalid")
}

// Recognize only explicit libpcap context diagnostics, never a caller-provided
// substring inside a general syntax error. Do not expose these raw diagnostics.
func compilerNeedsContext(err error) bool {
	if err == nil {
		return false
	}
	message := err.Error()
	for _, prefix := range []string{"unknown host '", "unknown network '", "unknown port '", "unknown Ethernet-like host '", "netmask not known,"} {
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
