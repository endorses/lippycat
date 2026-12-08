package sip

import (
	"crypto/sha256"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// ViaChain holds fingerprints of the ordered Via transaction identities and of
// the same chain without its first hop. A zero fingerprint means unavailable.
type ViaChain struct {
	Full, Tail [sha256.Size]byte
}

const (
	maxViaHops       = 16
	maxViaHopLength  = 1024
	maxViaParameters = 16
)

type viaChainAccumulator struct {
	digests  [maxViaHops * sha256.Size]byte
	branches [maxViaHops]string
	count    int
	invalid  bool
}

func (a *viaChainAccumulator) observe(line string) {
	if a.invalid {
		return
	}
	for value := range strings.SplitSeq(line, ",") {
		if a.count >= maxViaHops {
			a.invalid = true
			return
		}
		digest, branch := viaHop(strings.Trim(value, " \t"))
		if branch == "" || slices.Contains(a.branches[:a.count], branch) {
			a.invalid = true
			return
		}
		a.branches[a.count] = branch
		copy(a.digests[a.count*sha256.Size:], digest[:])
		a.count++
	}
}

func (a *viaChainAccumulator) result() (ViaChain, string) {
	if a.invalid || a.count == 0 {
		return ViaChain{}, ""
	}
	chain := a.digests[:a.count*sha256.Size]
	proof := ViaChain{Full: sha256.Sum256(chain)}
	if a.count > 1 {
		proof.Tail = sha256.Sum256(chain[sha256.Size:])
	}
	return proof, a.branches[0]
}

func viaHop(value string) ([sha256.Size]byte, string) {
	var zero [sha256.Size]byte
	if len(value) > maxViaHopLength {
		return zero, ""
	}
	for i := range len(value) {
		if (value[i] < ' ' && value[i] != '\t') || value[i] >= 0x7f {
			return zero, ""
		}
	}
	sentBy, parameters, ok := strings.Cut(value, ";")
	fields := strings.Fields(sentBy)
	if !ok || len(fields) != 2 || len(fields[0]) <= len("SIP/2.0/") || !strings.EqualFold(fields[0][:len("SIP/2.0/")], "SIP/2.0/") {
		return zero, ""
	}
	transport := fields[0][len("SIP/2.0/"):]
	host, ok := viaSentBy(fields[1])
	if !ok || !IsRequestMethod(transport) {
		return zero, ""
	}
	var names [maxViaParameters]string
	var branch string
	count := 0
	for param := range strings.SplitSeq(parameters, ";") {
		name, value, hasValue := strings.Cut(param, "=")
		name, value = strings.ToLower(strings.TrimSpace(name)), strings.TrimSpace(value)
		if count >= len(names) || slices.Contains(names[:count], name) || !IsRequestMethod(name) || !validViaParameter(name, value, hasValue) {
			return zero, ""
		}
		names[count] = name
		count++
		if name == "branch" {
			branch = value
		}
	}
	if branch == "" {
		return zero, ""
	}
	// Transaction identity uses sent-by and branch. Transport identifies the
	// sending protocol without treating response routing parameters as identity.
	return sha256.Sum256([]byte(strings.ToUpper(transport) + "\x00" + host + "\x00" + branch)), branch
}

func validViaParameter(name, value string, hasValue bool) bool {
	switch name {
	case "branch":
		return hasValue && len(value) > len("z9hG4bK") && strings.HasPrefix(value, "z9hG4bK") && IsRequestMethod(value)
	case "received":
		ip, err := netip.ParseAddr(value)
		return hasValue && err == nil && ip.Zone() == ""
	case "rport":
		_, valid := viaPort(value)
		return !hasValue || valid
	case "ttl":
		_, err := strconv.ParseUint(value, 10, 8)
		return hasValue && len(value) <= 3 && err == nil
	case "maddr":
		_, valid := viaHost(value)
		return hasValue && valid
	default:
		// Quoted extension values can contain list delimiters. Leave this
		// optional evidence absent for forms that need a wider grammar.
		if !hasValue || IsRequestMethod(value) {
			return true
		}
		_, valid := viaHost(value)
		return valid
	}
}

func viaSentBy(value string) (string, bool) {
	var host, suffix string
	if strings.HasPrefix(value, "[") {
		end := strings.IndexByte(value, ']')
		if end < 0 {
			return "", false
		}
		host, suffix = value[:end+1], value[end+1:]
	} else if colon := strings.IndexByte(value, ':'); colon >= 0 {
		host, suffix = value[:colon], value[colon:]
	} else {
		host = value
	}
	host, valid := viaHost(host)
	if !valid || suffix == "" {
		return host, valid
	}
	port, ok := viaPort(suffix[1:])
	if suffix[0] != ':' || !ok {
		return "", false
	}
	return host + ":" + strconv.FormatUint(port, 10), true
}

func viaPort(value string) (uint64, bool) {
	port, err := strconv.ParseUint(value, 10, 16)
	return port, err == nil && port > 0
}

func viaHost(host string) (string, bool) {
	if inside, ok := strings.CutPrefix(host, "["); ok {
		address, closed := strings.CutSuffix(inside, "]")
		ip, err := netip.ParseAddr(address)
		if !closed || err != nil || !ip.Is6() || ip.Zone() != "" {
			return "", false
		}
		return "[" + ip.String() + "]", true
	}
	if ip, err := netip.ParseAddr(host); err == nil && ip.Is4() {
		return ip.String(), true
	}
	if len(host) > 254 {
		return "", false
	}
	names := strings.TrimSuffix(host, ".")
	for label := range strings.SplitSeq(names, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", false
		}
		for i := range len(label) {
			if c := label[i]; !viaLetter(c) && !(c >= '0' && c <= '9') && c != '-' {
				return "", false
			}
		}
	}
	if !viaLetter(names[strings.LastIndexByte(names, '.')+1]) {
		return "", false
	}
	return strings.ToLower(host), true
}

func viaLetter(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z'
}
