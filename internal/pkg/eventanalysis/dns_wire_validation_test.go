package eventanalysis

import (
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/require"
)

func dnsValidationQuestion(name []byte) []byte {
	out := make([]byte, 12)
	binary.BigEndian.PutUint16(out[4:6], 1)
	out = append(out, name...)
	return append(out, 0, 1, 0, 1)
}
func dnsValidationRR(kind uint16, rdata []byte, section int) []byte {
	out := make([]byte, 12)
	binary.BigEndian.PutUint16(out[section:section+2], 1)
	out = append(out, 0, byte(kind>>8), byte(kind), 0, 1, 0, 0, 0, 1, byte(len(rdata)>>8), byte(len(rdata)))
	return append(out, rdata...)
}
func dnsValidationName(lengths ...int) []byte {
	var out []byte
	for _, length := range lengths {
		out = append(out, byte(length))
		for i := 0; i < length; i++ {
			out = append(out, 'a')
		}
	}
	return append(out, 0)
}

func TestDNSWireValidationCompleteSectionsAndLengths(t *testing.T) {
	require.True(t, validateDNSWire(make([]byte, 12)))
	require.True(t, validateDNSWire(dnsValidationQuestion([]byte{0})))
	require.True(t, validateDNSWire(dnsValidationQuestion(dnsValidationName(63, 63, 63, 61))))
	require.False(t, validateDNSWire(dnsValidationQuestion(dnsValidationName(63, 63, 63, 62))))
	for _, section := range []int{6, 8, 10} {
		for _, test := range []struct {
			kind  uint16
			data  []byte
			valid bool
		}{
			{1, []byte{192, 0, 2, 1}, true}, {1, []byte{192, 0, 2}, false},
			{28, make([]byte, 16), true}, {28, make([]byte, 15), false},
			{5, []byte{0}, true}, {5, []byte{0, 1}, false}, {2, []byte{0xc0, 0xff}, false},
			{12, []byte{0}, true}, {15, []byte{0, 1, 0}, true}, {15, []byte{0, 1}, false},
			{33, make([]byte, 7), true}, {33, make([]byte, 6), false},
			{6, make([]byte, 22), true}, {6, make([]byte, 21), false},
			{16, []byte{1, 'x', 0}, true}, {16, []byte{2, 'x'}, false}, {16, nil, false},
			{13, []byte{0, 0}, true}, {13, []byte{0}, false},
			{41, []byte{0, 1, 0, 1, 7}, true}, {41, []byte{0, 1, 0, 2, 7}, false},
			{65000, []byte{0xff, 0xc0}, true},
		} {
			wire := dnsValidationRR(test.kind, test.data, section)
			require.Equal(t, test.valid, validateDNSWire(wire), "section=%d kind=%d length=%d", section, test.kind, len(test.data))
		}
	}
	valid := dnsValidationQuestion([]byte{1, 'a', 0})
	for i := range valid {
		require.False(t, validateDNSWire(valid[:i]), "truncation=%d", i)
	}
	require.False(t, validateDNSWire(append(valid, 0)), "undeclared suffix")
	counts := make([]byte, 12)
	for i := 4; i < 12; i++ {
		counts[i] = 0xff
	}
	require.False(t, validateDNSWire(counts))
}

func TestDNSWireValidationCompressionAndFieldBoundaries(t *testing.T) {
	wire := dnsValidationQuestion([]byte{1, 'a', 0})
	binary.BigEndian.PutUint16(wire[6:8], 1)
	wire = append(wire, 0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 1, 0, 2, 0xc0, 12)
	require.True(t, validateDNSWire(wire), "compressed owner and CNAME")
	for _, name := range [][]byte{{0xc0, 12}, {0xc0, 14, 0xc0, 12}, {0xc0, 255}, {0x40, 0}, {0x80, 0}, {0xc0}} {
		require.False(t, validateDNSWire(dnsValidationQuestion(name)), "name=%x", name)
	}
	// A valid compressed suffix cannot make the fully expanded name exceed255.
	wire = dnsValidationQuestion(dnsValidationName(63, 63, 63, 61))
	binary.BigEndian.PutUint16(wire[4:6], 2)
	wire = append(wire, 1, 'x', 0xc0, 12, 0, 1, 0, 1)
	require.False(t, validateDNSWire(wire))
	// The name's bytes may not consume later RR bytes outside RDLENGTH.
	wire = dnsValidationRR(5, []byte{1}, 6)
	binary.BigEndian.PutUint16(wire[10:12], 1)
	wire = append(wire, dnsValidationRR(65000, nil, 10)[12:]...)
	require.False(t, validateDNSWire(wire))
}

func TestDNSWireValidationDoesNotAllocate(t *testing.T) {
	wire := dnsValidationQuestion([]byte{1, 'a', 0})
	binary.BigEndian.PutUint16(wire[6:8], 1)
	wire = append(wire, 0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 1, 0, 2, 0xc0, 12)
	require.Equal(t, float64(0), testing.AllocsPerRun(100, func() {
		if !validateDNSWire(wire) {
			panic("valid fixture rejected")
		}
	}))
}

func TestDNSWireValidationCompressionTargetsAndDecoderDepth(t *testing.T) {
	for _, name := range [][]byte{{0xc0, 0}, {0xc0, 11}, {0xc0, 14, 0}} {
		require.False(t, validateDNSWire(dnsValidationQuestion(name)), "header/forward target: %x", name)
	}
	payload := append(make([]byte, 12), 0)
	previous := 12
	for jumps := 1; jumps <= 255; jumps++ {
		start := len(payload)
		payload = append(payload, 0xc0|byte(previous>>8), byte(previous))
		end, ok := dnsWireName(payload, start, len(payload))
		if jumps <= 254 {
			require.True(t, ok, "jumps=%d", jumps)
			require.Equal(t, len(payload), end)
		} else {
			require.False(t, ok, "downstream decoder refuses level256")
		}
		previous = start
	}
}
