package eventanalysis

import (
	"encoding/binary"
	"math"
	"testing"
	"unsafe"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestDNSDecodingReservationMinimumAndNoAllocation(t *testing.T) {
	payload := make([]byte, 12)
	minimum, err := DNSDecodingReservation(payload)
	require.NoError(t, err)
	require.Equal(t, DNSMinimumDecodingReservation(), minimum)
	require.Greater(t, minimum, uint64(unsafe.Sizeof(layers.DNS{})))
	require.Zero(t, testing.AllocsPerRun(100, func() {
		n, e := DNSDecodingReservation(payload)
		if e != nil || n != minimum {
			panic("reservation changed")
		}
	}))
	query := canonicalDNSPayload(t, 7, "query.test", false)
	n, err := DNSDecodingReservation(query)
	require.NoError(t, err)
	require.Greater(t, n, minimum)
	require.Zero(t, testing.AllocsPerRun(100, func() {
		_, e := DNSDecodingReservation(query)
		if e != nil {
			panic(e)
		}
	}))
}

func TestDNSDecodingReservationSectionsAndVariableVectors(t *testing.T) {
	wire := &layers.DNS{Questions: []layers.DNSQuestion{{Name: []byte("test"), Type: layers.DNSTypeA}}, Answers: []layers.DNSResourceRecord{
		{Name: []byte("test"), Type: layers.DNSTypeTXT, TXTs: [][]byte{{}, {}, {}}},
		{Name: []byte("test"), Type: layers.DNSTypeCNAME, CNAME: []byte("target.test")},
	}, Authorities: []layers.DNSResourceRecord{{Name: []byte("test"), Type: layers.DNSTypeNS, NS: []byte("ns.test")}}, Additionals: []layers.DNSResourceRecord{{Type: layers.DNSTypeOPT, OPT: []layers.DNSOPT{{Code: 1, Data: []byte{1}}, {Code: 2}}}}}
	buf := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true}, wire))
	payload := buf.Bytes()
	n, err := DNSDecodingReservation(payload)
	require.NoError(t, err)
	require.Greater(t, n, DNSMinimumDecodingReservation()+uint64(len(payload)))
	require.Zero(t, testing.AllocsPerRun(100, func() {
		_, e := DNSDecodingReservation(payload)
		if e != nil {
			panic(e)
		}
	}))
	// The repeated compressed name has tiny wire size but independent expansion
	// and question descriptors in the decoder and selecting view.
	compressed := append([]byte(nil), payload[:12]...)
	for i := 4; i < 12; i++ {
		compressed[i] = 0
	}
	binary.BigEndian.PutUint16(compressed[4:6], 100)
	compressed = append(compressed, 1, 'x', 0, 0, 1, 0, 1)
	for i := 1; i < 100; i++ {
		compressed = append(compressed, 0xc0, 12, 0, 1, 0, 1)
	}
	expanded, err := DNSDecodingReservation(compressed)
	require.NoError(t, err)
	require.Greater(t, expanded, n)
}

func TestDNSDecodingReservationRejectsBeforeAllocation(t *testing.T) {
	for _, payload := range [][]byte{nil, make([]byte, 11), make([]byte, 65536), append(make([]byte, 12), 1)} {
		n, err := DNSDecodingReservation(payload)
		require.Error(t, err)
		require.Zero(t, n)
		require.Zero(t, testing.AllocsPerRun(100, func() { _, _ = DNSDecodingReservation(payload) }))
	}
	b := dnsReservation{n: math.MaxUint64}
	b.add(1)
	require.True(t, b.overflow)
	b = dnsReservation{}
	b.growing(math.MaxUint64, 2)
	require.True(t, b.overflow)
	b = dnsReservation{}
	b.growing(1, 0)
	require.True(t, b.overflow)
}
