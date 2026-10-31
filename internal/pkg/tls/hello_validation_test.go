//go:build cli || hunter || processor || tap || tui || all

package tls

import (
	"crypto/md5"
	"encoding/binary"
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/require"
)

func framedHello(body []byte, server bool) []byte {
	kind := byte(HandshakeTypeClientHello)
	if server {
		kind = HandshakeTypeServerHello
	}
	message := []byte{kind, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	return append(message, body...)
}
func helloBody(server bool) []byte {
	body := binary.BigEndian.AppendUint16(nil, VersionTLS12)
	body = append(body, make([]byte, 32)...)
	body = append(body, 0)
	if server {
		return append(body, 0x13, 1, 0)
	}
	return append(body, 0, 2, 0x13, 1, 1, 0)
}
func helloWithExtensions(server bool, extensions []byte) []byte {
	body := helloBody(server)
	body = binary.BigEndian.AppendUint16(body, uint16(len(extensions)))
	return framedHello(append(body, extensions...), server)
}

func TestHelloRequiresCompleteUnambiguousFraming(t *testing.T) {
	p := NewParser()
	for _, server := range []bool{false, true} {
		for _, kind := range []uint16{ExtensionSNI, 0xaaaa, 65534} {
			body := []byte{0, 0}
			if kind == ExtensionSNI {
				body = []byte{0, 4, 0, 0, 1, 'x'}
				if server {
					body = nil
				}
			}
			extensions := appendExtension(nil, kind, body)
			cases := map[string][]byte{
				"duplicate":    appendExtension(append([]byte(nil), extensions...), kind, body),
				"short header": append(append([]byte(nil), extensions...), 1),
				"short body":   appendExtension(append([]byte(nil), extensions...), 1234, []byte{1, 2})[:len(extensions)+5],
			}
			for name, exts := range cases {
				t.Run(name, func(t *testing.T) { require.Nil(t, p.ParseHandshake(VersionTLS12, helloWithExtensions(server, exts))) })
			}
		}
	}
	for _, server := range []bool{false, true} {
		good := helloWithExtensions(server, appendExtension(nil, 1234, []byte{1, 2, 3}))
		require.NotNil(t, p.ParseHandshake(VersionTLS12, good), "unknown extension body remains opaque")
		trailing := append(append([]byte(nil), good...), 0)
		body := trailing[4:]
		require.Nil(t, p.ParseHandshake(VersionTLS12, framedHello(body, server)))
		for size := 0; size < len(helloBody(server)); size++ {
			require.Nil(t, p.ParseHandshake(VersionTLS12, framedHello(helloBody(server)[:size], server)), "short base size %d server %t", size, server)
		}
		oversizedSession := helloBody(server)
		oversizedSession[34] = 33
		require.Nil(t, p.ParseHandshake(VersionTLS12, framedHello(oversizedSession, server)))
	}
}

func TestClientExtensionBodiesRequireExactValidVectors(t *testing.T) {
	cases := map[uint16][][]byte{
		ExtensionSNI:             {nil, {0, 0}, {0, 4, 0, 0, 1}, {0, 4, 0, 0, 1, 'x', 'y'}, {0, 3, 0, 0, 0}, {0, 8, 0, 0, 1, 'x', 0, 0, 1, 'y'}},
		ExtensionSupportedGroups: {nil, {0, 0}, {0, 1, 0}, {0, 2, 0}, {0, 2, 0, 29, 0}},
		ExtensionSignatureAlgos:  {nil, {0, 0}, {0, 1, 4}, {0, 2, 4}, {0, 2, 4, 3, 0}},
		ExtensionECPointFormats:  {nil, {0}, {1}, {1, 0, 1}},
		ExtensionSupportedVer:    {nil, {0}, {1, 3}, {2, 3}, {2, 3, 4, 0}},
		ExtensionALPN:            {nil, {0, 0}, {0, 1, 0}, {0, 2, 2, 'h'}, {0, 3, 1, 'h', 'x'}, {0, 2, 1, 'h', 'x'}},
	}
	for kind, bodies := range cases {
		for _, body := range bodies {
			require.Nil(t, NewParser().ParseHandshake(VersionTLS12, helloWithExtensions(false, appendExtension(nil, kind, body))), "kind %d body %x", kind, body)
		}
	}
	for _, body := range [][]byte{nil, {3}, {3, 4, 0}} {
		require.Nil(t, NewParser().ParseHandshake(VersionTLS12, helloWithExtensions(true, appendExtension(nil, ExtensionSupportedVer, body))))
	}
	// A fully framed invalid hello is still a framing hint, but yields no fields.
	message := helloWithExtensions(false, appendExtension(nil, ExtensionALPN, []byte{0, 1, 0}))
	record := []byte{22, 3, 3}
	record = binary.BigEndian.AppendUint16(record, uint16(len(message)))
	record = append(record, message...)
	require.True(t, NewParser().RecognizesPayload(record))
	require.Nil(t, NewParser().ParsePayload(record))
}

func TestNoExtensionHellosHaveFingerprints(t *testing.T) {
	for _, server := range []bool{false, true} {
		for _, emptyVector := range []bool{false, true} {
			body := helloBody(server)
			if emptyVector {
				body = append(body, 0, 0)
			}
			m := NewParser().ParseHandshake(VersionTLS12, framedHello(body, server))
			require.NotNil(t, m)
			if server {
				require.Equal(t, "771,4865,", m.JA3SString)
				require.Len(t, m.JA3SFingerprint, 32)
			} else {
				require.True(t, m.ClientHelloObserved)
				require.Equal(t, "771,4865,,,", m.JA3String)
				require.Len(t, m.JA3Fingerprint, 32)
				require.Contains(t, m.JA4Fingerprint, "t12i010000_")
			}
		}
	}
}

func TestServerHelloPreservesLegacyVersionAndRecognizesRetry(t *testing.T) {
	extensions := appendExtension(nil, ExtensionSupportedVer, []byte{3, 4})
	extensions = appendExtension(extensions, 51, []byte{0, 29})
	message := helloWithExtensions(true, extensions)
	for _, retry := range []bool{false, true} {
		input := append([]byte(nil), message...)
		if retry {
			random, err := hex.DecodeString("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
			require.NoError(t, err)
			copy(input[6:38], random)
		}
		m := NewParser().ParseHandshake(VersionTLS12, input)
		require.NotNil(t, m)
		require.True(t, m.IsServer)
		require.EqualValues(t, VersionTLS12, m.VersionRaw)
		require.Equal(t, "TLS 1.3", m.Version)
		want := "ServerHello"
		if retry {
			want = "HelloRetryRequest"
		}
		require.Equal(t, want, m.HandshakeType)
		require.Equal(t, "771,4865,43-51", m.JA3SString)
		hash := md5.Sum([]byte(m.JA3SString))
		require.Equal(t, hex.EncodeToString(hash[:]), m.JA3SFingerprint)
		require.False(t, m.ClientHelloObserved)
		require.False(t, m.ECHOffered)
	}
}

func TestRecordVersionRejectsUnsupportedMinor(t *testing.T) {
	for _, minor := range []byte{5, 128, 255} {
		payload := clientHelloFixture(t)
		payload[2] = minor
		require.False(t, NewParser().RecognizesPayload(payload))
		require.Nil(t, NewParser().ParsePayload(payload))
	}
}

func helloWireLists(ciphers []uint16, extensions []byte) []byte {
	body := helloBody(false)[:35]
	body = binary.BigEndian.AppendUint16(body, uint16(2*len(ciphers)))
	for _, cipher := range ciphers {
		body = binary.BigEndian.AppendUint16(body, cipher)
	}
	body = append(body, 1, 0)
	body = binary.BigEndian.AppendUint16(body, uint16(len(extensions)))
	return framedHello(append(body, extensions...), false)
}

func TestParsedFingerprintWireOrderAndGREASE(t *testing.T) {
	groups := []byte{0, 6, 0x0a, 0x0a, 0, 29, 0, 23}
	signatures := []byte{0, 6, 0x2a, 0x2a, 4, 3, 8, 4}
	versions := []byte{6, 0x3a, 0x3a, 3, 3, 3, 4}
	ext := appendExtension(nil, ExtensionSupportedGroups, groups)
	ext = appendExtension(ext, ExtensionSignatureAlgos, signatures)
	ext = appendExtension(ext, ExtensionSupportedVer, versions)
	ext = appendExtension(ext, 0x4a4a, nil)
	first := NewParser().ParseHandshake(VersionTLS12, helloWireLists([]uint16{0x0a0a, 0x1301, 0x1302}, ext))
	require.NotNil(t, first)
	require.Equal(t, []uint16{0x0a0a, 0x1301, 0x1302}, first.CipherSuites)
	require.Equal(t, []uint16{0x0a0a, 29, 23}, first.SupportedGroups)
	require.Equal(t, []uint16{0x2a2a, 0x0403, 0x0804}, first.SignatureAlgos)
	require.Equal(t, []uint16{0x3a3a, VersionTLS12, VersionTLS13}, first.SupportedVersions)
	require.Equal(t, "TLS 1.3", first.Version)
	require.Equal(t, "771,4865-4866,10-13-43,29-23,", first.JA3String)
	reversed := appendExtension(nil, 0x4a4a, nil)
	reversed = appendExtension(reversed, ExtensionSupportedVer, versions)
	reversed = appendExtension(reversed, ExtensionSignatureAlgos, signatures)
	reversed = appendExtension(reversed, ExtensionSupportedGroups, groups)
	second := NewParser().ParseHandshake(VersionTLS12, helloWireLists([]uint16{0x1302, 0x1301, 0x0a0a}, reversed))
	require.NotNil(t, second)
	require.NotEqual(t, first.JA3Fingerprint, second.JA3Fingerprint, "JA3 preserves wire order")
	require.Equal(t, first.JA4Fingerprint, second.JA4Fingerprint, "JA4 sorts cipher and extension lists")
	changedSignatures := appendExtension(nil, ExtensionSupportedGroups, groups)
	changedSignatures = appendExtension(changedSignatures, ExtensionSignatureAlgos, []byte{0, 6, 0x2a, 0x2a, 8, 4, 4, 3})
	changedSignatures = appendExtension(changedSignatures, ExtensionSupportedVer, versions)
	third := NewParser().ParseHandshake(VersionTLS12, helloWireLists([]uint16{0x1301, 0x1302}, changedSignatures))
	require.NotNil(t, third)
	require.Equal(t, first.JA3Fingerprint, third.JA3Fingerprint, "GREASE does not affect JA3")
	require.NotEqual(t, first.JA4Fingerprint, third.JA4Fingerprint, "JA4 retains signature algorithm order")
	// Canonical JA3S retains every server extension, including GREASE and
	// near-miss values, in original wire order.
	serverExt := []byte{}
	for value := uint16(0x0a0a); ; value += 0x1010 {
		serverExt = appendExtension(serverExt, value, nil)
		if value == 0xfafa {
			break
		}
	}
	serverExt = appendExtension(serverExt, 0x0a1a, nil)
	server := NewParser().ParseHandshake(VersionTLS12, helloWithExtensions(true, serverExt))
	require.NotNil(t, server)
	require.Equal(t, "771,4865,2570-6682-10794-14906-19018-23130-27242-31354-35466-39578-43690-47802-51914-56026-60138-64250-2586", server.JA3SString)
}

func TestClientBaseVectorFraming(t *testing.T) {
	for _, length := range []uint16{0, 1, 3, 65535} {
		body := helloBody(false)
		binary.BigEndian.PutUint16(body[35:], length)
		require.Nil(t, NewParser().ParseHandshake(VersionTLS12, framedHello(body, false)), "cipher length %d", length)
	}
	body := helloBody(false)
	body[39] = 0
	require.Nil(t, NewParser().ParseHandshake(VersionTLS12, framedHello(body, false)), "empty compression vector")
}

func TestReassembledHelloRejectsInvalidRecordVersion(t *testing.T) {
	for _, version := range []uint16{0, 0x0200, 0x0305, 0x03ff, 0x0400} {
		require.Nil(t, NewParser().ParseHandshake(version, helloWithExtensions(false, nil)))
		require.Nil(t, NewParser().ParseHandshake(version, helloWithExtensions(true, nil)))
	}
}

func TestServerExtensionVectorsUseReplyShapes(t *testing.T) {
	for _, tc := range []struct {
		kind  uint16
		body  []byte
		valid bool
	}{
		{ExtensionSNI, nil, true}, {ExtensionSNI, []byte{0, 4, 0, 0, 1, 'x'}, false},
		{ExtensionSupportedVer, []byte{3, 4}, true}, {ExtensionSupportedVer, []byte{2, 3, 4}, false},
		{ExtensionALPN, []byte{0, 3, 2, 'h', '2'}, true}, {ExtensionALPN, []byte{0, 6, 2, 'h', '2', 2, 'h', '3'}, false},
		{ExtensionALPN, []byte{0, 3, 2, 'h'}, false}, {ExtensionALPN, []byte{0, 3, 1, 'h', 'x'}, false},
		{ExtensionECPointFormats, []byte{1, 0}, true}, {ExtensionECPointFormats, []byte{2, 0}, false},
		{ExtensionSupportedGroups, []byte{0, 2, 0, 29}, true}, {ExtensionSupportedGroups, []byte{0, 1, 29}, false},
		{ExtensionSignatureAlgos, []byte{0, 2, 4, 3}, true}, {ExtensionSignatureAlgos, []byte{0, 3, 4, 3, 0}, false},
	} {
		m := NewParser().ParseHandshake(VersionTLS12, helloWithExtensions(true, appendExtension(nil, tc.kind, tc.body)))
		if !tc.valid {
			require.Nil(t, m, "extension %d body %x", tc.kind, tc.body)
			continue
		}
		require.NotNil(t, m, "extension %d body %x", tc.kind, tc.body)
		require.NotEmpty(t, m.JA3SFingerprint)
		if tc.kind == ExtensionALPN {
			require.Equal(t, []string{"h2"}, m.ALPNProtocols)
		}
	}
}
