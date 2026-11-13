package observationscope

import (
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestFileCorrelationKeyPreservesLegacyPhysicalBytes(t *testing.T) {
	scope, err := New(Facts{NodeID: "n", ProducerSessionID: "s", CaptureEpoch: "e", InputFile: "f", FileArgumentIndexKnown: true, FileSectionID: 1, FileSectionIDKnown: true, FileInterfaceID: 2, FileInterfaceIDKnown: true})
	require.NoError(t, err)
	key, err := FileCorrelationKey(scope)
	require.NoError(t, err)
	// Fixed pre-existing prepared-call physical key; explicit known zero remains
	// different from an unavailable numeric fact.
	expected, err := hex.DecodeString("000000016e0000000173000000016500000001660100000000010000000101000000020000000000")
	require.NoError(t, err)
	require.Equal(t, "file-observation-v1\x00"+string(expected), key)
	require.True(t, ValidFileCorrelationKey(key))
}

func TestFileCorrelationKeysSeparateEveryPhysicalContext(t *testing.T) {
	base := Facts{NodeID: "node", ProducerSessionID: "session", CaptureEpoch: "epoch", InputFile: "same.pcapng"}
	variants := []func(*Facts){
		func(*Facts) {},
		func(f *Facts) { f.NodeID = "other" },
		func(f *Facts) { f.ProducerSessionID = "other" },
		func(f *Facts) { f.CaptureEpoch = "other" },
		func(f *Facts) { f.InputFile = "other.pcapng" },
		func(f *Facts) { f.FileArgumentIndexKnown = true },
		func(f *Facts) { f.FileArgumentIndexKnown, f.FileArgumentIndex = true, 1 },
		func(f *Facts) { f.FileSectionIDKnown = true },
		func(f *Facts) { f.FileSectionIDKnown, f.FileSectionID = true, 1 },
		func(f *Facts) { f.FileInterfaceIDKnown = true },
		func(f *Facts) { f.FileInterfaceIDKnown, f.FileInterfaceID = true, 1 },
		func(f *Facts) { f.ObservationDomainKnown = true },
		func(f *Facts) { f.ObservationDomainKnown, f.ObservationDomain = true, 1 },
		func(f *Facts) { f.NodeID, f.ProducerSessionID, f.CaptureEpoch = "", "", "" },
	}
	seen := map[string]bool{}
	for _, mutate := range variants {
		facts := base
		mutate(&facts)
		scope, err := New(facts)
		require.NoError(t, err)
		key, err := FileCorrelationKey(scope)
		require.NoError(t, err)
		require.True(t, ValidFileCorrelationKey(key))
		require.False(t, seen[key], "physical contexts must not collide: %+v", facts)
		seen[key] = true
		for cut := 0; cut < len(key); cut++ {
			require.False(t, ValidFileCorrelationKey(key[:cut]))
		}
		require.False(t, ValidFileCorrelationKey(key+"suffix"))
	}
	_, err := FileCorrelationKey(Scope{})
	require.ErrorIs(t, err, ErrInvalidScope)
}

func TestFileAssociationAndStreamKeysHaveDifferentPacketLayerBoundaries(t *testing.T) {
	base := Facts{InputFile: "same.pcapng", FileArgumentIndexKnown: true, FileSectionIDKnown: true, FileInterfaceIDKnown: true}
	scope, err := New(base)
	require.NoError(t, err)
	association, err := FileCorrelationKey(scope)
	require.NoError(t, err)
	stream, err := FileStreamKey(scope)
	require.NoError(t, err)
	labels := base
	labels.InterfaceName, labels.InterfaceIndex, labels.InterfaceIndexKnown = "display-only", 9, true
	labeled, err := New(labels)
	require.NoError(t, err)
	otherAssociation, err := FileCorrelationKey(labeled)
	require.NoError(t, err)
	otherStream, err := FileStreamKey(labeled)
	require.NoError(t, err)
	require.Equal(t, association, otherAssociation)
	require.Equal(t, stream, otherStream)
	vlan, err := NewVLANLayer(0x8100, 7)
	require.NoError(t, err)
	seen := map[string]bool{stream: true}
	for _, facts := range []Facts{
		func() Facts { f := base; f.IPVersion = IPv4; return f }(),
		func() Facts { f := base; f.IPVersion = IPv6; return f }(),
		func() Facts { f := base; f.EncapsulationKnown = true; return f }(),
		func() Facts { f := base; f.EncapsulationKnown, f.Layers = true, []Layer{vlan}; return f }(),
	} {
		packetScope, err := New(facts)
		require.NoError(t, err)
		key, err := FileCorrelationKey(packetScope)
		require.NoError(t, err)
		require.Equal(t, association, key, "logical SDP media may use another IP or encapsulation")
		key, err = FileStreamKey(packetScope)
		require.NoError(t, err)
		require.False(t, seen[key], "byte streams require packet-layer isolation")
		seen[key] = true
	}
	_, err = FileStreamKey(Scope{})
	require.ErrorIs(t, err, ErrInvalidScope)
}

func TestFileCorrelationKeyRejectsNoncanonicalAvailabilityAndLengths(t *testing.T) {
	scope, err := New(Facts{InputFile: "f"})
	require.NoError(t, err)
	key, err := FileCorrelationKey(scope)
	require.NoError(t, err)
	for _, mutate := range []func([]byte){
		func(b []byte) { b[len(b)-1] = 1 },
		func(b []byte) { b[len(b)-5] = 2 },
		func(b []byte) { b[len(fileCorrelationPrefix)] = 0xff },
		func(b []byte) { b[len(b)-21] = 0xff },
	} {
		invalid := []byte(key)
		mutate(invalid)
		require.False(t, ValidFileCorrelationKey(string(invalid)))
	}
}

func TestFileCorrelationRoutingDomainIsSeparateCanonicalOwnership(t *testing.T) {
	scope, err := New(Facts{InputFile: "same.pcapng", ObservationDomain: 17, ObservationDomainKnown: true})
	require.NoError(t, err)
	physical, err := FileCorrelationKey(scope)
	require.NoError(t, err)
	zero, err := FileCorrelationDomainKey(physical, 0)
	require.NoError(t, err)
	one, err := FileCorrelationDomainKey(physical, 1)
	require.NoError(t, err)
	require.NotEqual(t, physical, zero, "a bound domain zero differs from absent routing ownership")
	require.NotEqual(t, zero, one)
	require.True(t, ValidFileCorrelationKey(zero))
	require.True(t, ValidFileCorrelationKey(one))
	_, err = FileCorrelationDomainKey(zero, 1)
	require.ErrorIs(t, err, ErrInvalidScope, "another owner cannot rewrap an existing binding")
	require.False(t, ValidFileCorrelationKey(fileCorrelationDomainPrefix+"\x00\x00\x00\x01"+zero))
	for cut := 0; cut < len(zero); cut++ {
		require.False(t, ValidFileCorrelationKey(zero[:cut]))
	}
	require.False(t, ValidFileCorrelationKey(zero+"suffix"))
	domain, known := scope.ObservationDomain()
	require.Equal(t, uint32(17), domain, "routing must not overwrite physical facts")
	require.True(t, known)
}
