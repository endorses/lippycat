package radius

import (
	"math"
	"net/netip"
	"reflect"
	"testing"
	"time"
	"unsafe"

	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestRetainedCloneSizeFields(t *testing.T) {
	zone := netip.MustParseAddr("fe80::1%eth0")
	endpoint := netip.AddrPortFrom(zone, 1812)
	scope := CaptureScope{OriginNodeID: "a", SourceID: "bb", OperatorScope: "ccc", ProfileRevision: "dddd"}
	tests := []struct {
		name        string
		observation Observation
		extra       uint64
	}{
		{"packet", Observation{Packet: []byte{1, 2, 3}}, 3},
		{"scope", Observation{Scope: scope}, 10},
		{"association", Observation{Association: Association{Status: "status"}}, 6},
		{"endpoints", Observation{Endpoints: Endpoints{Source: endpoint, Destination: endpoint, Client: endpoint, Server: endpoint}}, 16},
		{"message", Observation{Message: &Message{Raw: []byte{1, 2}}}, uint64(unsafe.Sizeof(Message{})) + 2},
		{"attributes", Observation{Message: &Message{Attributes: []Attribute{{Raw: []byte{1, 2}, Value: []byte{3}}}}}, uint64(unsafe.Sizeof(Message{})+unsafe.Sizeof(Attribute{})) + 3},
		{"vendor", Observation{Message: &Message{Attributes: []Attribute{{VendorAttributes: []VendorAttribute{{Raw: []byte{1}, Value: []byte{2, 3}}}}}}}, uint64(unsafe.Sizeof(Message{})+unsafe.Sizeof(Attribute{})+unsafe.Sizeof(VendorAttribute{})) + 3},
		{"nas addresses", Observation{NAS: NASIdentity{IPv4: []netip.Addr{zone}, IPv6: []netip.Addr{zone, zone}}}, 3*uint64(unsafe.Sizeof(netip.Addr{})) + 12},
		{"nas values", Observation{NAS: NASIdentity{Identifiers: [][]byte{{1}, {2, 3}}, PortIDs: [][]byte{{4}}, AgentCircuitIDs: [][]byte{{5, 6}}}}, 4*uint64(unsafe.Sizeof([]byte{})) + 6},
		{"direct", Observation{Direct: []AttributionReference{{CriterionGroupID: "group", TaskID: "task", Scope: scope, Criteria: []CriterionReference{{TargetKind: "kind", FilterID: "filter", Value: []byte{1, 2}}}}}}, uint64(unsafe.Sizeof(AttributionReference{})+unsafe.Sizeof(CriterionReference{})) + 31},
		{"inherited", Observation{Inherited: []AttributionReference{{CriterionGroupID: "group", TaskID: "task", Scope: scope, Criteria: []CriterionReference{{TargetKind: "kind", FilterID: "filter", Value: []byte{1, 2}}}}}}, uint64(unsafe.Sizeof(AttributionReference{})+unsafe.Sizeof(CriterionReference{})) + 31},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			n, ok := test.observation.RetainedCloneSize()
			require.True(t, ok)
			require.Equal(t, uint64(unsafe.Sizeof(Observation{}))+test.extra, n)
		})
	}
	var absent *Observation
	n, ok := absent.RetainedCloneSize()
	require.True(t, ok)
	require.Zero(t, n)
	require.Nil(t, absent.CloneRetained())
}

func TestRetainedSizeOverflow(t *testing.T) {
	s := retainedSize{ok: true}
	s.add(math.MaxUint64)
	require.True(t, s.ok)
	s.add(0)
	require.True(t, s.ok)
	s.add(1)
	require.False(t, s.ok)
	s.add(0)
	require.False(t, s.ok)

	s = retainedSize{ok: true}
	if unsafe.Sizeof(uintptr(0)) == 8 {
		s.items(2, ^uintptr(0))
		require.False(t, s.ok)
	}
	s = retainedSize{ok: true}
	s.items(-1, 1)
	require.False(t, s.ok)
	s = retainedSize{n: math.MaxUint64 - 3, ok: true}
	s.items(3, 1)
	require.True(t, s.ok)
	require.Equal(t, uint64(math.MaxUint64), s.n)
	s.items(1, 1)
	require.False(t, s.ok)
}

func TestCloneRetainedOwnsCompleteGraph(t *testing.T) {
	// Repeated fields deliberately alias the same source storage. Each clone
	// field must receive its own backing, even when values are identical.
	bytes := make([]byte, 3, 64)
	copy(bytes, []byte{1, 2, 3})
	text := "shared retained text"
	scope := CaptureScope{OriginNodeID: text, Epoch: [16]byte{1}, SourceID: text, OperatorScope: text, ProfileRevision: text}
	ref := AttributionReference{CriterionGroupID: text, TaskID: text, TaskGeneration: 7, Scope: scope, Criteria: []CriterionReference{{TargetKind: text, FilterID: text, FilterRevision: 8, AttributeType: 9, VendorID: 10, VendorType: 11, Value: bytes}, {Value: []byte{}}}}
	addr := netip.MustParseAddr("fe80::1%zone")
	endpoint := netip.AddrPortFrom(addr, 1813)
	now := time.Now()
	o := &Observation{
		Capture: CaptureInfo{Timestamp: now, LinkType: layers.LinkTypeEthernet, CapturedLength: 123, OriginalLength: 456, ID: Identity{Epoch: [16]byte{3}, Sequence: 4}},
		Scope:   scope, Endpoints: Endpoints{IPFamily: 6, Source: endpoint, Destination: endpoint, Client: endpoint, Server: endpoint}, Packet: bytes,
		Message:     &Message{Code: 4, Identifier: 5, Length: 6, Authenticator: [16]byte{7}, Raw: bytes, Attributes: []Attribute{{Type: 8, Raw: bytes, Value: bytes, VendorID: 9, VendorAttributes: []VendorAttribute{{Type: 10, Raw: bytes, Value: bytes}, {Raw: []byte{}}}}, {Value: []byte{}, VendorAttributes: []VendorAttribute{}}}},
		NAS:         NASIdentity{IPv4: []netip.Addr{netip.MustParseAddr("192.0.2.1")}, IPv6: []netip.Addr{addr, addr}, Identifiers: [][]byte{bytes, bytes, nil, {}}, PortIDs: [][]byte{bytes}, AgentCircuitIDs: [][]byte{bytes}},
		Association: Association{Status: AssociationStatus(text), RequestInstanceID: Identity{Sequence: 11}, RequestObservationID: Identity{Sequence: 12}, RequestFirstSeen: now},
		Direct:      []AttributionReference{ref, ref}, Inherited: []AttributionReference{ref},
	}
	require.Zero(t, testing.AllocsPerRun(100, func() {
		n, ok := o.RetainedCloneSize()
		if !ok || n == 0 {
			panic("invalid retained size")
		}
	}))
	clone := o.CloneRetained()
	require.Equal(t, o, clone)
	require.NotSame(t, o, clone)
	require.NotSame(t, o.Message, clone.Message)
	seen := make(map[uintptr]string)
	checkRetainedOwnership(t, reflect.ValueOf(*o), reflect.ValueOf(*clone), "observation", seen)
	bytes[0] = 99
	require.Equal(t, byte(1), clone.Packet[0])
	clone.Direct[0].Criteria[0].Value[0] = 44
	require.Equal(t, byte(1), clone.Direct[1].Criteria[0].Value[0])
	require.Equal(t, byte(1), clone.Inherited[0].Criteria[0].Value[0])

	for _, empty := range []*Observation{{}, {Packet: []byte{}, Message: &Message{Raw: []byte{}, Attributes: []Attribute{}}, NAS: NASIdentity{IPv4: []netip.Addr{}, IPv6: []netip.Addr{}, Identifiers: [][]byte{}, PortIDs: [][]byte{}, AgentCircuitIDs: [][]byte{}}, Direct: []AttributionReference{}, Inherited: []AttributionReference{}}} {
		copy := empty.CloneRetained()
		require.True(t, reflect.DeepEqual(empty, copy), "preserve nil and empty slices")
		checkRetainedOwnership(t, reflect.ValueOf(*empty), reflect.ValueOf(*copy), "empty", make(map[uintptr]string))
	}
}

func checkRetainedOwnership(t *testing.T, source, clone reflect.Value, path string, seen map[uintptr]string) {
	t.Helper()
	if source.Type() == reflect.TypeOf(time.Time{}) || source.Type() == reflect.TypeOf(netip.Addr{}) || source.Type() == reflect.TypeOf(netip.AddrPort{}) {
		return // Immutable runtime-owned internals are explicitly shared.
	}
	switch source.Kind() {
	case reflect.Struct:
		for i := 0; i < source.NumField(); i++ {
			checkRetainedOwnership(t, source.Field(i), clone.Field(i), path+"."+source.Type().Field(i).Name, seen)
		}
	case reflect.Pointer:
		if !source.IsNil() {
			checkRetainedOwnership(t, source.Elem(), clone.Elem(), path+"*", seen)
		}
	case reflect.Slice:
		require.Equal(t, clone.Len(), clone.Cap(), path)
		if source.Len() != 0 {
			require.NotEqual(t, source.Pointer(), clone.Pointer(), path)
			previous, exists := seen[clone.Pointer()]
			require.False(t, exists, "%s aliases %s", path, previous)
			seen[clone.Pointer()] = path
		}
		for i := 0; i < source.Len(); i++ {
			checkRetainedOwnership(t, source.Index(i), clone.Index(i), path+"[]", seen)
		}
	case reflect.String:
		if source.Len() != 0 {
			src, dst := source.String(), clone.String()
			require.NotEqual(t, uintptr(unsafe.Pointer(unsafe.StringData(src))), uintptr(unsafe.Pointer(unsafe.StringData(dst))), path)
			pointer := uintptr(unsafe.Pointer(unsafe.StringData(dst)))
			previous, exists := seen[pointer]
			require.False(t, exists, "%s aliases %s", path, previous)
			seen[pointer] = path
		}
	}
}
