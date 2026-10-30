package pcapgo

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

func TestClassicPCAPFullWidthLinkTypeRoundTrip(t *testing.T) {
	for _, code := range []uint32{256, 276, 65535} {
		var output bytes.Buffer
		writer := NewWriterNanos(&output)
		if err := writer.WriteFileHeader(65535, layers.LinkType(code)); err != nil {
			t.Fatal(err)
		}
		payload := []byte{1, 2, 3}
		ci := gopacket.CaptureInfo{Timestamp: time.Unix(100, 567891), CaptureLength: len(payload), Length: 20}
		if err := writer.WritePacket(ci, payload); err != nil {
			t.Fatal(err)
		}
		reader, err := NewReader(bytes.NewReader(output.Bytes()))
		if err != nil {
			t.Fatal(err)
		}
		if uint32(reader.LinkType()) != code {
			t.Errorf("PCAP link type = %d, want %d", reader.LinkType(), code)
		}
		raw, got, err := reader.ReadPacketData()
		if err != nil || !bytes.Equal(payload, raw) || got.CaptureLength != ci.CaptureLength || got.Length != ci.Length || !got.Timestamp.Equal(ci.Timestamp) {
			t.Errorf("PCAP round trip data/metadata = %x %+v %v", raw, got, err)
		}
	}
}

func TestClassicPCAPNetworkWordMetadataDoesNotChangeLinkCode(t *testing.T) {
	var output bytes.Buffer
	if err := NewWriter(&output).WriteFileHeader(65535, layers.LinkType(276)); err != nil {
		t.Fatal(err)
	}
	for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		header := append([]byte(nil), output.Bytes()...)
		order.PutUint32(header[0:4], magicMicroseconds)
		order.PutUint16(header[4:6], versionMajor)
		order.PutUint16(header[6:8], versionMinor)
		order.PutUint32(header[16:20], 65535)
		order.PutUint32(header[20:24], 0xa4000000|276)
		reader, err := NewReader(bytes.NewReader(header))
		if err != nil {
			t.Fatal(err)
		}
		if reader.LinkType() != layers.LinkType(276) {
			t.Errorf("network word metadata entered link code: %d", reader.LinkType())
		}
	}
}

func TestClassicPCAPRejectsOutOfRangeLinkBeforeWriting(t *testing.T) {
	for _, code := range []uint32{65536, ^uint32(0)} {
		var output bytes.Buffer
		writer := NewWriter(&output)
		if err := writer.WriteFileHeader(65535, layers.LinkType(code)); err == nil {
			t.Errorf("accepted out-of-range link code %d", code)
		}
		if output.Len() != 0 {
			t.Fatalf("invalid link code %d wrote a partial header", code)
		}
		if err := writer.WriteFileHeader(65535, layers.LinkType(276)); err != nil {
			t.Fatal(err)
		}
		reader, err := NewReader(bytes.NewReader(output.Bytes()))
		if err != nil || reader.LinkType() != layers.LinkType(276) {
			t.Fatalf("writer could not recover after rejected header: %v", err)
		}
	}
}

func TestPCAPNGFullWidthLinkTypeRoundTrip(t *testing.T) {
	for _, code := range []uint32{256, 276, 65535} {
		var output bytes.Buffer
		writer, err := NewNgWriter(&output, layers.LinkType(code))
		if err != nil {
			t.Fatal(err)
		}
		payload := []byte{1, 2, 3}
		ci := gopacket.CaptureInfo{Timestamp: time.Unix(100, 567891), CaptureLength: len(payload), Length: 20}
		if err := writer.WritePacket(ci, payload); err != nil {
			t.Fatal(err)
		}
		if err := writer.Flush(); err != nil {
			t.Fatal(err)
		}
		reader, err := NewNgReader(bytes.NewReader(output.Bytes()), DefaultNgReaderOptions)
		if err != nil {
			t.Fatal(err)
		}
		if uint32(reader.LinkType()) != code {
			t.Errorf("PCAPNG link type = %d, want %d", reader.LinkType(), code)
		}
		raw, got, err := reader.ReadPacketData()
		if err != nil || !bytes.Equal(payload, raw) || got.CaptureLength != ci.CaptureLength || got.Length != ci.Length || !got.Timestamp.Equal(ci.Timestamp) {
			t.Errorf("PCAPNG round trip data/metadata = %x %+v %v", raw, got, err)
		}
	}
}

func TestPCAPNGRejectsOutOfRangeLinkBeforeStateOrOutputChanges(t *testing.T) {
	for _, code := range []uint32{65536, ^uint32(0)} {
		var output bytes.Buffer
		if writer, err := NewNgWriter(&output, layers.LinkType(code)); err == nil || writer != nil {
			t.Fatalf("accepted out-of-range initial link code %d", code)
		}
		if output.Len() != 0 {
			t.Fatal("invalid initial interface wrote a section header")
		}
		writer, err := NewNgWriter(&output, layers.LinkType(276))
		if err != nil {
			t.Fatal(err)
		}
		if err := writer.Flush(); err != nil {
			t.Fatal(err)
		}
		before := append([]byte(nil), output.Bytes()...)
		intf := DefaultNgInterface
		intf.LinkType = layers.LinkType(code)
		if _, err := writer.AddInterface(intf); err == nil {
			t.Errorf("accepted out-of-range added link code %d", code)
		}
		if err := writer.Flush(); err != nil {
			t.Fatal(err)
		}
		if writer.intf != 1 || !bytes.Equal(output.Bytes(), before) {
			t.Fatal("rejected interface changed writer state/output")
		}
		intf.LinkType = layers.LinkType(65535)
		id, err := writer.AddInterface(intf)
		if err != nil || id != 1 {
			t.Fatalf("valid interface after rejection: id=%d error=%v", id, err)
		}
	}
}
