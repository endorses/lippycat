package eventanalysis

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func TestNativeFileUDPVerifiesGroupBeforeProtocolAdmission(t *testing.T) {
	at := time.Unix(1_700_000_000, 37)
	buffer := gopacket.NewSerializeBuffer()
	queryName := strings.Repeat("x", 50) + ".example"
	dns := &layers.DNS{ID: 91, Questions: []layers.DNSQuestion{{Name: []byte(queryName), Type: layers.DNSTypeA, Class: layers.DNSClassIN}}}
	require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true}, dns))
	frames := eventfixture.UDPFragmentFrames(t, false, 33, 53, buffer.Bytes())
	info := readNativeUDPFragments(t, at, frames)
	e := captureadapter.FromPacketInfo(info, pipeline.SourcePCAPReplay)
	require.NotNil(t, e)
	group := e.FragmentOriginals
	require.Equal(t, 2, group.Len())
	r, d, sink := testRuntime(t, 16)
	t.Cleanup(func() { r.Close(); require.NoError(t, d.Close(context.Background())) })
	observe := func(src Source) (bool, error) {
		accepted, err := r.ObserveEnvelopesAccepted(src, []*pipeline.PacketEnvelope{e})
		require.Len(t, accepted, 1)
		return accepted[0], err
	}
	tag, err := observationscope.NewVLANLayer(0x8100, 99)
	require.NoError(t, err)
	other, err := observationscope.New(observationscope.Facts{EncapsulationKnown: true, Layers: []observationscope.Layer{tag}})
	require.NoError(t, err)
	accepted, err := observe(Source{CheckedEncapsulationScope: other})
	require.ErrorContains(t, err, "selected capture scope or encapsulation")
	require.False(t, accepted)
	progress := e.Source.ObservationTime
	e.Source.ObservationTime = e.CaptureTime
	accepted, err = observe(Source{})
	require.ErrorContains(t, err, "observation progress")
	require.False(t, accepted)
	e.Source.ObservationTime = progress
	var altered []packetview.FragmentRecord
	for i := 0; i < group.Len(); i++ {
		data, link, ci, ordinal, known := group.Record(i)
		altered = append(altered, packetview.FragmentRecord{Data: bytes.Clone(data), LinkType: link, Capture: ci, PhysicalOrdinal: ordinal, TimestampKnown: known})
	}
	altered[0].Data[len(altered[0].Data)-1] ^= 1
	e.FragmentOriginals, err = packetview.NewFragmentOriginals(altered)
	require.NoError(t, err)
	accepted, err = observe(Source{})
	require.ErrorContains(t, err, "verify native file UDP fragments")
	require.False(t, accepted)
	require.Zero(t, r.Stats().Observed)
	require.False(t, r.clocks[clockdomain.Replay].watermarkKnown)

	e.FragmentOriginals = group
	accepted, err = observe(Source{})
	require.NoError(t, err)
	require.True(t, accepted)
	require.EqualValues(t, 1, r.Stats().Observed)
	require.True(t, at.Equal(r.clocks[clockdomain.Replay].watermark))
	r.EOF()
	require.NoError(t, d.Flush(t.Context()))
	var rows, queries int
	sink.mu.Lock()
	defer sink.mu.Unlock()
	for _, event := range sink.events {
		switch ev := event.(type) {
		case events.DNSEvent:
			queries++
			require.Equal(t, queryName, ev.Query)
			require.True(t, e.CaptureTime.Equal(ev.Envelope().Timestamp))
		case events.ConnEvent:
			rows++
			require.EqualValues(t, 2, ev.OriginPackets)
			require.EqualValues(t, len(buffer.Bytes()), ev.OriginBytes)
		}
	}
	require.Equal(t, 1, rows)
	require.Equal(t, 1, queries)
}

func readNativeUDPFragments(t *testing.T, at time.Time, frames [2][]byte) capture.PacketInfo {
	t.Helper()
	filename := filepath.Join(t.TempDir(), "file.pcap")
	f, err := os.Create(filename)
	require.NoError(t, err)
	w := pcapgo.NewWriterNanos(f)
	require.NoError(t, w.WriteFileHeader(65535, layers.LinkTypeEthernet))
	for i, frame := range frames {
		require.NoError(t, w.WritePacket(gopacket.CaptureInfo{Timestamp: at.Add(-time.Duration(i) * time.Second), CaptureLength: len(frame), Length: len(frame)}, frame))
	}
	require.NoError(t, f.Close())
	var selected capture.PacketInfo
	require.NoError(t, capture.RunOfflineSourceOrderStream(t.Context(), []string{filename}, "", capture.CaptureOptions{SourceNodeID: "edge", ReassembleIPFragments: true, RetainFragmentOriginals: true}, func(_ context.Context, input <-chan capture.PacketInfo) error {
		for info := range input {
			if info.Packet != nil {
				require.Nil(t, selected.Packet)
				selected = info
			}
		}
		return nil
	}))
	require.NotNil(t, selected.FragmentOriginalRecords())
	return selected
}

func TestObservePacketWithVerifiedUDPFragments(t *testing.T) {
	at := time.Unix(1_700_000_000, 37)
	name := strings.Repeat("x", 50) + ".example"
	payload := canonicalDNSPayload(t, 7, name, false)
	frames := eventfixture.UDPFragmentFrames(t, false, 33, 18053, payload)
	file := readNativeUDPFragments(t, at, frames)
	fileGroup := file.FragmentOriginalRecords()
	live := liveUDPFragmentInfo(t, file)
	var err error
	for _, tc := range []struct {
		name   string
		info   capture.PacketInfo
		domain clockdomain.Domain
	}{{"file", file, clockdomain.Replay}, {"live", live, clockdomain.Live}} {
		t.Run(tc.name, func(t *testing.T) {
			info := tc.info
			var path observationscope.Scope
			var proof *capture.VerifiedUDPFragments
			if tc.domain == clockdomain.Replay {
				path, proof, err = capture.DeriveNativeFiniteUDPFragments(fileGroup, info.Packet.Data(), info.Provenance)
			} else {
				path, proof, err = capture.DeriveLiveUDPFragmentObservation(info.FragmentOriginals, info.Packet.Data(), info.LinkType)
			}
			require.NoError(t, err)
			layers, known := path.Encapsulation()
			prefix, err := observationscope.New(observationscope.Facts{EncapsulationKnown: known, Layers: layers})
			require.NoError(t, err)
			src := Source{NodeID: "edge", CaptureSource: "edge", ObservationScope: info.ObservationScope, CheckedEncapsulationScope: prefix}
			r, d, sink := dnsRetentionRuntime(t, dnsRetentionLimit(t), true, nil)
			_, err = r.ObservePacketWithVerifiedUDPFragments(src, info, nil)
			require.ErrorContains(t, err, "verified physical fragment group")
			wrong := info
			wrong.FragmentOriginals = live.FragmentOriginals
			if tc.domain == clockdomain.Live {
				wrong.FragmentOriginals = fileGroup
			}
			_, err = r.ObservePacketWithVerifiedUDPFragments(src, wrong, proof)
			require.ErrorContains(t, err, "verified physical fragment group")
			wrong = info
			if tc.domain == clockdomain.Replay {
				wrong.ObservationTime = info.Packet.Metadata().Timestamp
				_, err = r.ObservePacketWithVerifiedUDPFragments(src, wrong, proof)
				require.ErrorContains(t, err, "observation progress")
			} else {
				wrong.Interface = "eth1"
				_, err = r.ObservePacketWithVerifiedUDPFragments(src, wrong, proof)
				require.ErrorContains(t, err, "live capture source")
			}
			wrong = info
			data := bytes.Clone(info.Packet.Data())
			// Change the destination IPv4 address without changing lengths.
			data[14+19] ^= 1
			wrong.Packet = gopacket.NewPacket(data, info.LinkType, gopacket.Default)
			*wrong.Packet.Metadata() = *info.Packet.Metadata()
			_, err = r.ObservePacketWithVerifiedUDPFragments(src, wrong, proof)
			require.ErrorContains(t, err, "differs from verified fragmented UDP")
			require.Zero(t, r.Stats().Observed)
			require.False(t, r.clocks[tc.domain].watermarkKnown)

			outcome, err := r.ObservePacketWithVerifiedUDPFragments(src, info, proof)
			require.NoError(t, err)
			require.Equal(t, ObservationOutcome{}, outcome)
			require.EqualValues(t, 1, r.Stats().Observed)
			if tc.domain == clockdomain.Replay {
				require.True(t, at.Equal(r.clocks[tc.domain].watermark))
			}
			r.EOF()
			require.NoError(t, d.Flush(t.Context()))
			var rows, queries int
			for _, event := range sink.events {
				switch ev := event.(type) {
				case events.DNSEvent:
					queries++
					require.Equal(t, name, ev.Query)
					require.True(t, info.Packet.Metadata().Timestamp.Equal(ev.Envelope().Timestamp))
				case events.ConnEvent:
					rows++
					require.EqualValues(t, 2, ev.OriginPackets)
					require.EqualValues(t, len(payload), ev.OriginBytes)
					require.EqualValues(t, 2*20+8+len(payload), ev.OriginIPBytes)
					require.True(t, at.Add(-time.Second).Equal(ev.Envelope().Timestamp))
					require.Equal(t, time.Second, ev.Duration)
				}
			}
			require.Equal(t, 1, rows)
			require.Equal(t, 1, queries)

			reservation, err := DNSDecodingReservation(payload)
			require.NoError(t, err)
			limited, _, _ := dnsRetentionRuntime(t, reservation-1, true, nil)
			outcome, err = limited.ObservePacketWithVerifiedUDPFragments(src, info, proof)
			require.NoError(t, err)
			require.Equal(t, ObservationOutcome{RetentionRefusals: 1}, outcome)
		})
	}
}

func liveUDPFragmentInfo(t *testing.T, file capture.PacketInfo) capture.PacketInfo {
	t.Helper()
	live := capture.PacketInfo{LinkType: file.LinkType, Packet: gopacket.NewPacket(file.Packet.Data(), file.LinkType, gopacket.Default), Interface: "eth0"}
	live.Packet.Metadata().CaptureInfo = file.Packet.Metadata().CaptureInfo
	live.Packet.Metadata().AncillaryData = nil
	var err error
	live.ObservationScope, err = observationscope.New(observationscope.Facts{NodeID: "edge", CaptureEpoch: "pass", InterfaceName: live.Interface, LiveHandleIndexKnown: true})
	require.NoError(t, err)
	var records []packetview.FragmentRecord
	for i := 0; i < file.FragmentOriginalRecords().Len(); i++ {
		data, link, ci, ordinal, known := file.FragmentOriginalRecords().Record(i)
		records = append(records, packetview.FragmentRecord{Data: data, LinkType: link, Capture: ci, PhysicalOrdinal: ordinal, TimestampKnown: known})
	}
	live.FragmentOriginals, err = packetview.NewLiveFragmentOriginalsOnHandle(records, 3, 0)
	require.NoError(t, err)
	return live
}

func TestLocalLiveEnvelopeConnectionUsesOnlyMatchingFragmentEvidence(t *testing.T) {
	at := time.Unix(1_700_000_000, 37)
	payload := canonicalDNSPayload(t, 7, strings.Repeat("x", 50)+".example", false)
	frames := eventfixture.UDPFragmentFrames(t, false, 33, 53, payload)
	live := liveUDPFragmentInfo(t, readNativeUDPFragments(t, at, frames))
	for _, mismatch := range []bool{false, true} {
		e := captureadapter.FromPacketInfo(live, pipeline.SourceLiveCapture)
		e.Source.NodeID = "edge"
		e.NativeLiveUDPOriginals, e.FragmentOriginals = e.FragmentOriginals, nil
		source := Source{NodeID: "producer", CaptureSource: "edge"}
		if mismatch {
			e.CaptureTime = e.CaptureTime.Add(time.Nanosecond)
		}
		r, d, sink := testRuntime(t, 16)
		accepted, err := r.ObserveEnvelopesAccepted(source, []*pipeline.PacketEnvelope{e})
		require.NoError(t, err)
		require.Equal(t, []bool{true}, accepted)
		r.Close()
		require.NoError(t, d.Close(t.Context()))
		var connections, queries int
		for _, ev := range sink.events {
			switch row := ev.(type) {
			case events.DNSEvent:
				queries++
			case events.ConnEvent:
				connections++
				require.EqualValues(t, len(payload), row.OriginBytes)
				if mismatch {
					require.EqualValues(t, 1, row.OriginPackets)
					require.EqualValues(t, 20+8+len(payload), row.OriginIPBytes)
					require.Zero(t, row.Duration)
				} else {
					require.EqualValues(t, 2, row.OriginPackets)
					require.EqualValues(t, 40+8+len(payload), row.OriginIPBytes)
					require.True(t, at.Add(-time.Second).Equal(row.Envelope().Timestamp))
					require.Equal(t, time.Second, row.Duration)
				}
			}
		}
		require.Equal(t, 1, connections)
		require.Equal(t, 1, queries)
	}
}
