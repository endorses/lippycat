//go:build tap || all

package tap

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/sms"
	"github.com/endorses/lippycat/internal/pkg/smsflow"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func finiteSMSClockMessage(callID, text string, reference, part byte) []byte {
	user := []byte{5, 0, 3, reference, 2, part}
	for _, unit := range utf16.Encode([]rune(text)) {
		user = append(user, byte(unit>>8), byte(unit))
	}
	tpdu := append([]byte{0x41, 0, 2, 0x91, 0x21, 0, 8, byte(len(user))}, user...)
	body := append([]byte{0, part + 1, 0, 0, byte(len(tpdu))}, tpdu...)
	payload := []byte(fmt.Sprintf("MESSAGE sip:bob@example.test SIP/2.0\r\nFrom: <sip:alice@example.test>;tag=alice\r\nTo: <sip:bob@example.test>\r\nCall-ID: %s\r\nCSeq: 1 MESSAGE\r\nVia: SIP/2.0/TCP peer;branch=z9hG4bK-%s\r\nContent-Type: application/vnd.3gpp.sms\r\nContent-Length: %d\r\n\r\n", callID, callID, len(body)))
	return append(payload, body...)
}

// PCAPNG uses a signed seconds offset so physical Go-zero and an untimed SPB
// are distinct facts, without a nanosecond timestamp roundtrip in the fixture.
func finiteSMSClockFile(t *testing.T, missing, gap, unfinished bool) string {
	t.Helper()
	var out bytes.Buffer
	block := func(kind uint32, body []byte) {
		raw := make([]byte, len(body)+12)
		binary.LittleEndian.PutUint32(raw, kind)
		binary.LittleEndian.PutUint32(raw[4:], uint32(len(raw)))
		copy(raw[8:], body)
		binary.LittleEndian.PutUint32(raw[len(raw)-4:], uint32(len(raw)))
		out.Write(raw)
	}
	section := make([]byte, 16)
	binary.LittleEndian.PutUint32(section, 0x1a2b3c4d)
	binary.LittleEndian.PutUint16(section[4:], 1)
	binary.LittleEndian.PutUint64(section[8:], ^uint64(0))
	block(0x0a0d0d0a, section)
	intf := make([]byte, 8)
	binary.LittleEndian.PutUint16(intf, uint16(layers.LinkTypeRaw))
	binary.LittleEndian.PutUint32(intf[4:], 65535)
	resolution := make([]byte, 8)
	binary.LittleEndian.PutUint16(resolution, 9)
	binary.LittleEndian.PutUint16(resolution[2:], 1)
	resolution[4] = 9
	intf = append(intf, resolution...)
	offset := make([]byte, 12)
	binary.LittleEndian.PutUint16(offset, 14)
	binary.LittleEndian.PutUint16(offset[2:], 8)
	binary.LittleEndian.PutUint64(offset[4:], uint64(time.Time{}.Unix()))
	intf = append(intf, offset...)
	intf = append(intf, make([]byte, 4)...)
	block(1, intf)
	record := func(raw []byte, at time.Duration, untimed bool) {
		header := 20
		kind := uint32(6)
		if untimed {
			header = 4
			kind = 3
		}
		body := make([]byte, header+(len(raw)+3)&^3)
		if untimed {
			binary.LittleEndian.PutUint32(body, uint32(len(raw)))
		} else {
			ticks := uint64(at)
			binary.LittleEndian.PutUint32(body[4:], uint32(ticks>>32))
			binary.LittleEndian.PutUint32(body[8:], uint32(ticks))
			binary.LittleEndian.PutUint32(body[12:], uint32(len(raw)))
			binary.LittleEndian.PutUint32(body[16:], uint32(len(raw)))
		}
		copy(body[header:], raw)
		block(kind, body)
	}
	seq := uint32(1)
	for i, item := range []struct {
		id, text  string
		ref, part byte
	}{{"sms-first", "hel", 42, 1}, {"sms-second", "lo", 42, 2}, {"sms-unfinished", "never", 43, 1}} {
		if i == 2 && !unfinished {
			break
		}
		payload := finiteSMSClockMessage(item.id, item.text, item.ref, item.part)
		if i == 1 && gap {
			seq += 10
		}
		packet := tapTCPPacket(t, "capture", seq, payload, time.Time{}.Add(time.Duration(i)*time.Second))
		record(packet.Packet.Data(), time.Duration(i)*time.Second, i == 0 && missing)
		seq += uint32(len(payload))
	}
	// This valid UDP record establishes raw replay progress while BPF excludes it.
	tail := tapAdmissionPacket(t, "capture", []byte("excluded tail"), false)
	record(tail.Packet.Data(), time.Hour, false)
	path := filepath.Join(t.TempDir(), "sms-clocks.pcapng")
	require.NoError(t, os.WriteFile(path, out.Bytes(), 0600))
	return path
}

type finiteSMSClockRouting struct {
	*tapVoIPRouting
	local     *source.LocalSource
	beforeEOF smsflow.Stats
}

func (r *finiteSMSClockRouting) FinishCapture(ctx context.Context) error {
	// Record the actual pre-EOF state behind the same native parser/sink/injection
	// drain used for midstream progress. The final excluded tail must not age it yet.
	if err := r.tapVoIPRouting.DrainCapture(ctx); err != nil {
		return err
	}
	r.beforeEOF = r.local.SMSStats()
	return r.tapVoIPRouting.FinishCapture(ctx)
}

type finiteSMSClockOutput struct {
	at       time.Time
	missing  bool
	metadata *data.PacketMetadata
}

func TestTapFiniteNativeSMSAssemblyUsesOrderedReplayClock(t *testing.T) {
	for _, tc := range []struct {
		name                                  string
		missing, gap, unfinished, acceptedUDP bool
	}{
		{name: "physical zero and incomplete tail", unfinished: true},
		{name: "untimed first record", missing: true, unfinished: true},
		{name: "native EOF releases queued gap before final expiry", gap: true},
		{name: "accepted UDP expires queued SIP TCP before native EOF", gap: true, acceptedUDP: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			routing := finiteTestRouting(t)
			bpf := "tcp"
			if tc.acceptedUDP {
				bpf = "tcp or udp"
			}
			local := source.NewLocalSource(source.LocalSourceConfig{ProcessorID: "finite-sms", OfflineFiles: []string{finiteSMSClockFile(t, tc.missing, tc.gap, tc.unfinished)}, BPFFilter: bpf, ProtocolMode: "voip", BatchSize: 100, BatchTimeout: time.Hour, BufferSize: 4, BatchBuffer: 1})
			require.NoError(t, local.SetSIPRetention(routing.retention))
			require.NoError(t, local.SetSMSConfig(smsflow.Config{Keywords: []string{"hello"}, Assembly: sms.Config{Lifetime: time.Minute}}))
			owner := &finiteSMSClockRouting{tapVoIPRouting: routing, local: local}
			local.SetApplicationFilter(finiteSourceTapFilter{})
			local.SetVoIPProcessor(routing.adapter)
			local.SetTCPAssembler(owner)
			local.SetTCPInjectionChannel(routing.injection)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- local.Start(ctx) }()
			outputs := make(chan []finiteSMSClockOutput, 1)
			go func() {
				var retained []finiteSMSClockOutput
				for batch := range local.Batches() {
					for _, e := range batch.Envelopes {
						carrier, err := grpcadapter.NativeCapturedPacketCarrier(e)
						if err != nil {
							t.Error(err)
							continue
						}
						metadata := proto.Clone(carrier.Metadata).(*data.PacketMetadata)
						retained = append(retained, finiteSMSClockOutput{e.CaptureTime, e.Source.PacketProvenance != nil && e.Source.PacketProvenance.Context.TimestampMissing, metadata})
					}
					batch.RunAfterProcess()
					batch.ReleaseForwardingPayloads()
				}
				outputs <- retained
			}()
			select {
			case err := <-done:
				require.NoError(t, err)
			case <-ctx.Done():
				t.Fatal("finite native SMS did not join")
			}
			var got []finiteSMSClockOutput
			select {
			case got = <-outputs:
			case <-ctx.Done():
				t.Fatal("native SMS output did not close")
			}
			expectedOutputs := 2
			if tc.acceptedUDP {
				expectedOutputs++
			}
			require.Len(t, got, expectedOutputs, "keyword split across ordered native messages must release both original messages")
			for i, item := range got[:2] {
				require.Equal(t, fmt.Sprintf("sms-%s", []string{"first", "second"}[i]), item.metadata.GetSip().GetCallId())
				require.Equal(t, "hello", item.metadata.GetSip().GetSms().GetAssembly().GetText())
				require.Equal(t, data.SMSMetadata_ASSEMBLY_STATUS_COMPLETE, item.metadata.GetSip().GetSms().GetAssembly().GetStatus())
				require.True(t, time.Time{}.Add(time.Duration(i)*time.Second).Equal(item.at))
				require.Equal(t, i == 0 && tc.missing, item.missing)
			}
			if tc.acceptedUDP {
				require.Zero(t, owner.beforeEOF.PendingMessages, "accepted UDP must retire TCP input and join its SMS callback before EOF")
				require.True(t, got[2].at.Equal(time.Time{}.Add(time.Hour)), "the ordinary UDP original follows both completed SMS packets")
				require.Nil(t, got[2].metadata.GetSip().GetSms())
			} else {
				require.Equal(t, 1, owner.beforeEOF.PendingMessages, "incomplete group must remain until ordered native EOF; excluded future record cannot age earlier callbacks")
			}
			final, known := local.FinalObservation()
			require.True(t, known)
			require.True(t, time.Time{}.Add(time.Hour).Equal(final))
			require.Zero(t, local.SMSStats().PendingMessages)
			expected := uint64(3)
			if tc.unfinished {
				expected = 4
			}
			require.Equal(t, expected, local.Stats().PacketsCaptured)
			routing.Close()
			require.Zero(t, routing.retention.Snapshot().PayloadBytes)
			require.Zero(t, routing.retention.Snapshot().MetadataBytes)
		})
	}
}
