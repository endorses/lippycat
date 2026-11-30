package source

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

type namedReadinessSource struct {
	terminalPipeFixture
	name string
}

func (f *namedReadinessSource) Name() string { return f.name }

type readinessInstaller struct {
	sources map[string]*namedReadinessSource
	entered chan struct{}
	release chan struct{}
	failure error
}

func (i readinessInstaller) Prepare(ctx context.Context, _ *pcap.Handle, name, _ string) (capture.PreparedFilter, error) {
	f := i.sources[name]
	closeWriter := sync.OnceFunc(func() { _ = f.writer.Close() })
	stop := context.AfterFunc(ctx, closeWriter)
	return &readinessAttachment{
		close: func() { stop(); closeWriter() },
		activate: func() error {
			if name == "second" {
				close(i.entered)
				select {
				case <-i.release:
					return i.failure
				case <-ctx.Done():
					return ctx.Err()
				}
			}
			return nil
		},
	}, nil
}

type readinessAttachment struct {
	activate func() error
	close    func()
}

func (a *readinessAttachment) Activate() error { return a.activate() }
func (a *readinessAttachment) Close() error    { a.close(); return nil }

func TestLocalCaptureReadinessWaitsForAllActivatedSources(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(map[bool]string{false: "active-then-stopped", true: "failed-activation"}[fail], func(t *testing.T) {
			installer := readinessInstaller{
				sources: make(map[string]*namedReadinessSource),
				entered: make(chan struct{}),
				release: make(chan struct{}),
			}
			record := buildTCPFlowPacket(t, "192.0.2.1", "192.0.2.2", 41000, 80, 1).Packet.Data()
			cooked := make([]byte, 20)
			binary.BigEndian.PutUint16(cooked, uint16(layers.EthernetTypeIPv4))
			binary.BigEndian.PutUint32(cooked[4:], 37)
			binary.BigEndian.PutUint16(cooked[8:], 1)
			records := map[string][]byte{"first": record, "second": append(cooked, record[14:]...)}
			links := map[string]layers.LinkType{"first": layers.LinkTypeEthernet, "second": layers.LinkTypeLinuxSLL2}
			at := time.Unix(163, 37)
			var devices []pcaptypes.PcapInterface
			for _, name := range []string{"first", "second"} {
				reader, writer, err := os.Pipe()
				require.NoError(t, err)
				t.Cleanup(func() { _ = reader.Close(); _ = writer.Close() })
				pcapWriter := pcapgo.NewWriterNanos(writer)
				require.NoError(t, pcapWriter.WriteFileHeader(65535, links[name]))
				raw := records[name]
				require.NoError(t, pcapWriter.WritePacket(gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(raw), Length: len(raw) + 7}, raw))
				f := &namedReadinessSource{name: name, terminalPipeFixture: terminalPipeFixture{reader: reader, writer: writer}}
				installer.sources[name] = f
				devices = append(devices, f)
			}
			if fail {
				installer.failure = errors.New("activation refused")
			}
			s := NewLocalSource(LocalSourceConfig{ProcessorID: "tap", BufferSize: 8, BatchBuffer: 2, BatchSize: 1, FilterInstaller: installer,
				CaptureInterfaces: func() []pcaptypes.PcapInterface { return devices },
			})
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- s.Start(ctx) }()
			waitTerminalCapture(t, installer.entered)
			require.False(t, s.CaptureReady())
			require.Empty(t, s.CaptureActivationEpoch())
			require.Zero(t, s.stats.packetsCaptured.Load(), "prepared handles cannot admit records before coordinated activation")
			select {
			case <-s.InitialCaptureReady():
				t.Fatal("initial readiness published before the last activation")
			default:
			}
			close(installer.release)
			if !fail {
				waitTerminalCapture(t, s.InitialCaptureReady())
				require.True(t, s.CaptureReady())
				epoch := s.CaptureActivationEpoch()
				require.NotEmpty(t, epoch)
				seen := make(map[string]bool)
				for range devices {
					select {
					case batch := <-s.Batches():
						require.NotNil(t, batch)
						require.Len(t, batch.Envelopes, 1)
						packet := batch.Envelopes[0]
						scope := packet.Source.ObservationScope
						name := scope.InterfaceName()
						require.Contains(t, records, name)
						require.Equal(t, "tap-local", scope.NodeID())
						require.Equal(t, epoch, scope.CaptureEpoch())
						require.Equal(t, records[name], packet.Data)
						require.Equal(t, len(records[name]), packet.CaptureLength)
						require.Equal(t, len(records[name])+7, packet.OriginalLength)
						require.Equal(t, links[name], packet.LinkType)
						require.True(t, at.Equal(packet.CaptureTime))
						index, known := scope.InterfaceIndex()
						if name == "second" {
							require.True(t, known)
							require.EqualValues(t, 37, index)
						} else {
							require.False(t, known)
						}
						seen[name] = true
						batch.ReleaseForwardingPayloads()
						batch.RunAfterProcess()
					case <-time.After(5 * time.Second):
						t.Fatal("confirmed source did not publish its record")
					}
				}
				require.Len(t, seen, len(devices))
				cancel()
			}
			select {
			case err := <-done:
				require.ErrorIs(t, err, installer.failure)
			case <-time.After(5 * time.Second):
				t.Fatal("capture owner did not finish")
			}
			require.False(t, s.CaptureReady())
			if fail {
				require.Empty(t, s.CaptureActivationEpoch())
				require.Zero(t, s.stats.packetsCaptured.Load(), "rollback kept prepared originals out of the consumer")
				select {
				case <-s.InitialCaptureReady():
					t.Fatal("failed capture published readiness")
				default:
				}
			}
		})
	}
}
