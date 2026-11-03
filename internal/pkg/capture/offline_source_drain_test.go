package capture

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestOfflineSourceFaultDoesNotCancelAcceptedPrefixConsumer(t *testing.T) {
	for _, stopParent := range []bool{false, true} {
		name := "drain"
		if stopParent {
			name = "parent cancellation"
		}
		t.Run(name, func(t *testing.T) {
			data := timestampValidationPCAP(binary.LittleEndian, false, 0, 0)
			path := filepath.Join(t.TempDir(), "late-truncation.pcap")
			require.NoError(t, os.WriteFile(path, data[:len(data)-1], 0600))
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			release := make(chan struct{})
			releaseOnce := sync.OnceFunc(func() { close(release) })
			defer releaseOnce()
			fault := make(chan error, 1)
			ready := make(chan context.Context, 1)
			eof := make(chan struct{})
			result := make(chan error, 1)
			processed := make(chan struct{})
			go func() {
				result <- RunOfflineSourceOrderStream(ctx, []string{path}, "", CaptureOptions{OnRuntimeError: func(err error) { fault <- err }}, func(consumerContext context.Context, packets <-chan PacketInfo) error {
					packet, ok := <-packets
					if !ok || packet.Packet == nil {
						return errors.New("valid prefix was not delivered")
					}
					ready <- consumerContext
					// Observe EOF before blocking final processing, so the producer has
					// left its read loop and there is no further source input to await.
					if _, ok := <-packets; ok {
						return errors.New("malformed successor was delivered")
					}
					close(eof)
					select {
					case <-consumerContext.Done():
						return consumerContext.Err()
					case <-release:
						close(processed)
						return nil
					}
				})
			}()
			var consumerContext context.Context
			select {
			case consumerContext = <-ready:
			case <-time.After(5 * time.Second):
				t.Fatal("consumer did not receive prefix")
			}
			select {
			case err := <-fault:
				require.ErrorIs(t, err, io.ErrUnexpectedEOF)
			case <-time.After(5 * time.Second):
				t.Fatal("source did not report later corruption")
			}
			select {
			case <-eof:
			case <-time.After(5 * time.Second):
				t.Fatal("producer did not close input")
			}
			if stopParent {
				cancel()
			} else {
				// A test-only observation window checks that the producer fault cannot
				// cancel a consumer still finishing its accepted prefix. This is not a
				// throughput or completion-latency requirement.
				select {
				case <-consumerContext.Done():
					t.Fatal("source fault canceled accepted-prefix processing")
				case <-time.After(20 * time.Millisecond):
				}
				select {
				case <-result:
					t.Fatal("source returned before its consumer joined")
				default:
				}
				releaseOnce()
			}
			select {
			case err := <-result:
				require.ErrorIs(t, err, io.ErrUnexpectedEOF)
				if stopParent {
					require.ErrorIs(t, err, context.Canceled)
				} else {
					require.NotErrorIs(t, err, context.Canceled)
					select {
					case <-processed:
					default:
						t.Fatal("source returned before accepted-prefix processing")
					}
				}
			case <-time.After(5 * time.Second):
				t.Fatal("source and consumer did not join")
			}
		})
	}
}
