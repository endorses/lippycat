//go:build cli || all

package http

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func delayedControlHTTP(t *testing.T, config HTTPStreamFactoryConfig, delayServer bool) (*httpStreamFactory, *capture.TCPAssembler, *ownedHTTPHandler, func()) {
	t.Helper()
	handler := &ownedHTTPHandler{messages: make(chan ownedHTTPMessage, 32)}
	factory := NewHTTPStreamFactory(context.Background(), handler, config).(*httpStreamFactory)
	release := make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	factory.beforeRead = func(server bool) {
		if server == delayServer {
			select {
			case <-release:
			case <-factory.ctx.Done():
			}
		}
	}
	assembler := capture.NewTCPAssembler(factory)
	t.Cleanup(func() { unblock(); assembler.FlushAll(); require.NoError(t, (&replayHTTPFactory{factory}).Shutdown()) })
	return factory, assembler, handler, unblock
}

func TestHTTPNativeCaptureOrderHEADInformationalAndFinal(t *testing.T) {
	for _, delayServer := range []bool{false, true} {
		for _, disable := range []bool{false, true} {
			t.Run(map[bool]string{false: "delayed_client", true: "delayed_server"}[delayServer]+map[bool]string{false: "_metadata", true: "_no_metadata"}[disable], func(t *testing.T) {
				factory, assembler, handler, release := delayedControlHTTP(t, HTTPStreamFactoryConfig{CaptureBody: true, MaxBodySize: 16, DisableRequestMetadata: disable}, delayServer)
				requests := "HEAD /head?q=one HTTP/1.1\r\nHost: example.test\r\n\r\nGET /next HTTP/1.1\r\nHost: next.test\r\n\r\n"
				ownedHTTPFeed(assembler, false, 100, true, requests)
				replies := "HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc"
				ownedHTTPFeed(assembler, true, 900, false, replies)
				release()
				assembler.FlushAll()
				require.NoError(t, (&replayHTTPFactory{factory}).Shutdown())
				var responses []ownedHTTPMessage
				for len(handler.messages) > 0 {
					message := <-handler.messages
					if message.metadata.IsServer {
						responses = append(responses, message)
					}
				}
				require.Len(t, responses, 3)
				require.EqualValues(t, 103, responses[0].metadata.StatusCode)
				require.Empty(t, responses[0].metadata.BodyPreview)
				require.Empty(t, responses[1].metadata.BodyPreview, "HEAD's declared length is not an actual body")
				require.Equal(t, "abc", responses[2].metadata.BodyPreview)
				require.Equal(t, 3, responses[2].metadata.BodySize)
				if disable {
					for _, response := range responses {
						require.False(t, response.metadata.CorrelatedResponse)
						require.Empty(t, response.metadata.Method)
						require.Empty(t, response.metadata.Path)
						require.Empty(t, response.metadata.Host)
					}
				} else {
					require.Equal(t, "HEAD", responses[0].metadata.Method)
					require.Equal(t, "HEAD", responses[1].metadata.Method)
					require.Equal(t, "/head", responses[1].metadata.Path)
					require.Equal(t, "q=one", responses[1].metadata.QueryString)
					for _, response := range responses {
						require.True(t, response.metadata.CorrelatedResponse)
					}
					require.Equal(t, "example.test", responses[1].metadata.Host)
					require.Equal(t, "GET", responses[2].metadata.Method)
					require.Equal(t, "/next", responses[2].metadata.Path)
					require.Equal(t, "next.test", responses[2].metadata.Host)
				}
			})
		}
	}
}

func TestHTTPNativeCaptureOrderProtocolSwitchCutsBothDirections(t *testing.T) {
	for _, connect := range []bool{false, true} {
		for _, delayServer := range []bool{false, true} {
			t.Run(map[bool]string{false: "upgrade", true: "connect"}[connect]+map[bool]string{false: "_client_delayed", true: "_server_delayed"}[delayServer], func(t *testing.T) {
				factory, assembler, handler, release := delayedControlHTTP(t, HTTPStreamFactoryConfig{}, delayServer)
				request := "GET /upgrade HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: example\r\n\r\n"
				reply := "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: example\r\n\r\n"
				if connect {
					request = "CONNECT example.test:443 HTTP/1.1\r\nHost: example.test\r\n\r\n"
					reply = "HTTP/1.1 200 Connection Established\r\n\r\n"
				}
				ownedHTTPFeed(assembler, false, 100, true, request)
				ownedHTTPFeed(assembler, false, uint32(101+len(request)), false, "GET /forged-client HTTP/1.1\r\n\r\n")
				ownedHTTPFeed(assembler, true, 900, false, reply+"HTTP/1.1 204 Forged Server\r\n\r\n")
				release()
				assembler.FlushAll()
				require.NoError(t, (&replayHTTPFactory{factory}).Shutdown())
				var messages []ownedHTTPMessage
				for len(handler.messages) > 0 {
					messages = append(messages, <-handler.messages)
				}
				require.Len(t, messages, 2, "only the captured request and switching reply can become HTTP messages")
				for _, message := range messages {
					require.NotEqual(t, "/forged-client", message.metadata.Path)
					require.NotEqualValues(t, 204, message.metadata.StatusCode)
				}
			})
		}
	}
}

func TestHTTPNativeFailedCONNECTResumesHTTPInCaptureOrder(t *testing.T) {
	factory, assembler, handler, release := delayedControlHTTP(t, HTTPStreamFactoryConfig{}, true)
	request := "CONNECT example.test:443 HTTP/1.1\r\n\r\n"
	next := "GET /after-failure HTTP/1.1\r\nHost: after.test\r\n\r\n"
	ownedHTTPFeed(assembler, false, 100, true, request)
	ownedHTTPFeed(assembler, false, uint32(101+len(request)), false, next)
	replies := "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n"
	ownedHTTPFeed(assembler, true, 900, false, replies)
	release()
	assembler.FlushAll()
	require.NoError(t, (&replayHTTPFactory{factory}).Shutdown())
	var messages []ownedHTTPMessage
	for len(handler.messages) > 0 {
		messages = append(messages, <-handler.messages)
	}
	require.Len(t, messages, 4)
	var last *ownedHTTPMessage
	for i := range messages {
		if messages[i].metadata.StatusCode == 204 {
			last = &messages[i]
		}
	}
	require.NotNil(t, last)
	require.Equal(t, "GET", last.metadata.Method)
	require.Equal(t, "/after-failure", last.metadata.Path)
}

func TestHTTPNativeRetainsAuthorizingRequestAfterWorkerHandoff(t *testing.T) {
	factory, assembler, handler, release := delayedControlHTTP(t, HTTPStreamFactoryConfig{}, true)
	request := "HEAD /authorized HTTP/1.1\r\nHost: example.test\r\n\r\n"
	ownedHTTPFeed(assembler, false, 100, true, request)
	first := takeOwnedHTTP(t, handler)
	require.Equal(t, "HEAD", first.metadata.Method)
	ownedHTTPFeed(assembler, true, 900, false, "HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\n")
	changed := []byte(request)
	changed[0] = 'D'
	ownedHTTPFeed(assembler, false, 101, false, string(changed))
	require.EqualValues(t, 1, assembler.LimitStats().ConflictingOverlapEvents)
	release()
	assembler.FlushAll()
	require.NoError(t, (&replayHTTPFactory{factory}).Shutdown())
	require.Empty(t, handler.messages, "a delayed response cannot borrow conflicting request authority")
}

func TestHTTPNativeGapInvalidatesQueuedResponseAuthority(t *testing.T) {
	factory, assembler, handler, release := delayedControlHTTP(t, HTTPStreamFactoryConfig{}, true)
	ownedHTTPFeed(assembler, false, 100, true, "HEAD /head HTTP/1.1\r\n\r\n")
	require.Equal(t, "HEAD", takeOwnedHTTP(t, handler).metadata.Method)
	tcp := &layers.TCP{SrcPort: 80, DstPort: 12345, Seq: 900, Ack: 101, SYN: true, ACK: true}
	tcp.SetInternalPortsForTesting()
	assembler.Assemble(ownedHTTPNet.Reverse(), tcp, time.Unix(100, 0))
	ownedHTTPFeed(assembler, true, 950, false, "HTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\n")
	assembler.FlushAll()
	release()
	require.NoError(t, (&replayHTTPFactory{factory}).Shutdown())
	require.Empty(t, handler.messages)
}

func TestHTTPNativeShutdownReleasesControlAuthorityWithoutNativeEOF(t *testing.T) {
	handler := &ownedHTTPHandler{messages: make(chan ownedHTTPMessage, 4)}
	factory, assembler := ownedHTTPFactory(t, HTTPStreamFactoryConfig{}, handler)
	request := "HEAD /pending HTTP/1.1\r\nHost: example.test\r\n\r\n"
	ownedHTTPFeed(assembler, false, 100, true, request)
	require.Equal(t, "HEAD", takeOwnedHTTP(t, handler).metadata.Method)
	factory.admissionMu.Lock()
	require.Len(t, factory.controls, 1)
	var owner *nativeHTTPConnection
	for control := range factory.controls {
		owner = control
	}
	factory.admissionMu.Unlock()
	require.Positive(t, owner.control.RetainedBytes(), "request method remains authority before a final response")
	require.NoError(t, factory.Shutdown())
	require.Zero(t, owner.control.RetainedBytes())
	factory.admissionMu.Lock()
	require.Empty(t, factory.controls)
	factory.admissionMu.Unlock()
}

func TestHTTPNativeMalformedFramingStopsOnlyAffectedDirection(t *testing.T) {
	for _, badServer := range []bool{false, true} {
		t.Run(map[bool]string{false: "bad_client", true: "bad_server"}[badServer], func(t *testing.T) {
			handler := &ownedHTTPHandler{messages: make(chan ownedHTTPMessage, 8)}
			factory, assembler := ownedHTTPFactory(t, HTTPStreamFactoryConfig{}, handler)
			bad := "GET /broken HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nGET /forged HTTP/1.1\r\n\r\n"
			good := "HTTP/1.1 204 No Content\r\n\r\n"
			if badServer {
				bad = "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nHTTP/1.1 204 Forged\r\n\r\n"
				good = "GET /independent HTTP/1.1\r\n\r\n"
			}
			ownedHTTPFeed(assembler, badServer, 100, true, bad)
			ownedHTTPFeed(assembler, !badServer, 900, false, good)
			assembler.FlushAll()
			require.NoError(t, (&replayHTTPFactory{factory}).Shutdown())
			require.Len(t, handler.messages, 1)
			message := <-handler.messages
			if badServer {
				require.Equal(t, "/independent", message.metadata.Path)
			} else {
				require.EqualValues(t, 204, message.metadata.StatusCode)
			}
		})
	}
}

func TestHTTPNativeResponseUsesCapturedFirstByteRTT(t *testing.T) {
	handler := &ownedHTTPHandler{messages: make(chan ownedHTTPMessage, 4)}
	factory, assembler := ownedHTTPFactory(t, HTTPStreamFactoryConfig{}, handler)
	feed := func(reverse bool, seq uint32, syn bool, text string, at time.Time) {
		network := ownedHTTPNet
		source, destination := layers.TCPPort(12345), layers.TCPPort(80)
		if reverse {
			network = network.Reverse()
			source, destination = destination, source
		}
		tcp := &layers.TCP{SrcPort: source, DstPort: destination, Seq: seq, SYN: syn, ACK: !syn || reverse, BaseLayer: layers.BaseLayer{Payload: []byte(text)}}
		tcp.SetInternalPortsForTesting()
		assembler.Assemble(network, tcp, at)
	}
	at := time.Unix(100, 0)
	requestPrefix := "HEAD /captured HTTP/1.1\r\nHost: ex"
	feed(false, 100, true, requestPrefix, at)
	feed(false, uint32(101+len(requestPrefix)), false, "ample.test\r\n\r\n", at.Add(time.Second))
	feed(true, 900, false, "HTTP/1.1 204 ", at.Add(3*time.Second))
	feed(true, uint32(900+len("HTTP/1.1 204 ")), false, "No Content\r\n\r\n", at.Add(8*time.Second))
	assembler.FlushAll()
	require.NoError(t, (&replayHTTPFactory{factory}).Shutdown())
	require.Len(t, handler.messages, 2)
	for len(handler.messages) > 0 {
		message := <-handler.messages
		if message.metadata.IsServer {
			require.Equal(t, "HEAD", message.metadata.Method)
			require.EqualValues(t, 3000, message.metadata.RequestResponseTimeMs)
		}
	}
}

func TestHTTPNativeSmallHeaderLimitDoesNotBecomeControlOwnerBudget(t *testing.T) {
	const headerLimit = 64
	prefix := "GET /limit HTTP/1.1\r\nX: "
	exact := prefix + strings.Repeat("x", headerLimit-len(prefix)-4) + "\r\n\r\n"
	require.Len(t, exact, headerLimit)
	for _, request := range []string{"GET /short HTTP/1.1\r\n\r\n", exact} {
		t.Run(request, func(t *testing.T) {
			handler := &ownedHTTPHandler{messages: make(chan ownedHTTPMessage, 4)}
			factory, assembler := ownedHTTPFactory(t, HTTPStreamFactoryConfig{MaxHeaderBytes: headerLimit}, handler)
			ownedHTTPFeed(assembler, false, 100, true, request)
			ownedHTTPFeed(assembler, true, 900, false, "HTTP/1.1 204 No Content\r\n\r\n")
			assembler.FlushAll()
			require.NoError(t, (&replayHTTPFactory{factory}).Shutdown())
			require.Len(t, handler.messages, 2, "small per-message header bounds must not reject control descriptors for otherwise valid headers")
			requestFound, responseFound := false, false
			for len(handler.messages) > 0 {
				message := <-handler.messages
				if message.metadata.IsServer {
					responseFound = true
					require.EqualValues(t, 204, message.metadata.StatusCode)
				} else {
					requestFound = true
					require.Equal(t, "GET", message.metadata.Method)
				}
			}
			require.True(t, requestFound)
			require.True(t, responseFound)
		})
	}
}

func TestHTTPNativeConfiguredHeaderLimitRejectsOversizeWithoutResync(t *testing.T) {
	const headerLimit = 64
	prefix := "GET /oversized HTTP/1.1\r\nX: "
	oversized := prefix + strings.Repeat("x", headerLimit+1-len(prefix)-4) + "\r\n\r\n"
	require.Len(t, oversized, headerLimit+1)
	handler := &ownedHTTPHandler{messages: make(chan ownedHTTPMessage, 4)}
	factory, assembler := ownedHTTPFactory(t, HTTPStreamFactoryConfig{MaxHeaderBytes: headerLimit}, handler)
	ownedHTTPFeed(assembler, false, 100, true, oversized+"GET /forged HTTP/1.1\r\n\r\n")
	ownedHTTPFeed(assembler, true, 900, false, "HTTP/1.1 204 No Content\r\n\r\n")
	assembler.FlushAll()
	require.NoError(t, (&replayHTTPFactory{factory}).Shutdown())
	require.Len(t, handler.messages, 1, "only the independent reverse response remains valid")
	message := <-handler.messages
	require.True(t, message.metadata.IsServer)
	require.EqualValues(t, 204, message.metadata.StatusCode)
}

func TestHTTPNativeStoppedOwnerRetainsAdmissionUntilSourceEOF(t *testing.T) {
	handler := &ownedHTTPHandler{messages: make(chan ownedHTTPMessage, 4)}
	factory, assembler := ownedHTTPFactory(t, HTTPStreamFactoryConfig{MaxGoroutines: 1}, handler)
	request := "HEAD /pending HTTP/1.1\r\n\r\n"
	malformed := "GET /invalid HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n"
	ownedHTTPFeed(assembler, false, 100, true, request+malformed)
	require.Equal(t, "HEAD", takeOwnedHTTP(t, handler).metadata.Method)
	require.Eventually(t, func() bool { return factory.GetActiveGoroutines() == 0 }, time.Second, time.Millisecond)
	factory.admissionMu.Lock()
	owners := len(factory.controls)
	var owner *nativeHTTPConnection
	for value := range factory.controls {
		owner = value
	}
	factory.admissionMu.Unlock()
	require.Equal(t, 1, owners)
	require.NotNil(t, owner)
	require.Positive(t, owner.control.RetainedBytes(), "captured request still authorizes a possible reverse response")
	ports := gopacket.NewFlow(layers.EndpointTCPPort, []byte{0x30, 0x3a}, []byte{0, 80})
	require.Nil(t, factory.New(ownedHTTPNet, ports, nil, nil), "a workerless retained owner still consumes existing admission budget")
	require.Zero(t, factory.GetActiveGoroutines())
	assembler.FlushAll()
	// Active parser count reaches zero before factory cleanup and owner
	// retirement finish. Join those defers before asserting released admission.
	factory.streamWorkers.Wait()
	require.Zero(t, owner.control.RetainedBytes())
	factory.admissionMu.Lock()
	owners = len(factory.controls)
	factory.admissionMu.Unlock()
	require.Zero(t, owners)
	replacement := factory.New(ownedHTTPNet, ports, nil, nil)
	require.NotNil(t, replacement, "native EOF retires the prior owner and restores admission")
	replacement.ReassemblyComplete(nil)
	require.NoError(t, (&replayHTTPFactory{factory}).Shutdown())
}
