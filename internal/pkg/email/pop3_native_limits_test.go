//go:build hunter || all

package email

import (
	"context"
	"math"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/stretchr/testify/require"
)

func TestNativePOP3UsesExistingSharedMailResourceLimits(t *testing.T) {
	for _, test := range []struct {
		name    string
		pending int
		content int
		packets int
		line    string
	}{
		{name: "line bytes", pending: 4096, content: 64 << 10, packets: 32, line: "Subject: " + strings.Repeat("s", 8192)},
		{name: "metadata workspace", pending: 64 << 10, content: 16 << 10, packets: 32, line: "Subject: " + strings.Repeat("s", 2048)},
		{name: "retained originals", pending: 64 << 10, content: 64 << 10, packets: 2, line: "Subject: selected-message"},
	} {
		t.Run(test.name, func(t *testing.T) {
			provider := &deferredNativeMailProvider{processorMailForwarder: processorMailForwarder{results: make(chan processorMailResult, 32)}, owners: make(chan []string, 32)}
			limits := MailBufferConfig{MaxBytes: 128 << 10, MaxSessionBytes: 128 << 10, MaxContentBytes: test.content, MaxSessionPackets: test.packets}
			clock := &processorMailClock{now: time.Unix(100, 0)}
			p, err := newEmailPacketProcessor(context.Background(), provider, nil, SMTPStreamFactoryConfig{ServerPorts: []uint16{25}, HunterBuffer: limits, MaxPendingBytes: test.pending}, clock, "pop3")
			require.NoError(t, err)
			t.Cleanup(p.Close)
			scope := mailScope(t, "pop3-limit")
			p.ProcessPacket(processorMailPacket(t, scope, 100, true, "RETR 1\r\n", clock.Now()))
			prefix := "+OK message\r\n" + test.line + "\r\n"
			p.ProcessPacket(processorMailDirectionalPacket(t, scope, 900, false, true, prefix, clock.Now()))
			if test.name == "retained originals" {
				p.ProcessPacket(processorMailDirectionalPacket(t, scope, uint32(900+len(prefix)), false, true, "\r\nbody\r\n.\r\n", clock.Now()))
			}
			require.Eventually(t, func() bool { return p.GetBufferStats().AbortedSessions == 1 }, time.Second, time.Millisecond)
			require.LessOrEqual(t, p.GetBufferStats().RetainedBytes, limits.MaxBytes)
			require.Empty(t, provider.results)
			p.Close()
			require.Zero(t, p.GetBufferStats().RetainedBytes)
			require.Zero(t, p.GetBufferStats().RetainedMetadataBytes)
		})
	}
}

func TestNativePOP3SessionLimitRemainsSharedAcrossScopes(t *testing.T) {
	provider := &deferredNativeMailProvider{processorMailForwarder: processorMailForwarder{results: make(chan processorMailResult, 32)}, owners: make(chan []string, 32)}
	clock := &processorMailClock{now: time.Unix(100, 0)}
	p, err := newEmailPacketProcessor(context.Background(), provider, nil, SMTPStreamFactoryConfig{ServerPorts: []uint16{25}, HunterBuffer: MailBufferConfig{MaxSessions: 1}}, clock, "pop3")
	require.NoError(t, err)
	t.Cleanup(p.Close)
	for _, name := range []string{"first", "second"} {
		p.ProcessPacket(processorMailPacket(t, mailScope(t, name), 100, true, "RETR 1\r\n", clock.Now()))
	}
	require.EqualValues(t, 1, p.GetBufferStats().ActiveBuffers)
	require.Positive(t, p.GetBufferStats().RejectedPackets)
	p.Close()
	require.Zero(t, p.GetBufferStats().RetainedBytes)
}

func TestPOP3BufferCapacityChecksOverflowWithoutAllocation(t *testing.T) {
	capacity, ok := pop3BufferCapacity(math.MaxInt/2+1, math.MaxInt)
	require.True(t, ok)
	require.Equal(t, math.MaxInt, capacity)
	_, ok = pop3BufferCapacity(math.MaxInt, math.MaxInt)
	require.False(t, ok)
}

func TestNativePOP3ReleaseClearsRetainedCommandAndHeaderBacking(t *testing.T) {
	provider := &deferredNativeMailProvider{processorMailForwarder: processorMailForwarder{results: make(chan processorMailResult, 32)}, owners: make(chan []string, 32)}
	clock := &processorMailClock{now: time.Unix(100, 0)}
	p, err := newEmailPacketProcessor(context.Background(), provider, nil, SMTPStreamFactoryConfig{ServerPorts: []uint16{25}}, clock, "pop3")
	require.NoError(t, err)
	t.Cleanup(p.Close)
	scope := mailScope(t, "release")
	p.ProcessPacket(processorMailPacket(t, scope, 100, true, "", clock.Now()))
	var control *hunterPOP3Control
	p.generationsMu.Lock()
	for _, generation := range p.generations {
		control = generation.pop3
	}
	p.generationsMu.Unlock()
	require.NotNil(t, control)
	control.mu.Lock()
	// Exercise terminal release with the exact independently retained references
	// a partial server line/header can hold, without relying on native buffering
	// of a server direction whose handshake was not present in this fixture.
	commandReserved := control.grow(int(unsafe.Sizeof(hunterPOP3Command{})))
	control.head = &hunterPOP3Command{name: "RETR"}
	control.tail = control.head
	control.lineCommand = control.head
	headerReserved := control.parser.setFolded("Subject: selected-pending", false)
	commandHeld, headerHeld := control.lineCommand != nil, control.parser.foldedHeader != ""
	control.mu.Unlock()
	require.True(t, commandReserved)
	require.True(t, headerReserved)
	require.True(t, commandHeld)
	require.True(t, headerHeld)
	p.Close()
	require.Nil(t, control.lineCommand)
	require.Nil(t, control.head)
	require.Nil(t, control.metadata)
	require.Empty(t, control.parser.foldedHeader)
	require.Nil(t, control.parser.retention)
	require.Zero(t, p.GetBufferStats().RetainedBytes)
}
