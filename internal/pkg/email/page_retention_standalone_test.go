//go:build all

package email

import (
	"context"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/google/gopacket"
	"github.com/stretchr/testify/require"
)

func TestStandaloneMailOutOfOrderPagesCompeteAcrossProtocols(t *testing.T) {
	page := uint64(reassembly.PageRetentionBytes(1))
	limit := startupReaderBytes(t, 25) + startupReaderBytes(t, 143) + page + mailAssemblyContextBytes
	f := readerMulti(t, nil, ReaderResourceConfig{MaxBytes: limit, MaxSessionBytes: limit})
	a := capture.NewTCPAssembler(f)
	a.SetPageRetention(f.PageRetention())
	defer a.FlushAll()
	context := func(source string) *mailAssemblyContext {
		return &mailAssemblyContext{captureInfo: gopacket.CaptureInfo{Timestamp: time.Unix(100, 0)}, namespace: mailAssemblyNamespacePrefix + strings.Repeat(source, 64)}
	}
	a.AssembleWithContext(lifecycleEmailNet, lifecycleEmailTCP(12345, 25, 100, true, ""), context("a"))
	a.AssembleWithContext(lifecycleEmailNet, lifecycleEmailTCP(12346, 143, 100, true, ""), context("b"))
	require.Equal(t, 2, f.ReaderStats().ActiveSessions)
	a.AssembleWithContext(lifecycleEmailNet, lifecycleEmailTCP(12345, 25, 103, false, "OP\r\n"), context("a"))
	require.Equal(t, 1, f.ReaderStats().RetainedReassemblyPages)
	a.AssembleWithContext(lifecycleEmailNet, lifecycleEmailTCP(12346, 143, 105, false, "OOP\r\n"), context("b"))
	require.Positive(t, f.ReaderStats().AggregateLimitRefusals)
	require.Positive(t, f.ReaderStats().IntegrityFaults, "native refusal fences only the second generation")
	require.Equal(t, 1, f.ReaderStats().RetainedReassemblyPages, "the admitted SMTP page keeps its reservation")
	require.LessOrEqual(t, f.ReaderStats().PeakRetainedBytes, limit)
	a.AssembleWithContext(lifecycleEmailNet, lifecycleEmailTCP(12345, 25, 101, false, "NO"), context("a"))
	require.Zero(t, f.ReaderStats().RetainedReassemblyPages)
	a.FlushAll()
	require.NoError(t, f.Shutdown())
	require.Zero(t, f.ReaderStats().RetainedBytes)
}

func TestStandaloneMailTransitionContextCannotRetainUnknownBacking(t *testing.T) {
	f := readerMulti(t, nil, ReaderResourceConfig{})
	engine := pipeline.NewReassemblyEngine(f, pipeline.ReassemblyConfig{Clock: &processorMailClock{now: time.Unix(100, 0)}})
	t.Cleanup(func() { require.NoError(t, engine.Close()) })
	require.NoError(t, engine.AssembleTCP(lifecycleEmailNet, lifecycleEmailTCP(12345, 25, 100, true, "N"), time.Unix(100, 0)))
	require.Equal(t, 1, f.ReaderStats().ActiveSessions, "immediate legacy scalar assembly still admits its parser")
	require.Zero(t, f.ReaderStats().IntegrityFaults)
	require.NoError(t, engine.AssembleTCP(lifecycleEmailNet, lifecycleEmailTCP(12345, 25, 104, false, "P\r\n"), time.Unix(100, 0)))
	require.EqualValues(t, 1, f.ReaderStats().IntegrityFaults, "unrecognized saved context fails through the native integrity notification")
	require.Zero(t, f.ReaderStats().RetainedReassemblyPages)
	require.Zero(t, f.ReaderStats().RetainedReassemblyBytes)
	require.NoError(t, engine.Close())
	require.Zero(t, f.ReaderStats().RetainedBytes)
}

func TestStandaloneMailEngineInstallsSharedPageRetention(t *testing.T) {
	for _, protocol := range []string{"smtp", "pop3", "imap", "multi"} {
		t.Run(protocol, func(t *testing.T) {
			var factory pipeline.StreamFactory
			var owner *mailReaderOwner
			switch protocol {
			case "smtp":
				f, err := NewSMTPStreamFactoryChecked(context.Background(), nil, SMTPStreamFactoryConfig{})
				require.NoError(t, err)
				concrete := f.(*smtpStreamFactory)
				factory, owner = concrete, concrete.resources
			case "pop3":
				f, err := NewPOP3StreamFactoryChecked(context.Background(), nil, POP3StreamFactoryConfig{ServerPorts: []uint16{25}})
				require.NoError(t, err)
				concrete := f.(*pop3StreamFactory)
				factory, owner = concrete, concrete.resources
			case "imap":
				f, err := NewIMAPStreamFactoryChecked(context.Background(), nil, IMAPStreamFactoryConfig{ServerPorts: []uint16{25}})
				require.NoError(t, err)
				concrete := f.(*imapStreamFactory)
				factory, owner = concrete, concrete.resources
			default:
				f, err := NewMultiProtocolFactoryChecked(context.Background(), nil, MultiProtocolFactoryConfig{SMTPPorts: map[uint16]bool{25: true}})
				require.NoError(t, err)
				factory, owner = f, f.resources
			}
			clock := &processorMailClock{}
			engine := pipeline.NewReassemblyEngine(factory, pipeline.ReassemblyConfig{Clock: clock})
			t.Cleanup(func() { require.NoError(t, engine.Close()) })
			var saved *mailAssemblyContext
			assemble := func(seq uint32, syn bool, text string) {
				info := processorMailPacket(t, mailScope(t, "standalone-pages"), seq, syn, text, clock.Now())
				env := captureadapter.FromPacketInfo(info, pipeline.SourceLiveCapture)
				ac, ok := newMailAssemblyContext(env, clock.Now())
				require.True(t, ok)
				require.NoError(t, engine.AssembleWithContext(env, ac))
				saved = ac
			}
			assemble(100, true, "")
			require.Equal(t, 1, owner.snapshot().ActiveSessions)
			first := saved
			require.Equal(t, owner.head.namespace, first.namespace, "the initial digest stays charged even without pages")
			require.Positive(t, mailAssemblyNamespaceBytes)
			assemble(105, false, "OOP\r\n")
			require.Same(t, unsafe.StringData(first.namespace), unsafe.StringData(saved.namespace), "saved contexts use the one session-owned digest allocation")
			require.Equal(t, 1, owner.snapshot().RetainedReassemblyPages)
			require.Equal(t, uint64(reassembly.PageRetentionBytes(1))+mailAssemblyContextBytes, owner.snapshot().RetainedReassemblyBytes)
			require.Equal(t, 1, saved.pageCount)
			// A completed hole transfers ownership into reader chunks; native
			// pages and their saved context have released before Assemble returns.
			prefix := "a1 N"
			if protocol != "imap" {
				prefix = "    "
			}
			assemble(101, false, prefix)
			require.Zero(t, owner.snapshot().RetainedReassemblyPages)
			require.Zero(t, owner.snapshot().RetainedReassemblyBytes)
			require.NoError(t, engine.Close())
			require.Zero(t, owner.snapshot().RetainedBytes)
		})
	}
}
