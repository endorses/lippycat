package downstream

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/streamregistration"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func TestPacketOpenRegistrationOwnership(t *testing.T) {
	m := NewManager(true, "", "", "", false, "")
	t.Cleanup(func() { m.Shutdown(time.Second) })
	ctx := t.Context()
	token := bytes.Repeat([]byte{1}, streamregistration.GenerationSize)
	leaf := bytes.Repeat([]byte{2}, 32)
	metadataOut, _ := metadata.FromOutgoingContext(streamregistration.Packet.WithGeneration(ctx, token))
	open := metadata.NewIncomingContext(ctx, metadataOut)
	register := func(mode management.ForwardingMode, gen, fingerprint []byte) {
		t.Helper()
		require.NoError(t, m.Register("relay", "127.0.0.1:1", "", ForwardingContract{
			Mode: mode, PacketStreamGeneration: gen, LossReportPeerFingerprint: fingerprint,
		}))
	}
	check := func(ctx context.Context, fingerprint []byte, want codes.Code) *PacketStreamContract {
		t.Helper()
		pin, profile, err := m.PinPacketOpen(ctx, "relay", fingerprint)
		require.Equal(t, want, status.Code(err), "%v", err)
		require.Empty(t, profile.PacketStreamGeneration)
		require.Empty(t, profile.LossReportPeerFingerprint)
		if err == nil {
			require.Equal(t, pin.generation, profile.PacketGeneration)
		}
		return pin
	}

	check(open, leaf, codes.Aborted)
	check(ctx, nil, codes.FailedPrecondition)
	const packets = management.ForwardingMode_FORWARDING_MODE_PACKETS
	storedToken, storedLeaf := bytes.Clone(token), bytes.Clone(leaf)
	register(packets, storedToken, storedLeaf)
	clear(storedToken)
	clear(storedLeaf)
	first := check(open, leaf, codes.OK)
	check(ctx, leaf, codes.Aborted)
	check(open, nil, codes.PermissionDenied)
	cancelled, cancel := context.WithCancel(open)
	cancel()
	check(cancelled, leaf, codes.Canceled)
	register(management.ForwardingMode_FORWARDING_MODE_EVENTS, nil, nil)
	check(open, leaf, codes.Aborted)
	m.Unregister("relay")
	check(open, leaf, codes.Aborted)
	register(packets, nil, nil)
	check(open, leaf, codes.Aborted)
	second := check(ctx, nil, codes.OK)
	require.Equal(t, first.generation, second.generation)
	require.ErrorIs(t, m.WithPacketCustodyRegistration(ctx, "relay", first, func() error {
		t.Fatal("re-created relay admitted old registration")
		return nil
	}), ErrPacketStreamRegistration)
}

func TestPacketOpenPinsReliableFragmentVersions(t *testing.T) {
	m := NewManager(true, "", "", "", false, "")
	t.Cleanup(func() { m.Shutdown(time.Second) })
	const relay = "relay"
	const address = "127.0.0.1:1"
	ctx := t.Context()
	registered := ForwardingContract{
		Mode:                         management.ForwardingMode_FORWARDING_MODE_PACKETS,
		PacketViewProfile:            packetwire.OriginalPacketViewProfile,
		OfflineProvenanceVersion:     packetwire.OfflineProvenanceVersion,
		FragmentOriginalsVersion:     packetwire.FragmentOriginalsVersion,
		FragmentViewRecipeVersion:    packetwire.FragmentViewRecipeVersion,
		LiveFragmentOriginalsVersion: packetwire.LiveFragmentOriginalsVersion,
		PacketStreamGeneration:       bytes.Repeat([]byte{1}, streamregistration.GenerationSize),
		LossReportPeerFingerprint:    bytes.Repeat([]byte{2}, 32),
	}
	openContext := func(generation []byte) context.Context {
		md, _ := metadata.FromOutgoingContext(streamregistration.Packet.WithGeneration(ctx, generation))
		return metadata.NewIncomingContext(ctx, md)
	}
	assertPin := func(generation, leaf []byte, want codes.Code) (*PacketStreamContract, ForwardingContract) {
		t.Helper()
		pin, contract, err := m.PinPacketOpen(openContext(generation), relay, leaf)
		require.Equal(t, want, status.Code(err), "%v", err)
		return pin, contract
	}

	require.NoError(t, m.Register(relay, address, "grouped", registered))
	first, original := assertPin(registered.PacketStreamGeneration, registered.LossReportPeerFingerprint, codes.OK)
	require.Equal(t, m.Get(relay).GetForwardingContract(), original)
	require.Equal(t, registered.FragmentOriginalsVersion, original.FragmentOriginalsVersion)
	require.Equal(t, registered.FragmentViewRecipeVersion, original.FragmentViewRecipeVersion)
	require.Equal(t, registered.LiveFragmentOriginalsVersion, original.LiveFragmentOriginalsVersion)
	require.Empty(t, original.PacketStreamGeneration)
	require.Empty(t, original.LossReportPeerFingerprint)
	assertPin(nil, registered.LossReportPeerFingerprint, codes.Aborted)
	assertPin(registered.PacketStreamGeneration, nil, codes.PermissionDenied)

	for _, invalid := range []struct {
		name   string
		change func(*ForwardingContract)
	}{
		{"base only", func(c *ForwardingContract) { c.FragmentViewRecipeVersion = 0 }},
		{"recipe only", func(c *ForwardingContract) { c.FragmentOriginalsVersion = 0 }},
		{"future version", func(c *ForwardingContract) { c.FragmentViewRecipeVersion++ }},
		{"future live version", func(c *ForwardingContract) { c.LiveFragmentOriginalsVersion++ }},
		{"no file provenance", func(c *ForwardingContract) { c.OfflineProvenanceVersion = 0 }},
		{"no original view", func(c *ForwardingContract) { c.PacketViewProfile = 0 }},
		{"event mode", func(c *ForwardingContract) { c.Mode = management.ForwardingMode_FORWARDING_MODE_EVENTS }},
		{"legacy stream", func(c *ForwardingContract) { c.PacketStreamGeneration = nil }},
		{"malformed generation", func(c *ForwardingContract) { c.PacketStreamGeneration = []byte{1} }},
		{"unverified peer", func(c *ForwardingContract) { c.LossReportPeerFingerprint = nil }},
	} {
		t.Run(invalid.name, func(t *testing.T) {
			candidate := registered
			invalid.change(&candidate)
			require.Error(t, m.Register(relay, address, "invalid", candidate))
			require.Error(t, m.Register("never-admitted", address, "invalid", candidate))
			require.Nil(t, m.Get("never-admitted"))
			require.Equal(t, original, m.Get(relay).GetForwardingContract())
			select {
			case <-first.Retired():
				t.Fatal("an invalid registration retired the active relay")
			default:
			}
		})
	}

	ungrouped := registered
	ungrouped.FragmentOriginalsVersion, ungrouped.FragmentViewRecipeVersion = 0, 0
	ungrouped.LiveFragmentOriginalsVersion = 0
	ungrouped.PacketStreamGeneration = bytes.Repeat([]byte{3}, streamregistration.GenerationSize)
	ungrouped.LossReportPeerFingerprint = bytes.Repeat([]byte{4}, 32)
	require.NoError(t, m.Register(relay, address, "ungrouped", ungrouped))
	select {
	case <-first.Retired():
	default:
		t.Fatal("replacement left the previous relay active")
	}
	assertPin(registered.PacketStreamGeneration, registered.LossReportPeerFingerprint, codes.Aborted)
	assertPin(ungrouped.PacketStreamGeneration, registered.LossReportPeerFingerprint, codes.PermissionDenied)
	second, updated := assertPin(ungrouped.PacketStreamGeneration, ungrouped.LossReportPeerFingerprint, codes.OK)
	require.Greater(t, updated.PacketGeneration, original.PacketGeneration)
	require.Zero(t, updated.FragmentOriginalsVersion)
	require.Zero(t, updated.FragmentViewRecipeVersion)
	require.Zero(t, updated.LiveFragmentOriginalsVersion)
	require.Equal(t, packetwire.OfflineProvenanceVersion, updated.OfflineProvenanceVersion)
	require.ErrorIs(t, m.WithPacketCustodyRegistration(ctx, relay, first, func() error {
		t.Fatal("the replaced relay still had custody authority")
		return nil
	}), ErrPacketStreamRegistration)
	current := false
	require.NoError(t, m.WithPacketCustodyRegistration(ctx, relay, second, func() error {
		current = true
		return nil
	}))
	require.True(t, current)
}

func TestPacketOpenPinsLiveFragmentVersionWithoutFileProvenance(t *testing.T) {
	m := NewManager(true, "", "", "", false, "")
	t.Cleanup(func() { m.Shutdown(time.Second) })
	const relay = "relay"
	const address = "127.0.0.1:1"
	contract := ForwardingContract{
		Mode: management.ForwardingMode_FORWARDING_MODE_PACKETS, PacketViewProfile: packetwire.OriginalPacketViewProfile,
		LiveFragmentOriginalsVersion: packetwire.LiveFragmentOriginalsVersion,
		PacketStreamGeneration:       bytes.Repeat([]byte{1}, streamregistration.GenerationSize),
		LossReportPeerFingerprint:    bytes.Repeat([]byte{2}, 32),
	}
	for _, invalid := range []struct {
		name   string
		change func(*ForwardingContract)
	}{
		{"unsupported version", func(c *ForwardingContract) { c.LiveFragmentOriginalsVersion++ }},
		{"legacy packet view", func(c *ForwardingContract) { c.PacketViewProfile = 0 }},
		{"event mode", func(c *ForwardingContract) { c.Mode = management.ForwardingMode_FORWARDING_MODE_EVENTS }},
		{"legacy packet stream", func(c *ForwardingContract) { c.PacketStreamGeneration = nil }},
		{"unverified peer", func(c *ForwardingContract) { c.LossReportPeerFingerprint = nil }},
	} {
		t.Run(invalid.name, func(t *testing.T) {
			candidate := contract
			invalid.change(&candidate)
			require.Error(t, m.Register(relay, address, "invalid", candidate))
			require.Nil(t, m.Get(relay))
		})
	}
	require.NoError(t, m.Register(relay, address, "live", contract))
	md, _ := metadata.FromOutgoingContext(streamregistration.Packet.WithGeneration(t.Context(), contract.PacketStreamGeneration))
	ctx := metadata.NewIncomingContext(t.Context(), md)
	_, _, err := m.PinPacketOpen(ctx, relay, bytes.Repeat([]byte{3}, 32))
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	_, pinned, err := m.PinPacketOpen(ctx, relay, contract.LossReportPeerFingerprint)
	require.NoError(t, err)
	require.Equal(t, packetwire.LiveFragmentOriginalsVersion, pinned.LiveFragmentOriginalsVersion)
	require.Zero(t, pinned.OfflineProvenanceVersion)
	require.Zero(t, pinned.FragmentOriginalsVersion)
	require.Zero(t, pinned.FragmentViewRecipeVersion)
}

func TestPacketOpenPinsIndependentBestEffortLiveFragmentVersion(t *testing.T) {
	m := NewManager(true, "", "", "", false, "")
	t.Cleanup(func() { m.Shutdown(time.Second) })
	const relay = "relay"
	const address = "127.0.0.1:1"
	contract := ForwardingContract{
		Mode: management.ForwardingMode_FORWARDING_MODE_PACKETS, PacketViewProfile: packetwire.OriginalPacketViewProfile,
		BestEffortLiveFragmentOriginalsVersion: packetwire.LiveFragmentOriginalsVersion,
		PacketStreamGeneration:                 bytes.Repeat([]byte{1}, streamregistration.GenerationSize),
		LossReportPeerFingerprint:              bytes.Repeat([]byte{2}, 32),
	}
	for _, invalid := range []struct {
		name   string
		change func(*ForwardingContract)
	}{
		{"unsupported version", func(c *ForwardingContract) { c.BestEffortLiveFragmentOriginalsVersion++ }},
		{"legacy packet view", func(c *ForwardingContract) { c.PacketViewProfile = 0 }},
		{"event mode", func(c *ForwardingContract) { c.Mode = management.ForwardingMode_FORWARDING_MODE_EVENTS }},
		{"legacy packet stream", func(c *ForwardingContract) { c.PacketStreamGeneration = nil }},
		{"unverified peer", func(c *ForwardingContract) { c.LossReportPeerFingerprint = nil }},
	} {
		t.Run(invalid.name, func(t *testing.T) {
			candidate := contract
			invalid.change(&candidate)
			require.Error(t, m.Register(relay, address, "invalid", candidate))
			require.Nil(t, m.Get(relay))
		})
	}
	open := func(generation []byte) context.Context {
		md, _ := metadata.FromOutgoingContext(streamregistration.Packet.WithGeneration(t.Context(), generation))
		return metadata.NewIncomingContext(t.Context(), md)
	}
	require.NoError(t, m.Register(relay, address, "best effort", contract))
	firstOpen := open(contract.PacketStreamGeneration)
	_, _, err := m.PinPacketOpen(firstOpen, relay, bytes.Repeat([]byte{3}, 32))
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	first, pinned, err := m.PinPacketOpen(firstOpen, relay, contract.LossReportPeerFingerprint)
	require.NoError(t, err)
	require.Equal(t, packetwire.LiveFragmentOriginalsVersion, pinned.BestEffortLiveFragmentOriginalsVersion)
	require.Zero(t, pinned.LiveFragmentOriginalsVersion)
	require.Zero(t, pinned.OfflineProvenanceVersion)

	replacement := contract
	replacement.PacketStreamGeneration = bytes.Repeat([]byte{4}, streamregistration.GenerationSize)
	replacement.BestEffortLiveFragmentOriginalsVersion = 0
	replacement.LiveFragmentOriginalsVersion = packetwire.LiveFragmentOriginalsVersion
	require.NoError(t, m.Register(relay, address, "reliable", replacement))
	select {
	case <-first.Retired():
	default:
		t.Fatal("replacement left the best-effort registration active")
	}
	_, _, err = m.PinPacketOpen(firstOpen, relay, contract.LossReportPeerFingerprint)
	require.Equal(t, codes.Aborted, status.Code(err))
	_, updated, err := m.PinPacketOpen(open(replacement.PacketStreamGeneration), relay, replacement.LossReportPeerFingerprint)
	require.NoError(t, err)
	require.Zero(t, updated.BestEffortLiveFragmentOriginalsVersion)
	require.Equal(t, packetwire.LiveFragmentOriginalsVersion, updated.LiveFragmentOriginalsVersion)
}

func TestPacketOpenPinsBestEffortReplayRelayVersion(t *testing.T) {
	m := NewManager(true, "", "", "", false, "")
	t.Cleanup(func() { m.Shutdown(time.Second) })
	const relay = "relay"
	const address = "127.0.0.1:1"
	contract := ForwardingContract{
		Mode: management.ForwardingMode_FORWARDING_MODE_PACKETS, PacketViewProfile: packetwire.OriginalPacketViewProfile,
		OfflineProvenanceVersion: packetwire.OfflineProvenanceVersion, BestEffortReplayRelayVersion: packetwire.BestEffortReplayRelayVersion,
		OfflineTCPOriginalsVersion:      packetwire.OfflineTCPOriginalsVersion,
		BestEffortOfflineTCPOriginalsV2: true,
		PacketStreamGeneration:          bytes.Repeat([]byte{1}, streamregistration.GenerationSize), LossReportPeerFingerprint: bytes.Repeat([]byte{2}, 32),
	}
	for _, invalid := range []struct {
		name   string
		change func(*ForwardingContract)
	}{
		{"future version", func(c *ForwardingContract) { c.BestEffortReplayRelayVersion++ }},
		{"future TCP version", func(c *ForwardingContract) { c.OfflineTCPOriginalsVersion++ }},
		{"TCP without best-effort replay relay", func(c *ForwardingContract) { c.BestEffortReplayRelayVersion = 0 }},
		{"fragmented TCP without base TCP v1", func(c *ForwardingContract) { c.OfflineTCPOriginalsVersion = 0 }},
		{"no file provenance", func(c *ForwardingContract) { c.OfflineProvenanceVersion = 0 }},
		{"legacy packet view", func(c *ForwardingContract) { c.PacketViewProfile = 0 }},
		{"event mode", func(c *ForwardingContract) { c.Mode = management.ForwardingMode_FORWARDING_MODE_EVENTS }},
		{"legacy packet stream", func(c *ForwardingContract) { c.PacketStreamGeneration = nil }},
		{"unverified peer", func(c *ForwardingContract) { c.LossReportPeerFingerprint = nil }},
	} {
		t.Run(invalid.name, func(t *testing.T) {
			candidate := contract
			invalid.change(&candidate)
			require.Error(t, m.Register(relay, address, "invalid", candidate))
			require.Nil(t, m.Get(relay))
		})
	}
	require.NoError(t, m.Register(relay, address, "finite", contract))
	md, _ := metadata.FromOutgoingContext(streamregistration.Packet.WithGeneration(t.Context(), contract.PacketStreamGeneration))
	ctx := metadata.NewIncomingContext(t.Context(), md)
	_, _, err := m.PinPacketOpen(ctx, relay, bytes.Repeat([]byte{3}, 32))
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	pinnedRegistration, pinned, err := m.PinPacketOpen(ctx, relay, contract.LossReportPeerFingerprint)
	require.NoError(t, err)
	require.Equal(t, packetwire.BestEffortReplayRelayVersion, pinned.BestEffortReplayRelayVersion)
	require.Equal(t, packetwire.OfflineTCPOriginalsVersion, pinned.OfflineTCPOriginalsVersion)
	require.True(t, pinned.BestEffortOfflineTCPOriginalsV2)
	require.Equal(t, pinned.OfflineTCPOriginalsVersion, m.Get(relay).GetForwardingContract().OfflineTCPOriginalsVersion)
	require.True(t, m.Get(relay).GetForwardingContract().BestEffortOfflineTCPOriginalsV2)
	require.Zero(t, pinned.BestEffortLiveFragmentOriginalsVersion)
	require.Zero(t, pinned.LiveFragmentOriginalsVersion)
	require.Zero(t, pinned.FragmentOriginalsVersion)
	require.Zero(t, pinned.FragmentViewRecipeVersion)

	contract.OfflineTCPOriginalsVersion = 0
	contract.BestEffortOfflineTCPOriginalsV2 = false
	contract.PacketStreamGeneration = bytes.Repeat([]byte{4}, streamregistration.GenerationSize)
	require.NoError(t, m.Register(relay, address, "finite-without-tcp", contract))
	require.Equal(t, packetwire.OfflineTCPOriginalsVersion, pinned.OfflineTCPOriginalsVersion)
	require.True(t, pinned.BestEffortOfflineTCPOriginalsV2)
	select {
	case <-pinnedRegistration.Retired():
	default:
		t.Fatal("previous TCP registration was not retired")
	}
	require.Zero(t, m.Get(relay).GetForwardingContract().OfflineTCPOriginalsVersion)
	require.False(t, m.Get(relay).GetForwardingContract().BestEffortOfflineTCPOriginalsV2)
}

func TestPacketOpenPinsReliableOfflineTCPOriginalsIndependently(t *testing.T) {
	m := NewManager(true, "", "", "", false, "")
	t.Cleanup(func() { m.Shutdown(time.Second) })
	const relay = "relay"
	const address = "127.0.0.1:1"
	base := ForwardingContract{
		Mode:                               management.ForwardingMode_FORWARDING_MODE_PACKETS,
		PacketViewProfile:                  packetwire.OriginalPacketViewProfile,
		OfflineProvenanceVersion:           packetwire.OfflineProvenanceVersion,
		ReliableOfflineTCPOriginalsVersion: packetwire.OfflineTCPOriginalsVersion,
		PacketStreamGeneration:             bytes.Repeat([]byte{1}, streamregistration.GenerationSize),
		LossReportPeerFingerprint:          bytes.Repeat([]byte{2}, 32),
	}
	pin := func(contract ForwardingContract, leaf []byte, want codes.Code) (*PacketStreamContract, ForwardingContract) {
		t.Helper()
		md, _ := metadata.FromOutgoingContext(streamregistration.Packet.WithGeneration(t.Context(), contract.PacketStreamGeneration))
		owner, accepted, err := m.PinPacketOpen(metadata.NewIncomingContext(t.Context(), md), relay, leaf)
		require.Equal(t, want, status.Code(err), "%v", err)
		return owner, accepted
	}
	require.NoError(t, m.Register(relay, address, "reliable-only", base))
	pin(base, nil, codes.PermissionDenied)
	first, reliableOnly := pin(base, base.LossReportPeerFingerprint, codes.OK)
	require.Equal(t, packetwire.OfflineTCPOriginalsVersion, reliableOnly.ReliableOfflineTCPOriginalsVersion)
	require.False(t, reliableOnly.ReliableOfflineTCPOriginalsV2)
	require.Zero(t, reliableOnly.BestEffortReplayRelayVersion)
	require.Zero(t, reliableOnly.OfflineTCPOriginalsVersion)

	for _, invalid := range []struct {
		name   string
		change func(*ForwardingContract)
	}{
		{"future version", func(c *ForwardingContract) { c.ReliableOfflineTCPOriginalsVersion++ }},
		{"reliable v2 without base v1", func(c *ForwardingContract) {
			c.ReliableOfflineTCPOriginalsVersion = 0
			c.ReliableOfflineTCPOriginalsV2 = true
		}},
		{"no file provenance", func(c *ForwardingContract) { c.OfflineProvenanceVersion = 0 }},
		{"legacy packet view", func(c *ForwardingContract) { c.PacketViewProfile = 0 }},
		{"event mode", func(c *ForwardingContract) { c.Mode = management.ForwardingMode_FORWARDING_MODE_EVENTS }},
		{"missing generation", func(c *ForwardingContract) { c.PacketStreamGeneration = nil }},
		{"malformed generation", func(c *ForwardingContract) { c.PacketStreamGeneration = []byte{1} }},
		{"missing fingerprint", func(c *ForwardingContract) { c.LossReportPeerFingerprint = nil }},
		{"malformed fingerprint", func(c *ForwardingContract) { c.LossReportPeerFingerprint = []byte{1} }},
	} {
		t.Run(invalid.name, func(t *testing.T) {
			candidate := base
			invalid.change(&candidate)
			require.Error(t, m.Register(relay, address, "invalid", candidate))
			require.Equal(t, reliableOnly, m.Get(relay).GetForwardingContract())
			select {
			case <-first.Retired():
				t.Fatal("invalid offer retired the active registration")
			default:
			}
		})
	}

	all := base
	all.PacketStreamGeneration = bytes.Repeat([]byte{3}, streamregistration.GenerationSize)
	all.LossReportPeerFingerprint = bytes.Repeat([]byte{4}, 32)
	all.FragmentOriginalsVersion, all.FragmentViewRecipeVersion = packetwire.FragmentOriginalsVersion, packetwire.FragmentViewRecipeVersion
	all.LiveFragmentOriginalsVersion = packetwire.LiveFragmentOriginalsVersion
	all.BestEffortLiveFragmentOriginalsVersion = packetwire.LiveFragmentOriginalsVersion
	all.BestEffortReplayRelayVersion = packetwire.BestEffortReplayRelayVersion
	all.OfflineTCPOriginalsVersion = packetwire.OfflineTCPOriginalsVersion
	all.ReliableOfflineTCPOriginalsV2 = true
	require.NoError(t, m.Register(relay, address, "all-profiles", all))
	pin(base, base.LossReportPeerFingerprint, codes.Aborted)
	pin(all, base.LossReportPeerFingerprint, codes.PermissionDenied)
	second, allPinned := pin(all, all.LossReportPeerFingerprint, codes.OK)
	require.Equal(t, m.Get(relay).GetForwardingContract(), allPinned)
	require.Equal(t, all.ReliableOfflineTCPOriginalsVersion, allPinned.ReliableOfflineTCPOriginalsVersion)
	require.True(t, allPinned.ReliableOfflineTCPOriginalsV2)
	require.Equal(t, all.FragmentOriginalsVersion, allPinned.FragmentOriginalsVersion)
	require.Equal(t, all.FragmentViewRecipeVersion, allPinned.FragmentViewRecipeVersion)
	require.Equal(t, all.LiveFragmentOriginalsVersion, allPinned.LiveFragmentOriginalsVersion)
	require.Equal(t, all.BestEffortLiveFragmentOriginalsVersion, allPinned.BestEffortLiveFragmentOriginalsVersion)
	require.Equal(t, all.BestEffortReplayRelayVersion, allPinned.BestEffortReplayRelayVersion)
	require.Equal(t, all.OfflineTCPOriginalsVersion, allPinned.OfflineTCPOriginalsVersion)

	replacement := all
	replacement.ReliableOfflineTCPOriginalsVersion = 0
	replacement.ReliableOfflineTCPOriginalsV2 = false
	replacement.PacketStreamGeneration = bytes.Repeat([]byte{5}, streamregistration.GenerationSize)
	require.NoError(t, m.Register(relay, address, "without-reliable-tcp", replacement))
	select {
	case <-second.Retired():
	default:
		t.Fatal("replacement left the old reliable registration active")
	}
	_, updated := pin(replacement, replacement.LossReportPeerFingerprint, codes.OK)
	require.Greater(t, updated.PacketGeneration, allPinned.PacketGeneration)
	require.Equal(t, packetwire.OfflineTCPOriginalsVersion, allPinned.ReliableOfflineTCPOriginalsVersion)
	require.Zero(t, updated.ReliableOfflineTCPOriginalsVersion)
	require.True(t, allPinned.ReliableOfflineTCPOriginalsV2)
	require.False(t, updated.ReliableOfflineTCPOriginalsV2)
	require.Equal(t, packetwire.OfflineTCPOriginalsVersion, updated.OfflineTCPOriginalsVersion)
	require.ErrorIs(t, m.WithPacketCustodyRegistration(t.Context(), relay, second, func() error {
		t.Fatal("retired reliable TCP registration admitted custody")
		return nil
	}), ErrPacketStreamRegistration)
}

func TestPacketOpenPinsReliableLiveTCPOriginalsIndependently(t *testing.T) {
	m := NewManager(true, "", "", "", false, "")
	t.Cleanup(func() { m.Shutdown(time.Second) })
	const relay, address = "relay", "127.0.0.1:1"
	const version = packetwire.LiveTCPOriginalsVersion
	contract := ForwardingContract{
		Mode: management.ForwardingMode_FORWARDING_MODE_PACKETS, PacketViewProfile: packetwire.OriginalPacketViewProfile,
		ReliableLiveTCPOriginalsVersion: version, PacketStreamGeneration: bytes.Repeat([]byte{1}, streamregistration.GenerationSize),
		LossReportPeerFingerprint: bytes.Repeat([]byte{2}, 32),
	}
	pin := func(offer ForwardingContract, peer []byte, want codes.Code) (*PacketStreamContract, ForwardingContract) {
		t.Helper()
		md, _ := metadata.FromOutgoingContext(streamregistration.Packet.WithGeneration(t.Context(), offer.PacketStreamGeneration))
		owner, accepted, err := m.PinPacketOpen(metadata.NewIncomingContext(t.Context(), md), relay, peer)
		require.Equal(t, want, status.Code(err), "%v", err)
		return owner, accepted
	}
	require.NoError(t, m.Register(relay, address, "reliable-live-tcp", contract))
	pin(contract, bytes.Repeat([]byte{9}, 32), codes.PermissionDenied)
	first, original := pin(contract, contract.LossReportPeerFingerprint, codes.OK)
	require.Equal(t, version, original.ReliableLiveTCPOriginalsVersion)
	require.False(t, original.ReliableLiveTCPOriginalsV2)
	require.Zero(t, original.BestEffortLiveTCPOriginalsVersion)
	require.False(t, original.BestEffortLiveTCPOriginalsV2)
	require.Zero(t, original.OfflineProvenanceVersion)
	for _, invalid := range []struct {
		name   string
		change func(*ForwardingContract)
	}{
		{"future version", func(c *ForwardingContract) { c.ReliableLiveTCPOriginalsVersion++ }},
		{"reliable v2 without base v1", func(c *ForwardingContract) {
			c.ReliableLiveTCPOriginalsVersion = 0
			c.ReliableLiveTCPOriginalsV2 = true
		}},
		{"best-effort v2 without base v1", func(c *ForwardingContract) { c.BestEffortLiveTCPOriginalsV2 = true }},
		{"legacy packet view", func(c *ForwardingContract) { c.PacketViewProfile = 0 }},
		{"event mode", func(c *ForwardingContract) { c.Mode = management.ForwardingMode_FORWARDING_MODE_EVENTS }},
		{"missing generation", func(c *ForwardingContract) { c.PacketStreamGeneration = nil }},
		{"malformed generation", func(c *ForwardingContract) { c.PacketStreamGeneration = []byte{1} }},
		{"missing fingerprint", func(c *ForwardingContract) { c.LossReportPeerFingerprint = nil }},
		{"malformed fingerprint", func(c *ForwardingContract) { c.LossReportPeerFingerprint = []byte{1} }},
	} {
		t.Run(invalid.name, func(t *testing.T) {
			candidate := contract
			invalid.change(&candidate)
			require.ErrorIs(t, m.Register(relay, address, "invalid", candidate), packetwire.ErrLiveTCPOriginalsUnsupported)
			require.Equal(t, original, m.Get(relay).GetForwardingContract())
			select {
			case <-first.Retired():
				t.Fatal("invalid offer retired the active registration")
			default:
			}
		})
	}

	mixed := contract
	mixed.PacketStreamGeneration = bytes.Repeat([]byte{3}, streamregistration.GenerationSize)
	mixed.LossReportPeerFingerprint = bytes.Repeat([]byte{4}, 32)
	mixed.BestEffortLiveTCPOriginalsVersion = version
	mixed.BestEffortLiveTCPOriginalsV2 = true
	mixed.ReliableLiveTCPOriginalsV2 = true
	mixed.OfflineProvenanceVersion = packetwire.OfflineProvenanceVersion
	mixed.ReliableOfflineTCPOriginalsVersion = packetwire.OfflineTCPOriginalsVersion
	mixed.LiveFragmentOriginalsVersion = packetwire.LiveFragmentOriginalsVersion
	require.NoError(t, m.Register(relay, address, "mixed-prepared-profiles", mixed))
	pin(contract, contract.LossReportPeerFingerprint, codes.Aborted)
	pin(mixed, contract.LossReportPeerFingerprint, codes.PermissionDenied)
	second, accepted := pin(mixed, mixed.LossReportPeerFingerprint, codes.OK)
	require.Equal(t, m.Get(relay).GetForwardingContract(), accepted)
	require.Equal(t, version, accepted.ReliableLiveTCPOriginalsVersion)
	require.True(t, accepted.ReliableLiveTCPOriginalsV2)
	require.Equal(t, mixed.BestEffortLiveTCPOriginalsVersion, accepted.BestEffortLiveTCPOriginalsVersion)
	require.True(t, accepted.BestEffortLiveTCPOriginalsV2)
	require.Equal(t, mixed.ReliableOfflineTCPOriginalsVersion, accepted.ReliableOfflineTCPOriginalsVersion)
	require.Equal(t, mixed.LiveFragmentOriginalsVersion, accepted.LiveFragmentOriginalsVersion)

	replacement := mixed
	replacement.ReliableLiveTCPOriginalsVersion = 0
	replacement.ReliableLiveTCPOriginalsV2 = false
	replacement.BestEffortLiveTCPOriginalsV2 = false
	replacement.PacketStreamGeneration = bytes.Repeat([]byte{5}, streamregistration.GenerationSize)
	require.NoError(t, m.Register(relay, address, "without-reliable-live-tcp", replacement))
	select {
	case <-second.Retired():
	default:
		t.Fatal("replacement left the old reliable live TCP registration active")
	}
	_, updated := pin(replacement, replacement.LossReportPeerFingerprint, codes.OK)
	require.Greater(t, updated.PacketGeneration, accepted.PacketGeneration)
	require.Equal(t, version, accepted.ReliableLiveTCPOriginalsVersion)
	require.True(t, accepted.ReliableLiveTCPOriginalsV2)
	require.Zero(t, updated.ReliableLiveTCPOriginalsVersion)
	require.False(t, updated.ReliableLiveTCPOriginalsV2)
	require.Equal(t, version, updated.BestEffortLiveTCPOriginalsVersion)
	require.True(t, accepted.BestEffortLiveTCPOriginalsV2)
	require.False(t, updated.BestEffortLiveTCPOriginalsV2)
	require.ErrorIs(t, m.WithPacketCustodyRegistration(t.Context(), relay, second, func() error {
		t.Fatal("retired reliable live TCP registration admitted custody")
		return nil
	}), ErrPacketStreamRegistration)
}
