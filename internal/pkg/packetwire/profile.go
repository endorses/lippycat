package packetwire

import (
	"errors"
	"fmt"
)

const OriginalPacketViewProfile uint32 = 1

var ErrInvalidPacketViewProfile = errors.New("invalid packet view profile")
var ErrPacketViewUnsupported = errors.New("raw peer has no negotiated original packet view support")

func NormalizePacketViewProfile(profile uint32) (uint32, error) {
	if profile > OriginalPacketViewProfile {
		return 0, fmt.Errorf("%w: %d", ErrInvalidPacketViewProfile, profile)
	}
	return profile, nil
}

func NegotiatePacketViewProfile(offered uint32, limits ...uint32) (uint32, error) {
	profile, err := NormalizePacketViewProfile(offered)
	if err != nil {
		return 0, err
	}
	for _, limit := range limits {
		bound, err := NormalizePacketViewProfile(limit)
		if err != nil {
			return 0, err
		}
		if bound < profile {
			profile = bound
		}
	}
	return profile, nil
}

func ValidatePacketViewSelection(offered, selected uint32) (uint32, error) {
	limit, err := NormalizePacketViewProfile(offered)
	if err != nil {
		return 0, err
	}
	profile, err := NormalizePacketViewProfile(selected)
	if err != nil {
		return 0, err
	}
	if profile > limit {
		return 0, fmt.Errorf("%w: selection %d exceeds offer %d", ErrInvalidPacketViewProfile, profile, limit)
	}
	return profile, nil
}

func PeerPacketViewProfile(peer any) uint32 {
	if peer, ok := peer.(interface{ PacketViewProfile() uint32 }); ok {
		return peer.PacketViewProfile()
	}
	return 0
}
