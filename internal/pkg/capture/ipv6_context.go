package capture

import (
	"context"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

type ipv4ConfigKey struct{}
type ipv6ConfigKey struct{}
type offlineIPv6PoolKey struct{}

// WithIPv6DefragConfig supplies typed limits for an ordered input pass. Grouped
// readers share a pool, but file arguments keep separate correlation maps.
func WithIPv6DefragConfig(ctx context.Context, config IPv6DefragConfig) context.Context {
	return context.WithValue(ctx, ipv6ConfigKey{}, config)
}

// WithIPv4DefragConfig supplies typed limits for each isolated IPv4 reader.
// The explicit context value, including its zero default marker, owns precedence.
func WithIPv4DefragConfig(ctx context.Context, config IPv4DefragConfig) context.Context {
	return context.WithValue(ctx, ipv4ConfigKey{}, config)
}
func offlineIPv4Config(ctx context.Context) (IPv4DefragConfig, error) {
	if config, ok := ctx.Value(ipv4ConfigKey{}).(IPv4DefragConfig); ok {
		return config.Resolve()
	}
	return IPv4DefragConfigFromViper()
}
func offlineIPv6Config(ctx context.Context) (IPv6DefragConfig, error) {
	if config, ok := ctx.Value(ipv6ConfigKey{}).(IPv6DefragConfig); ok {
		return config.Resolve()
	}
	return IPv6DefragConfigFromViper()
}
func withOfflineIPv6Pool(ctx context.Context) (context.Context, error) {
	ctx = withOfflineInterfaceBudget(ctx)
	// Freeze both families once per pass. IPv4 remains independently budgeted
	// per cursor; only IPv6 siblings share the pool's retained reservations.
	v4, err := offlineIPv4Config(ctx)
	if err != nil {
		return nil, err
	}
	config, err := offlineIPv6Config(ctx)
	if err != nil {
		return nil, err
	}
	pool, err := NewIPv6DefragmenterWithConfig(config)
	if err != nil {
		return nil, err
	}
	ctx = WithIPv4DefragConfig(ctx, v4)
	return context.WithValue(ctx, offlineIPv6PoolKey{}, pool), nil
}
func offlineIPv6Owner(ctx context.Context) (*IPv6Defragmenter, error) {
	if pool, ok := ctx.Value(offlineIPv6PoolKey{}).(*IPv6Defragmenter); ok {
		return pool.NewScope(), nil
	}
	config, err := offlineIPv6Config(ctx)
	if err != nil {
		return nil, err
	}
	return NewIPv6DefragmenterWithConfig(config)
}

// Only an outer IPv6 extension chain may supply the fragment to reconstruct.
// An unrelated inner fragment behind UDP/VXLAN is left for tunnel traversal.
func outerIPv6FragmentLayer(packet gopacket.Packet) *layers.IPv6Fragment {
	ip, ok := packet.NetworkLayer().(*layers.IPv6)
	if !ok {
		return nil
	}
	seen := false
	for _, layer := range packet.Layers() {
		if !seen {
			seen = layer == ip
			continue
		}
		if fragment, ok := layer.(*layers.IPv6Fragment); ok {
			return fragment
		}
		switch layer.LayerType() {
		case layers.LayerTypeIPv6HopByHop, layers.LayerTypeIPv6Routing, layers.LayerTypeIPv6Destination, layers.LayerTypeIPSecAH:
		default:
			return nil
		}
	}
	return nil
}
