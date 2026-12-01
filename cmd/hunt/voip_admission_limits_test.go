//go:build hunter || all

package hunt

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture/admissionintegration"
	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/endorses/lippycat/internal/pkg/voip"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestHunterDomainLimitsRemainProcessBudgets(t *testing.T) {
	cfg := mediaadmission.DefaultConfig()
	cfg.Enabled = true
	cfg.InterfaceDomains = map[string]mediaadmission.DomainID{"right": 1, "unused": 2}
	limits := *voip.DefaultConfig()
	limits.MaxCalls, limits.MaxEndpointAssociations, limits.MaxStreams = 3, 5, 3
	interfaces := []string{" left, same-domain ", "right"}
	children, err := admissionHunterConfigs(cfg, interfaces, limits)
	require.NoError(t, err)
	require.Len(t, children, 2, "uncaptured domains do not consume budget")
	calls, endpoints := 0, 0
	for _, child := range children {
		require.Positive(t, child.config.MaxCalls)
		require.Positive(t, child.config.MaxEndpointAssociations)
		require.Equal(t, limits.MaxStreams, child.config.MaxStreams)
		calls += child.config.MaxCalls
		endpoints += child.config.MaxEndpointAssociations
	}
	require.Equal(t, limits.MaxCalls, calls)
	require.Equal(t, limits.MaxEndpointAssociations, endpoints)

	maps := &hunterAdmissionMap{entries: make(map[mediaadmission.EndpointKey]struct{})}
	controller, err := mediaadmission.NewController(t.Context(), cfg, maps)
	require.NoError(t, err)
	defer func() { require.NoError(t, controller.Close(context.Background())) }()
	metadata, err := mediaadmission.NewMetadataStore(cfg)
	require.NoError(t, err)
	router, err := newAdmissionHunterRouter(t.Context(), admissionForwarder{}, &admissionintegration.Session{Config: cfg, Controller: controller, Metadata: metadata}, interfaces, limits)
	require.NoError(t, err)
	defer func() { require.NoError(t, router.Close()) }()
	totalCalls, totalEndpoints := 0, 0
	for _, scope := range router.domains {
		for i := 0; i < 6; i++ {
			scope.tracker.GetOrCreateCall(fmt.Sprint(i), layers.LinkTypeEthernet)
		}
		registry := scope.tracker.AdmissionRegistry()
		totalCalls += registry.ActiveCallCount()
		for _, call := range registry.ActiveCalls() {
			for i := 0; i < 6; i++ {
				registry.TryAssociateEndpoint(call.CallID, fmt.Sprintf("192.0.2.1:%d", 20000+i))
			}
		}
		totalEndpoints += registry.EndpointAssociationCount()
	}
	require.Equal(t, limits.MaxCalls, totalCalls)
	require.Equal(t, limits.MaxEndpointAssociations, totalEndpoints)
}

func TestHunterDomainLimitsRejectZeroPartitionsAndPreserveUnlimitedStreams(t *testing.T) {
	cfg := mediaadmission.DefaultConfig()
	cfg.InterfaceDomains = map[string]mediaadmission.DomainID{"right": 1}
	for _, resource := range []string{"calls", "endpoints"} {
		t.Run(resource, func(t *testing.T) {
			limits := *voip.DefaultConfig()
			switch resource {
			case "calls":
				limits.MaxCalls = 1
			case "endpoints":
				limits.MaxEndpointAssociations = 1
			}
			_, err := admissionHunterConfigs(cfg, []string{"left", "right"}, limits)
			require.Error(t, err, "zero must not turn a finite partition into unlimited/default capacity")
		})
	}
	children, err := admissionHunterConfigs(cfg, []string{"left", "right"}, *voip.DefaultConfig())
	require.NoError(t, err)
	for _, child := range children {
		require.Zero(t, child.config.MaxStreams)
	}
}

func TestHunterTCPStreamLimitSharedAcrossDomains(t *testing.T) {
	domains := mediaadmission.Config{InterfaceDomains: map[string]mediaadmission.DomainID{"right": 1}}
	config := *voip.DefaultConfig()
	config.MaxStreams = 1
	router, err := newScopedHunterRouter(t.Context(), admissionForwarder{}, domains, []string{"left", "right"}, config, nil)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, router.Close()) })

	left, right := router.domains[0].assembler, router.domains[1].assembler
	network := gopacket.NewFlow(layers.EndpointIPv4, []byte{192, 0, 2, 1}, []byte{192, 0, 2, 2})
	syn := &layers.TCP{SrcPort: 15060, DstPort: 5060, Seq: 10, SYN: true}
	syn.SetInternalPortsForTesting()
	at := time.Now()
	require.NoError(t, left.AssembleTCP(network, syn, at))
	require.NoError(t, right.AssembleTCP(network, syn, at))
	closed, err := right.CloseStream(network, syn.TransportFlow(), "")
	require.NoError(t, err)
	require.False(t, closed, "another domain cannot create a native entry while the only slot is in use")

	require.NoError(t, left.Close())
	require.NoError(t, right.AssembleTCP(network, syn, at))
	closed, err = right.CloseStream(network, syn.TransportFlow(), "")
	require.NoError(t, err)
	require.True(t, closed, "the refused SYN can claim the slot after the other domain joins")
}
