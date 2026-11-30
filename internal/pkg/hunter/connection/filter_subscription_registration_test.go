//go:build hunter || all

package connection

import (
	"bytes"
	"context"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/filterregistration"
	"github.com/stretchr/testify/require"
)

func TestRegisterValidatesFilterSubscriptionBeforePolicyAndReadiness(t *testing.T) {
	valid := bytes.Repeat([]byte{7}, filterregistration.GenerationSize)
	for _, tc := range []struct {
		name       string
		version    uint32
		generation []byte
		invalid    bool
	}{
		{"legacy", 0, nil, false},
		{"version one", filterregistration.Version, valid, false},
		{"missing generation", filterregistration.Version, nil, true},
		{"wrong size", filterregistration.Version, valid[1:], true},
		{"unknown version", filterregistration.Version + 1, valid, true},
		{"unexpected legacy generation", 0, valid, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, client := newLegacyProcessorManager("packets", false)
			m.registration = &management.RegistrationResponse{FilterSubscriptionVersion: filterregistration.Version, FilterSubscriptionGeneration: valid}
			client.response.FilterSubscriptionVersion = tc.version
			client.response.FilterSubscriptionGeneration = tc.generation
			client.response.Filters = []*management.Filter{{Id: "selected"}}
			err := m.register()
			require.Equal(t, filterregistration.Version, client.request.GetFilterSubscriptionVersion())
			if tc.invalid {
				require.ErrorContains(t, err, "filter subscription selection")
				require.Nil(t, m.registration)
				require.Zero(t, m.filterManager.GetFilterCount())
				require.Empty(t, m.modeReady)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.generation, m.registration.GetFilterSubscriptionGeneration())
			require.Equal(t, 1, m.filterManager.GetFilterCount())
			require.Equal(t, management.ForwardingMode_FORWARDING_MODE_PACKETS, <-m.modeReady)
		})
	}
}

type filterSubscriptionWorker struct {
	mockFilterManager
	release chan struct{}
	token   []byte
	client  management.ManagementServiceClient
}

func (w *filterSubscriptionWorker) Subscribe(_ context.Context, registration context.Context, client management.ManagementServiceClient) {
	<-w.release
	w.token = filterregistration.Generation(registration)
	w.client = client
}

func TestFilterSubscriptionWorkerUsesItsOriginalRegistration(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		t.Run(map[bool]string{true: "legacy", false: "versioned"}[legacy], func(t *testing.T) {
			m, original := newLegacyProcessorManager("packets", false)
			old := bytes.Repeat([]byte{1}, filterregistration.GenerationSize)
			m.connCtx = filterregistration.WithGeneration(t.Context(), old)
			m.registration = &management.RegistrationResponse{}
			var expected []byte
			if !legacy {
				expected = bytes.Repeat([]byte{2}, filterregistration.GenerationSize)
				m.registration.FilterSubscriptionVersion = filterregistration.Version
				m.registration.FilterSubscriptionGeneration = bytes.Clone(expected)
			}
			worker := &filterSubscriptionWorker{release: make(chan struct{})}
			m.filterManager = worker
			m.startFilterSubscription()
			clear(m.registration.FilterSubscriptionGeneration)
			m.registration = &management.RegistrationResponse{FilterSubscriptionGeneration: old}
			m.mgmtClient = &legacyManagementClient{}
			close(worker.release)
			m.sourceWg.Wait()
			require.Same(t, original, worker.client)
			require.Equal(t, expected, worker.token)
		})
	}
}
