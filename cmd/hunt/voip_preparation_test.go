//go:build hunter || all

package hunt

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture/admissionintegration"
	"github.com/endorses/lippycat/internal/pkg/hunter"
	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/endorses/lippycat/internal/pkg/voip"
	"github.com/stretchr/testify/require"
)

func TestHunterVoIPPreparationSharesSessionAcrossNativePasses(t *testing.T) {
	config := hunter.Config{HunterID: "prepared-voip", ProcessorAddr: "processor:55555", Interfaces: []string{"signal", "media"}, VoIPMode: true}
	admission := mediaadmission.DefaultConfig()
	admission.Enabled = true
	admission.InterfaceDomains = map[string]mediaadmission.DomainID{"media": 1}
	setup, stopSetup := context.WithCancel(t.Context())
	defer stopSetup()
	var session *admissionintegration.Session
	var sessionContext context.Context
	calls := 0
	hooks := hunterVoIPAdmissionRuntimeHooks(config, *voip.DefaultConfig(), voip.CapturePolicies{}, func(ctx context.Context) (*admissionintegration.Session, error) {
		calls++
		sessionContext = ctx
		controller, err := mediaadmission.NewController(ctx, admission, &hunterAdmissionMap{entries: make(map[mediaadmission.EndpointKey]struct{})})
		if err != nil {
			return nil, err
		}
		metadata, err := mediaadmission.NewMetadataStore(admission)
		if err != nil {
			return nil, errors.Join(err, controller.Close(context.Background()))
		}
		session = &admissionintegration.Session{Config: admission, Controller: controller, Metadata: metadata}
		return session, nil
	})
	prepared := config
	cleanup, err := hooks.beforeNew(setup, t.Context(), &prepared)
	require.NoError(t, err)
	require.NotNil(t, cleanup)
	t.Cleanup(func() { require.NoError(t, cleanup()) })
	require.Same(t, session, prepared.MediaAdmission)
	stopSetup()
	require.NoError(t, sessionContext.Err(), "successful preparation transfers session lifetime away from setup")
	h, err := hunter.New(prepared)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, h.Close()) })
	for range 2 {
		pass, err := hooks.capturePass(t.Context(), h)
		require.NoError(t, err)
		router, ok := pass.Processor.(*admissionHunterRouter)
		require.True(t, ok, "native factory must use the prepared session, not its original nil config")
		require.Len(t, router.domains, 2)
		for _, domain := range router.domains {
			require.NotNil(t, domain.bridge, "every native domain shares the prepared admission owner")
		}
		pass.Start()
		require.NoError(t, pass.Close())
		require.NoError(t, sessionContext.Err(), "retiring a pass must not retire the shared session")
	}
	require.Equal(t, 1, calls)
	require.NoError(t, cleanup())
	require.ErrorIs(t, sessionContext.Err(), context.Canceled)
}

func TestHunterVoIPPreparationCancellationDoesNotCloseLiveConstructor(t *testing.T) {
	setup, stop := context.WithCancel(t.Context())
	defer stop()
	entered, canceled, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	session := &admissionintegration.Session{}
	hooks := hunterVoIPAdmissionRuntimeHooks(hunter.Config{}, *voip.DefaultConfig(), voip.CapturePolicies{}, func(ctx context.Context) (*admissionintegration.Session, error) {
		close(entered)
		<-ctx.Done()
		close(canceled)
		<-release
		return session, nil
	})
	type result struct {
		cleanup func() error
		err     error
		config  hunter.Config
	}
	done := make(chan result, 1)
	go func() {
		var config hunter.Config
		cleanup, err := hooks.beforeNew(setup, t.Context(), &config)
		done <- result{cleanup, err, config}
	}()
	<-entered
	stop()
	select {
	case <-canceled:
	case <-time.After(5 * time.Second):
		t.Fatal("admission construction did not observe setup cancellation")
	}
	select {
	case <-done:
		t.Fatal("preparation returned before constructor relinquished ownership")
	default:
	}
	unblock()
	select {
	case result := <-done:
		require.ErrorIs(t, result.err, context.Canceled)
		require.Nil(t, result.config.MediaAdmission, "late session cannot be installed after stop")
		require.NotNil(t, result.cleanup, "partial construction retains cleanup ownership")
		require.NoError(t, result.cleanup())
	case <-time.After(5 * time.Second):
		t.Fatal("constructor did not return after release")
	}
}
