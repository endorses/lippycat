//go:build processor || tap || all

package processor

import (
	"strconv"
	"strings"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/constants"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestLiveFragmentRelayAdmissionReleasesExactOrigin(t *testing.T) {
	p := &Processor{config: Config{MaxHunters: 1}}
	for _, invalid := range []string{"", "edge\x00", "edge\xff", strings.Repeat("a", observationscope.MaxIdentifierBytes+1)} {
		release, err := p.attachLiveFragmentRelay(invalid)
		require.Equal(t, codes.InvalidArgument, status.Code(err))
		require.Nil(t, release)
	}
	first, err := p.attachLiveFragmentRelay("edge-a")
	require.NoError(t, err)
	t.Cleanup(first)
	_, err = p.attachLiveFragmentRelay("edge-a")
	require.Equal(t, codes.Aborted, status.Code(err))
	_, err = p.attachLiveFragmentRelay("edge-b")
	require.Equal(t, codes.ResourceExhausted, status.Code(err))

	first()
	second, err := p.attachLiveFragmentRelay("edge-a")
	require.NoError(t, err)
	t.Cleanup(second)
	first()
	_, err = p.attachLiveFragmentRelay("edge-a")
	require.Equal(t, codes.Aborted, status.Code(err), "old release must leave the successor active")
	second()
	require.Empty(t, p.liveFragmentRelayStreams.active)
}

func TestLiveFragmentRelayAdmissionHasBoundedDefault(t *testing.T) {
	p := &Processor{}
	for i := range constants.DefaultMaxHunters {
		release, err := p.attachLiveFragmentRelay(strconv.Itoa(i))
		require.NoError(t, err)
		t.Cleanup(release)
	}
	release, err := p.attachLiveFragmentRelay("one more origin")
	require.Equal(t, codes.ResourceExhausted, status.Code(err))
	require.Nil(t, release)
}

func TestLiveFragmentRelayAdmissionSerializesCompetingRoutes(t *testing.T) {
	p := &Processor{}
	type result struct {
		release func()
		err     error
	}
	const routes = 8
	results := make(chan result, routes)
	for range routes {
		go func() {
			release, err := p.attachLiveFragmentRelay("edge")
			results <- result{release: release, err: err}
		}()
	}
	accepted := 0
	for range routes {
		candidate := <-results
		if candidate.err == nil {
			accepted++
			t.Cleanup(candidate.release)
			continue
		}
		require.Equal(t, codes.Aborted, status.Code(candidate.err))
	}
	require.Equal(t, 1, accepted)
}
