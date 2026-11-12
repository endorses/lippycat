package email

import (
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/stretchr/testify/require"
)

type trackerLifecycleFixture struct {
	stop   func()
	done   <-chan struct{}
	create func(string) bool
	update func(string, *types.EmailMetadata)
	active func() int
	state  func(string) string
}

func trackerLifecycleFactories() map[string]func(TrackerConfig) trackerLifecycleFixture {
	return map[string]func(TrackerConfig) trackerLifecycleFixture{
		"smtp": func(config TrackerConfig) trackerLifecycleFixture {
			tracker := NewSessionTracker(config)
			return trackerLifecycleFixture{stop: tracker.Stop, done: tracker.done, create: func(id string) bool { return tracker.GetOrCreateSession(id) != nil }, update: tracker.UpdateSession, active: func() int { return tracker.Stats().ActiveSessions }, state: func(id string) string { return tracker.GetSession(id).MailFrom }}
		},
		"imap": func(config TrackerConfig) trackerLifecycleFixture {
			tracker := NewIMAPTracker(config)
			return trackerLifecycleFixture{stop: tracker.Stop, done: tracker.done, create: func(id string) bool { return tracker.GetOrCreateSession(id) != nil }, update: tracker.UpdateSession, active: func() int { return tracker.Stats().ActiveSessions }, state: func(id string) string { return tracker.GetSession(id).AuthUser }}
		},
		"pop3": func(config TrackerConfig) trackerLifecycleFixture {
			tracker := NewPOP3Tracker(config)
			return trackerLifecycleFixture{stop: tracker.Stop, done: tracker.done, create: func(id string) bool { return tracker.GetOrCreateSession(id) != nil }, update: tracker.UpdateSession, active: func() int { return tracker.Stats().ActiveSessions }, state: func(id string) string { return tracker.GetSession(id).AuthUser }}
		},
	}
}

func TestMailTrackersStopJoinsWithoutWaitingForCleanupTick(t *testing.T) {
	for protocol, newTracker := range trackerLifecycleFactories() {
		t.Run(protocol, func(t *testing.T) {
			config := DefaultTrackerConfig()
			config.CleanupInterval = time.Hour
			tracker := newTracker(config)
			defer tracker.stop()
			require.True(t, tracker.create("session"))
			require.Equal(t, 1, tracker.active())
			tracker.stop()
			select {
			case <-tracker.done:
			default:
				t.Fatal("Stop returned before its cleanup worker exited")
			}
			require.Zero(t, tracker.active())
			require.False(t, tracker.create("after-stop"), "a stopped pass cannot retain a new session")
			tracker.update("session", &types.EmailMetadata{MailFrom: "late", AuthUser: "late"})
			require.Zero(t, tracker.active())
		})
	}
}

func TestMailTrackersConcurrentStopAndAdmission(t *testing.T) {
	for protocol, newTracker := range trackerLifecycleFactories() {
		t.Run(protocol, func(t *testing.T) {
			tracker := newTracker(DefaultTrackerConfig())
			defer tracker.stop()
			require.True(t, tracker.create("before-stop"))
			var workers sync.WaitGroup
			start := make(chan struct{})
			for range 16 {
				workers.Add(2)
				go func() { defer workers.Done(); <-start; tracker.stop() }()
				go func() {
					defer workers.Done()
					<-start
					tracker.create("racing-admission")
					tracker.update("racing-admission", &types.EmailMetadata{MailFrom: "bounded", AuthUser: "bounded"})
				}()
			}
			close(start)
			workers.Wait()
			select {
			case <-tracker.done:
			default:
				t.Fatal("concurrent Stop did not join cleanup")
			}
			require.Zero(t, tracker.active())
			require.False(t, tracker.create("after-stop"))
		})
	}
}

func TestMailTrackerPassInstancesRetireTheirOwnWorkersAndState(t *testing.T) {
	for protocol, newTracker := range trackerLifecycleFactories() {
		t.Run(protocol, func(t *testing.T) {
			var retired []trackerLifecycleFixture
			defer func() {
				for _, tracker := range retired {
					tracker.stop()
				}
			}()
			for range 8 {
				tracker := newTracker(DefaultTrackerConfig())
				retired = append(retired, tracker)
				require.True(t, tracker.create("same-physical-tuple"))
				require.Empty(t, tracker.state("same-physical-tuple"), "a new pass cannot inherit an old instance's mail state")
				tracker.update("same-physical-tuple", &types.EmailMetadata{MailFrom: "previous-pass", AuthUser: "previous-pass"})
				require.Equal(t, "previous-pass", tracker.state("same-physical-tuple"))
				tracker.stop()
				require.Zero(t, tracker.active())
			}
			for _, tracker := range retired {
				select {
				case <-tracker.done:
				default:
					t.Fatal("retired pass left its cleanup owner running")
				}
				require.False(t, tracker.create("same-physical-tuple"))
			}
		})
	}
}
