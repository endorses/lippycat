package voip

import "sync/atomic"

// tcpStreamLimit owns the admission slots of a configured capture producer.
// Factories keep separate local gauges for their workers.
type tcpStreamLimit struct {
	active atomic.Int64
	limit  int64
}

// WithSharedTCPStreamLimit prepares a configuration for factories belonging to
// one capture producer. Copies share the configured positive limit. A zero
// limit requires no shared owner and remains unlimited.
func WithSharedTCPStreamLimit(config Config) Config {
	if config.tcpStreamLimit == nil && config.MaxStreams > 0 {
		config.tcpStreamLimit = &tcpStreamLimit{limit: int64(config.MaxStreams)}
	}
	return config
}

func (l *tcpStreamLimit) reserve() (int64, bool) {
	for {
		current := l.active.Load()
		if current >= l.limit {
			return current, false
		}
		if l.active.CompareAndSwap(current, current+1) {
			return current + 1, true
		}
	}
}
