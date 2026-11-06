package filtering

// PreparedApplicationPolicy owns an unpublished application matcher generation.
// Commit consumes it once; an aborted or stale generation cannot be committed.
// Close must be called after success as well as failure to release candidate or
// retired resources. Close is idempotent and never changes published policy.
type PreparedApplicationPolicy interface {
	Commit() error
	Close() error
}

// PreparedApplicationPolicyBaseline permits a coordinator to reject a stale
// candidate before entering its capture boundary. Commit also checks the baseline.
type PreparedApplicationPolicyBaseline interface {
	ValidateBaseline() error
}
