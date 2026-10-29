# Visibility-aware TUI presentation refresh

Keep ingestion, correlation, capture accounting, rate history, and configured
retention limits independent of visibility. Extend the Events view pattern:
mark presentation dirty as data arrives, refresh visible views on ticks, and
synchronize immediately on entry or explicit interaction. Rendering stays
independent of ingestion. No new performance acceptance thresholds are required.

- [x] Defer DNS, HTTP, and email list projections while preserving correlation, existing retention limits, and selection.
- [x] Defer hidden packet/call projections, Nodes formatting, and derived statistics; synchronize visible views on entry and ticks.
- [x] Avoid hidden or unchanged detail preparation, preserving inspection, offline leases, and scroll behavior.
- [x] Correct the settings BPF navigation test and isolate SSH delivery fixtures from control-only messages and retained buffer preferences.
- [x] Add regression coverage for visibility, catch-up, retention, and read-only rendering; run relevant checks.
- [x] Update architecture documentation and verify formatting and review.

Validation passed: the TUI package tree and watch commands with `-tags all`,
targeted visibility/detail/statistics regression tests with `-race -tags tui`,
and `go vet -tags all` for the TUI and watch package trees. Full TUI tests with
`-tags tui` also passed during implementation. Socket-based SSH fixtures ran
outside the sandbox with the user's approval.

Commit these verified changes and this plan together.
