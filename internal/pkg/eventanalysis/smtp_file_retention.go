package eventanalysis

// The generic ledger owns only synchronous MIME/body/projection custody. A nil
// receiver preserves dedicated-profile behavior; queued events and the file
// extraction index/disk quota remain independently owned.
func (b *analysisRetentionBudget) ReserveSMTPAttachment(bytes uint64, kind string) bool {
	return b.reserve(bytes, kind)
}
func (b *analysisRetentionBudget) ReleaseSMTPAttachment(bytes uint64) { b.release(bytes) }
