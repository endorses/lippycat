//go:build (processor || tap || all) && !li

package processor

func (p *Processor) initializePreparedLI(*preparedCallCapture) {}
