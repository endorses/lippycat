//go:build (processor || tap || all) && !li

package processor

import "context"

func (p *Processor) finishLICapturePass(context.Context, string) error { return nil }
