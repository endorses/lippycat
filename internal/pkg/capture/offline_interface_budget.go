package capture

import (
	"context"
	"fmt"
	"sync"
)

// offlineInterfaceBudget bounds all simultaneously retained PCAPNG interface
// descriptors in one input operation, including concurrent indexed cursors.
type offlineInterfaceBudget struct {
	mu    sync.Mutex
	used  int
	limit uint32
}
type offlineInterfaceBudgetKey struct{}

func withOfflineInterfaceBudget(ctx context.Context) context.Context {
	if _, ok := ctx.Value(offlineInterfaceBudgetKey{}).(*offlineInterfaceBudget); ok {
		return ctx
	}
	return context.WithValue(ctx, offlineInterfaceBudgetKey{}, &offlineInterfaceBudget{limit: maxOfflineNGInterfaces})
}
func offlineInterfaceBudgetFromContext(ctx context.Context) *offlineInterfaceBudget {
	if budget, ok := ctx.Value(offlineInterfaceBudgetKey{}).(*offlineInterfaceBudget); ok {
		return budget
	}
	return &offlineInterfaceBudget{limit: maxOfflineNGInterfaces}
}
func (r *checkedNGReader) reserveInterface() error {
	if r.interfaceBudget == nil {
		r.interfaceBudget = &offlineInterfaceBudget{}
	}
	budget := r.interfaceBudget
	budget.mu.Lock()
	defer budget.mu.Unlock()
	limit := uint64(budget.limit)
	if limit == 0 {
		limit = maxOfflineNGInterfaces
	}
	if r.readerBudget != nil {
		limit = min(limit, uint64(r.readerBudget.limits.MaxInterfaces))
	}
	if uint64(budget.used) >= limit {
		return fmt.Errorf("PCAPNG aggregate interface limit exceeded (%d)", limit)
	}
	budget.used++
	r.reservedInterfaces++
	return nil
}
func (r *checkedNGReader) releaseInterfaces() {
	if r.interfaceBudget == nil {
		return
	}
	budget := r.interfaceBudget
	budget.mu.Lock()
	budget.used -= r.reservedInterfaces + r.retiringInterfaceCount
	r.retiringInterfaceCount = 0
	r.reservedInterfaces = 0
	budget.mu.Unlock()
}
