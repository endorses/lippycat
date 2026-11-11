package capture

import (
	"context"
	"fmt"
	"sync"
)

// offlineInterfaceBudget bounds all simultaneously retained PCAPNG interface
// descriptors in one input operation, including concurrent indexed cursors.
type offlineInterfaceBudget struct {
	mu   sync.Mutex
	used int
}
type offlineInterfaceBudgetKey struct{}

func withOfflineInterfaceBudget(ctx context.Context) context.Context {
	if _, ok := ctx.Value(offlineInterfaceBudgetKey{}).(*offlineInterfaceBudget); ok {
		return ctx
	}
	return context.WithValue(ctx, offlineInterfaceBudgetKey{}, &offlineInterfaceBudget{})
}
func offlineInterfaceBudgetFromContext(ctx context.Context) *offlineInterfaceBudget {
	if budget, ok := ctx.Value(offlineInterfaceBudgetKey{}).(*offlineInterfaceBudget); ok {
		return budget
	}
	return &offlineInterfaceBudget{}
}
func (r *checkedNGReader) reserveInterface() error {
	if r.interfaceBudget == nil {
		r.interfaceBudget = &offlineInterfaceBudget{}
	}
	budget := r.interfaceBudget
	budget.mu.Lock()
	defer budget.mu.Unlock()
	if budget.used >= maxOfflineNGInterfaces {
		return fmt.Errorf("PCAPNG aggregate interface limit exceeded (%d)", maxOfflineNGInterfaces)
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
	budget.used -= r.reservedInterfaces
	r.reservedInterfaces = 0
	budget.mu.Unlock()
}
