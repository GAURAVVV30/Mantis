package app

import (
	"context"
	"errors"
	"fmt"
	"sync"
)

// State represents the lifecycle state of the MANTIS orchestrator.
type State string

const (
	StateNew          State = "new"
	StateInitializing State = "initializing"
	StateStarting     State = "starting"
	StateRunning      State = "running"
	StateStopping     State = "stopping"
	StateStopped      State = "stopped"
	StateFailed       State = "failed"
)

// Hook defines an ordered startup and reverse-order shutdown component.
type Hook struct {
	Name  string
	Start func(ctx context.Context) error
	Stop  func(ctx context.Context) error
}

// Lifecycle manages ordered component startup and reverse-order graceful shutdown.
type Lifecycle struct {
	mu      sync.RWMutex
	state   State
	hooks   []Hook
	started []Hook
}

// NewLifecycle creates a Lifecycle in StateNew.
func NewLifecycle() *Lifecycle {
	return &Lifecycle{
		state: StateNew,
	}
}

// State returns the current lifecycle state.
func (l *Lifecycle) State() State {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.state
}

// Register appends a lifecycle hook to be started in registration order.
func (l *Lifecycle) Register(hook Hook) error {
	if hook.Name == "" {
		return errors.New("lifecycle hook name must not be empty")
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	if l.state != StateNew && l.state != StateStopped {
		return fmt.Errorf("cannot register hook %q in state %s", hook.Name, l.state)
	}
	l.hooks = append(l.hooks, hook)
	return nil
}

// Start runs registered hooks in order and transitions to StateRunning on success.
// If any hook fails, already-started hooks are stopped in reverse order.
func (l *Lifecycle) Start(ctx context.Context) error {
	l.mu.Lock()
	if l.state != StateNew && l.state != StateStopped {
		current := l.state
		l.mu.Unlock()
		return fmt.Errorf("cannot start lifecycle from state %s", current)
	}
	l.state = StateInitializing
	hooks := append([]Hook(nil), l.hooks...)
	l.started = nil
	l.state = StateStarting
	l.mu.Unlock()

	started := make([]Hook, 0, len(hooks))
	for _, h := range hooks {
		if h.Start != nil {
			if err := h.Start(ctx); err != nil {
				rollbackErr := stopHooksReverse(ctx, started)
				l.mu.Lock()
				l.state = StateFailed
				l.started = nil
				l.mu.Unlock()
				if rollbackErr != nil {
					return fmt.Errorf("start hook %q: %w (rollback failed: %v)", h.Name, err, rollbackErr)
				}
				return fmt.Errorf("start hook %q: %w", h.Name, err)
			}
		}
		started = append(started, h)
	}

	l.mu.Lock()
	l.started = started
	l.state = StateRunning
	l.mu.Unlock()
	return nil
}

// Stop stops all started hooks in reverse registration order.
func (l *Lifecycle) Stop(ctx context.Context) error {
	l.mu.Lock()
	switch l.state {
	case StateNew, StateStopped:
		l.mu.Unlock()
		return nil
	case StateStopping:
		l.mu.Unlock()
		return errors.New("lifecycle is already stopping")
	}
	l.state = StateStopping
	started := append([]Hook(nil), l.started...)
	l.started = nil
	l.mu.Unlock()

	err := stopHooksReverse(ctx, started)

	l.mu.Lock()
	if err != nil {
		l.state = StateFailed
	} else {
		l.state = StateStopped
	}
	l.mu.Unlock()

	return err
}

func stopHooksReverse(ctx context.Context, hooks []Hook) error {
	var errs []error
	for i := len(hooks) - 1; i >= 0; i-- {
		h := hooks[i]
		if h.Stop == nil {
			continue
		}
		if err := h.Stop(ctx); err != nil {
			errs = append(errs, fmt.Errorf("stop hook %q: %w", h.Name, err))
		}
	}
	return errors.Join(errs...)
}
