package llm

import (
	"errors"
	"sync"
)

// TokenBudget is a concurrency-safe cumulative token budget ledger.
//
// Reserve atomically checks and holds an estimated token count before a request
// is sent. Record settles the oldest outstanding reservation and adds the
// provider-reported usage. Release drops the oldest outstanding reservation
// without recording usage when a request fails before a response is parsed.
type TokenBudget struct {
	mu sync.Mutex

	limit        int
	used         int
	reserved     int
	reservations []int
}

// NewTokenBudget creates a budget with the given cumulative token cap. Negative
// limits are clamped to zero, which permits no tokens.
func NewTokenBudget(limit int) *TokenBudget {
	if limit < 0 {
		limit = 0
	}
	return &TokenBudget{limit: limit}
}

// Limit returns the configured cumulative token cap.
func (b *TokenBudget) Limit() int {
	if b == nil {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.limit
}

// Used returns the cumulative tokens recorded from completed requests.
func (b *TokenBudget) Used() int {
	if b == nil {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.used
}

// Remaining returns the tokens still available for new reservations.
func (b *TokenBudget) Remaining() int {
	if b == nil {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.remainingLocked()
}

func (b *TokenBudget) remainingLocked() int {
	remaining := b.limit - b.used - b.reserved
	if remaining < 0 {
		return 0
	}
	return remaining
}

// Reserve holds tokens against the budget. It returns
// ErrTokenBudgetExhausted without mutating state when the reservation would
// exceed the cap.
func (b *TokenBudget) Reserve(tokens int) error {
	if b == nil {
		return errors.New("llm: token budget is nil")
	}
	if tokens < 0 {
		return errors.New("llm: token reservation must not be negative")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	remaining := b.remainingLocked()
	if remaining <= 0 || tokens > remaining {
		return ErrTokenBudgetExhausted
	}
	b.reserved += tokens
	b.reservations = append(b.reservations, tokens)
	return nil
}

// Record settles the oldest outstanding reservation and adds the usage tokens.
// When the provider reports no total, prompt plus completion tokens are used.
func (b *TokenBudget) Record(usage Usage) {
	if b == nil {
		return
	}
	tokens := usageTokens(usage)
	b.mu.Lock()
	defer b.mu.Unlock()
	b.releaseLocked()
	b.used += tokens
}

// Release drops the oldest outstanding reservation without recording usage.
func (b *TokenBudget) Release() {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.releaseLocked()
}

func (b *TokenBudget) releaseLocked() {
	if len(b.reservations) == 0 {
		return
	}
	b.reserved -= b.reservations[0]
	if b.reserved < 0 {
		b.reserved = 0
	}
	b.reservations = b.reservations[1:]
}

func usageTokens(usage Usage) int {
	total := usage.TotalTokens
	sum := usage.PromptTokens + usage.CompletionTokens
	if sum < 0 {
		sum = 0
	}
	if total < sum {
		total = sum
	}
	if total < 0 {
		return 0
	}
	return total
}
