package llm

import (
	"errors"
	"math"
	"sync"
)

// TokenBudget is a concurrency-safe cumulative token budget ledger.
//
// ReserveExact atomically checks and holds an estimated token count before a
// request is sent, returning a Reservation handle that settles the exact amount
// it held regardless of completion order. Reserve/Record/Release remain
// available for sequential callers.
type TokenBudget struct {
	mu sync.Mutex

	limit        int
	used         int
	reserved     int
	reservations []int
}

// Reservation represents an outstanding token hold against a TokenBudget.
// Calling Record or Release settles the hold at most once.
type Reservation struct {
	budget  *TokenBudget
	tokens  int
	mu      sync.Mutex
	settled bool
}

// Tokens returns the number of tokens held by this reservation.
func (r *Reservation) Tokens() int {
	if r == nil {
		return 0
	}
	return r.tokens
}

// Record settles this exact reservation and records usage tokens.
func (r *Reservation) Record(usage Usage) {
	if r == nil || r.budget == nil {
		return
	}
	r.mu.Lock()
	if r.settled {
		r.mu.Unlock()
		return
	}
	r.settled = true
	tokens := r.tokens
	r.mu.Unlock()
	r.budget.recordExact(tokens, usage)
}

// Release drops this exact reservation without recording usage.
func (r *Reservation) Release() {
	if r == nil || r.budget == nil {
		return
	}
	r.mu.Lock()
	if r.settled {
		r.mu.Unlock()
		return
	}
	r.settled = true
	tokens := r.tokens
	r.mu.Unlock()
	r.budget.releaseExact(tokens)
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
	if b.used >= b.limit {
		return 0
	}
	avail := b.limit - b.used
	if b.reserved >= avail {
		return 0
	}
	return avail - b.reserved
}

// ReserveExact holds tokens against the budget and returns a Reservation handle
// whose Record/Release methods settle that exact hold safely even when
// concurrent requests complete out of order.
func (b *TokenBudget) ReserveExact(tokens int) (*Reservation, error) {
	if b == nil {
		return nil, errors.New("llm: token budget is nil")
	}
	if tokens < 0 {
		return nil, errors.New("llm: token reservation must not be negative")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	remaining := b.remainingLocked()
	if remaining <= 0 || tokens > remaining {
		return nil, ErrTokenBudgetExhausted
	}
	b.reserved = saturatingAdd(b.reserved, tokens)
	return &Reservation{budget: b, tokens: tokens}, nil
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
	b.reserved = saturatingAdd(b.reserved, tokens)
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
	b.used = saturatingAdd(b.used, tokens)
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

func (b *TokenBudget) recordExact(reserved int, usage Usage) {
	tokens := usageTokens(usage)
	b.mu.Lock()
	defer b.mu.Unlock()
	b.subtractReservedLocked(reserved)
	b.used = saturatingAdd(b.used, tokens)
}

func (b *TokenBudget) releaseExact(reserved int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.subtractReservedLocked(reserved)
}

func (b *TokenBudget) releaseLocked() {
	if len(b.reservations) == 0 {
		return
	}
	b.subtractReservedLocked(b.reservations[0])
	b.reservations = b.reservations[1:]
}

func (b *TokenBudget) subtractReservedLocked(amount int) {
	if amount <= 0 {
		return
	}
	if amount >= b.reserved {
		b.reserved = 0
		return
	}
	b.reserved -= amount
}

func saturatingAdd(a, b int) int {
	if a < 0 {
		a = 0
	}
	if b < 0 {
		b = 0
	}
	if b > math.MaxInt-a {
		return math.MaxInt
	}
	return a + b
}

func usageTokens(usage Usage) int {
	prompt := max(usage.PromptTokens, 0)
	completion := max(usage.CompletionTokens, 0)
	total := max(usage.TotalTokens, 0)
	sum := saturatingAdd(prompt, completion)
	if total < sum {
		total = sum
	}
	return total
}
