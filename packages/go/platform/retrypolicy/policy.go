// Package retrypolicy owns the bounded backoff used by durable delivery.
// One curve, one attempt budget; adapters apply it instead of each carrying
// a private copy (ADR-0011).
package retrypolicy

import "time"

const (
	DefaultMaxAttempts = 5
	DefaultBase        = time.Second
	DefaultMax         = 10 * time.Minute
)

// Policy describes bounded exponential backoff. Non-positive fields are
// replaced by defaults when the policy is applied.
type Policy struct {
	MaxAttempts int
	Base        time.Duration
	Max         time.Duration
}

func Default() Policy {
	return Policy{MaxAttempts: DefaultMaxAttempts, Base: DefaultBase, Max: DefaultMax}
}

func (p Policy) Normalize() Policy {
	if p.MaxAttempts <= 0 {
		p.MaxAttempts = DefaultMaxAttempts
	}
	if p.Base <= 0 {
		p.Base = DefaultBase
	}
	if p.Max <= 0 {
		p.Max = DefaultMax
	}
	return p
}

// Delay returns the wait before a 1-based attempt. max <= 0 means uncapped;
// a zero base stays zero so a caller can disable waiting explicitly.
func Backoff(base time.Duration, attempt int, max time.Duration) time.Duration {
	if attempt <= 1 || base <= 0 {
		return base
	}
	delay := base
	for i := 1; i < attempt; i++ {
		if max > 0 && delay >= max/2 {
			return max
		}
		delay *= 2
		if max > 0 && delay >= max {
			return max
		}
	}
	return delay
}

// Delay is Backoff with this policy's defaults applied.
func (p Policy) Delay(attempt int) time.Duration {
	p = p.Normalize()
	return Backoff(p.Base, attempt, p.Max)
}

// Exhausted reports whether the attempt budget has been used up.
func (p Policy) Exhausted(attempt int) bool {
	return attempt >= p.Normalize().MaxAttempts
}

// TransportDelays is the explicit bounded schedule for queue adapters that
// materialize one retry queue per step. It is a transport-level budget:
// durable records still use Policy, so the two never share an attempt counter.
func TransportDelays() []time.Duration {
	return []time.Duration{
		time.Second, 5 * time.Second, 30 * time.Second, 2 * time.Minute, 10 * time.Minute,
	}
}
