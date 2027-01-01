//go:build linux

package nftables

import (
	"math"
	"time"
)

// nftKernelMaxTimeoutMS is the first millisecond value the kernel rejects.
// nf_msecs_to_jiffies64() returns ERANGE when ms >= ^uint64(0) / NSEC_PER_MSEC.
const nftKernelMaxTimeoutMS = ^uint64(0) / 1_000_000

// nftMaxSetTimeout is the largest timeout written into a set element.
// time.Duration cannot express the kernel's millisecond ceiling, so this is
// the largest whole-millisecond duration. google/nftables encodes
// Timeout.Milliseconds() as a uint64: a negative duration wraps to a value
// far above the kernel ceiling and the flush fails with ERANGE.
var nftMaxSetTimeout = time.Duration(math.MaxInt64/int64(time.Millisecond)) * time.Millisecond

// sanitizeNftTimeout converts a decision duration into a set-element timeout.
// skip is true when the decision is already expired (duration <= 0) or when
// the duration is shorter than the kernel's 1 ms timeout unit, which
// google/nftables would otherwise write as a permanent (no-timeout) element.
// clamped is true when the duration was above nftMaxSetTimeout.
func sanitizeNftTimeout(t time.Duration) (time.Duration, bool, bool) {
	if t <= 0 || t.Milliseconds() <= 0 {
		return 0, true, false
	}

	ms, clamped := clampNftTimeoutMS(uint64(t.Milliseconds()))
	if clamped || t > nftMaxSetTimeout {
		return nftMaxSetTimeout, false, true
	}

	return time.Duration(ms) * time.Millisecond, false, false
}

// clampNftTimeoutMS caps a millisecond timeout at the last value the kernel accepts.
func clampNftTimeoutMS(ms uint64) (uint64, bool) {
	if ms >= nftKernelMaxTimeoutMS {
		return nftKernelMaxTimeoutMS - 1, true
	}

	return ms, false
}
