//go:build linux

package nftables

import (
	"math"
	"testing"
	"time"
)

func TestSanitizeNftTimeoutNegativeAndZero(t *testing.T) {
	for _, d := range []time.Duration{0, -time.Second, -time.Millisecond, -1} {
		timeout, skip, clamped := sanitizeNftTimeout(d)
		if !skip || clamped || timeout != 0 {
			t.Errorf("sanitizeNftTimeout(%s) = %s skip=%t clamped=%t, want skip", d, timeout, skip, clamped)
		}
	}
}

func TestSanitizeNftTimeoutKeepsLiveDuration(t *testing.T) {
	timeout, skip, clamped := sanitizeNftTimeout(24 * time.Hour)
	if skip || clamped || timeout != 24*time.Hour {
		t.Fatalf("sanitizeNftTimeout(24h) = %s skip=%t clamped=%t, want 24h", timeout, skip, clamped)
	}
}

func TestSanitizeNftTimeoutOversized(t *testing.T) {
	// A positive time.Duration cannot exceed the kernel millisecond ceiling,
	// so the oversized case is the encoding the kernel actually sees: a
	// millisecond value at or above nftKernelMaxTimeoutMS, which is what a
	// negative duration becomes after the uint64 cast in google/nftables.
	if _, clamped := clampNftTimeoutMS(nftKernelMaxTimeoutMS - 1); clamped {
		t.Fatal("the last kernel-accepted millisecond value was clamped")
	}

	got, clamped := clampNftTimeoutMS(nftKernelMaxTimeoutMS)
	if !clamped || got != nftKernelMaxTimeoutMS-1 {
		t.Fatalf("clampNftTimeoutMS(max) = %d clamped=%t, want %d", got, clamped, nftKernelMaxTimeoutMS-1)
	}

	got, clamped = clampNftTimeoutMS(^uint64(0))
	if !clamped || got != nftKernelMaxTimeoutMS-1 {
		t.Fatalf("clampNftTimeoutMS(wrapped negative) = %d clamped=%t, want %d", got, clamped, nftKernelMaxTimeoutMS-1)
	}

	timeout, skip, clampedDur := sanitizeNftTimeout(nftMaxSetTimeout)
	if skip || clampedDur || timeout != nftMaxSetTimeout {
		t.Fatalf("sanitizeNftTimeout(max) = %s skip=%t clamped=%t, want %s", timeout, skip, clampedDur, nftMaxSetTimeout)
	}

	timeout, skip, clampedDur = sanitizeNftTimeout(time.Duration(math.MaxInt64))
	if skip || !clampedDur || timeout != nftMaxSetTimeout {
		t.Fatalf("sanitizeNftTimeout(MaxInt64) = %s skip=%t clamped=%t, want clamp to %s", timeout, skip, clampedDur, nftMaxSetTimeout)
	}
}
