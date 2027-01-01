//go:build linux

package nftables

import (
	"errors"
	"net"
	"testing"
	"time"

	"github.com/google/nftables"
)

func TestRecoverAddChunkKeepsGoodElements(t *testing.T) {
	bad := net.ParseIP("192.0.2.66").To4()
	els := make([]nftables.SetElement, 0, 8)

	for i := 1; i <= 8; i++ {
		ip := net.IPv4(192, 0, 2, byte(i)).To4()
		els = append(els, nftables.SetElement{Timeout: time.Hour, Key: ip})
	}

	els = append(els, nftables.SetElement{Timeout: -time.Second, Key: bad})

	added := map[string]bool{}
	attempts := 0

	tryAdd := func(chunk []nftables.SetElement) error {
		attempts++

		for _, el := range chunk {
			if net.IP(el.Key).Equal(bad) {
				return errors.New("netlink receive: numerical result out of range")
			}
		}

		for _, el := range chunk {
			added[net.IP(el.Key).String()] = true
		}

		return nil
	}

	recoverAddChunk(els, tryAdd, "crowdsec-blacklists-lists-firehol_cruzit_web_attacks", "v4")

	if added[bad.String()] {
		t.Fatal("the bad element was recorded as added")
	}

	for i := 1; i <= 8; i++ {
		ip := net.IPv4(192, 0, 2, byte(i)).String()
		if ip == bad.String() {
			continue
		}

		if !added[ip] {
			t.Errorf("%s was dropped after the chunk containing %s failed", ip, bad)
		}
	}

	if attempts < 3 {
		t.Fatalf("tryAdd called %d times, want a failed attempt, a retry, and bisection", attempts)
	}
}

func TestRecoverAddChunkRetriesOnce(t *testing.T) {
	els := []nftables.SetElement{
		{Timeout: time.Hour, Key: net.ParseIP("192.0.2.1").To4()},
		{Timeout: time.Hour, Key: net.ParseIP("192.0.2.2").To4()},
	}

	attempts := 0
	added := 0

	tryAdd := func(chunk []nftables.SetElement) error {
		attempts++
		if attempts == 1 {
			return errors.New("transient flush failure")
		}

		added += len(chunk)

		return nil
	}

	recoverAddChunk(els, tryAdd, "crowdsec-blacklists", "v4")

	if attempts != 2 {
		t.Fatalf("tryAdd called %d times, want 2 (fail then retry)", attempts)
	}

	if added != 2 {
		t.Fatalf("added %d elements after the retry, want 2", added)
	}
}

func TestRecoverAddChunkIPv6(t *testing.T) {
	bad := net.ParseIP("2001:db8::66")
	els := []nftables.SetElement{
		{Timeout: time.Hour, Key: net.ParseIP("2001:db8::1")},
		{Timeout: -time.Second, Key: bad},
		{Timeout: time.Hour, Key: net.ParseIP("2001:db8::2")},
	}

	added := map[string]bool{}

	tryAdd := func(chunk []nftables.SetElement) error {
		for _, el := range chunk {
			if net.IP(el.Key).Equal(bad) {
				return errors.New("netlink receive: numerical result out of range")
			}
		}

		for _, el := range chunk {
			added[net.IP(el.Key).String()] = true
		}

		return nil
	}

	recoverAddChunk(els, tryAdd, "crowdsec6-blacklists", "v6")

	if added[bad.String()] {
		t.Fatal("the bad IPv6 element was recorded as added")
	}

	if !added["2001:db8::1"] || !added["2001:db8::2"] {
		t.Fatalf("IPv6 good elements missing after bisect: %v", added)
	}
}
