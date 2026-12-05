//go:build linux

// Regression tests for the server-ops fork (see FORK.md). They drive the real kernel through the
// exported backend API, so they run only as root inside a throwaway network namespace:
//
//	sudo NFT_REPRO=1 unshare -n go test ./pkg/nftables -run TestServerops -v
package nftables

import (
	"encoding/json"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/crowdsecurity/crowdsec/pkg/models"

	"github.com/crowdsecurity/cs-firewall-bouncer/pkg/cfg"
)

type soElem struct {
	timeout time.Duration // 0 for a permanent element
	expires time.Duration
}

func soConfig() *cfg.BouncerConfig {
	t, f := true, false
	c := &cfg.BouncerConfig{
		Mode:           "nftables",
		DenyAction:     "DROP",
		BlacklistsIpv4: "crowdsec-blacklists",
		BlacklistsIpv6: "crowdsec6-blacklists",
		NftablesHooks:  []string{"input"},
	}
	c.Nftables.Ipv4.Enabled = &t
	c.Nftables.Ipv4.Table = "crowdsec"
	c.Nftables.Ipv4.Chain = "crowdsec-chain"
	c.Nftables.Ipv4.Priority = -10
	c.Nftables.Ipv6.Enabled = &f

	return c
}

func soDec(value, scope, origin, scenario, dur string) *models.Decision {
	typ := "ban"
	return &models.Decision{Value: &value, Origin: &origin, Scenario: &scenario, Duration: &dur, Type: &typ, Scope: &scope}
}

func soBackend(t *testing.T) *nft {
	t.Helper()

	if os.Getenv("NFT_REPRO") != "1" || os.Geteuid() != 0 {
		t.Skip("needs root in a throwaway netns: sudo NFT_REPRO=1 unshare -n go test ./pkg/nftables -run TestServerops")
	}

	_ = exec.Command("nft", "delete", "table", "ip", "crowdsec").Run()

	n, err := NewNFTables(soConfig())
	if err != nil {
		t.Fatal(err)
	}

	if err := n.Init(); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = n.ShutDown() })

	return n
}

func soApply(t *testing.T, n *nft, add, del []*models.Decision) {
	t.Helper()

	for _, d := range add {
		if err := n.Add(d); err != nil {
			t.Fatal(err)
		}
	}

	for _, d := range del {
		if err := n.Delete(d); err != nil {
			t.Fatal(err)
		}
	}

	if err := n.Commit(); err != nil {
		t.Fatal(err)
	}
}

// soSet returns the elements of one set as the kernel reports them (missing set: empty).
func soSet(t *testing.T, name string) map[string]soElem {
	t.Helper()

	out, err := exec.Command("nft", "-j", "list", "set", "ip", "crowdsec", name).Output()
	if err != nil {
		return map[string]soElem{}
	}

	var doc struct {
		Nftables []struct {
			Set *struct {
				Elem []json.RawMessage `json:"elem"`
			} `json:"set"`
		} `json:"nftables"`
	}

	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}

	ret := map[string]soElem{}

	for _, item := range doc.Nftables {
		if item.Set == nil {
			continue
		}

		for _, raw := range item.Set.Elem {
			var plain string
			if json.Unmarshal(raw, &plain) == nil {
				ret[plain] = soElem{}
				continue
			}

			var timed struct {
				Elem struct {
					Val     string `json:"val"`
					Timeout int64  `json:"timeout"`
					Expires int64  `json:"expires"`
				} `json:"elem"`
			}

			if err := json.Unmarshal(raw, &timed); err != nil {
				t.Fatalf("element %s: %v", raw, err)
			}

			ret[timed.Elem.Val] = soElem{
				timeout: time.Duration(timed.Elem.Timeout) * time.Second,
				expires: time.Duration(timed.Elem.Expires) * time.Second,
			}
		}
	}

	return ret
}

const (
	soVoip  = "crowdsec-blacklists-lists-firehol_voipbl"
	soLocal = "crowdsec-blacklists-crowdsec"
	soCAPI  = "crowdsec-blacklists-CAPI"
)

// TestServeropsTimeoutRefresh: a longer decision for an IP that is already banned must extend
// what the kernel enforces (cs-firewall-bouncer#243, #509); a shorter one must not shorten it.
func TestServeropsTimeoutRefresh(t *testing.T) {
	n := soBackend(t)

	// Startup: a list batch that expires soon, and an IP banned by both a list and CAPI.
	soApply(t, n, []*models.Decision{
		soDec("10.1.0.1", "Ip", "lists", "firehol_voipbl", "20s"),
		soDec("10.1.0.2", "Ip", "lists", "firehol_voipbl", "1h"),
		soDec("10.1.0.3", "Ip", "lists", "firehol_voipbl", "2h"),
	}, nil)

	if e := soSet(t, soVoip)["10.1.0.1"]; e.timeout != 20*time.Second {
		t.Fatalf("10.1.0.1 starts with timeout %s, want 20s", e.timeout)
	}

	// Same origin, the next list refresh: the element's timeout must grow to 24h.
	soApply(t, n, []*models.Decision{soDec("10.1.0.1", "Ip", "lists", "firehol_voipbl", "24h0m0s")}, nil)

	if e := soSet(t, soVoip)["10.1.0.1"]; e.timeout != 24*time.Hour || e.expires < 23*time.Hour {
		t.Fatalf("10.1.0.1 after the 24h refresh: timeout %s expires %s, want 24h", e.timeout, e.expires)
	}

	// Cross origin, longer: a 720h local ban for an IP a list holds for 1h lands in the local set.
	soApply(t, n, []*models.Decision{soDec("10.1.0.2", "Ip", "crowdsec", "crowdsecurity/ssh-bf", "720h")}, nil)

	if e, ok := soSet(t, soLocal)["10.1.0.2"]; !ok || e.timeout != 720*time.Hour {
		t.Fatalf("10.1.0.2 in the local set: present %t timeout %s, want 720h", ok, e.timeout)
	}

	if e := soSet(t, soVoip)["10.1.0.2"]; e.timeout != time.Hour {
		t.Fatalf("10.1.0.2 list element changed: timeout %s, want 1h", e.timeout)
	}

	// Cross origin, shorter: a 10m CAPI decision for an IP held for 2h writes nothing.
	soApply(t, n, []*models.Decision{soDec("10.1.0.3", "Ip", "CAPI", "http:scan", "10m")}, nil)

	if _, ok := soSet(t, soCAPI)["10.1.0.3"]; ok {
		t.Fatal("10.1.0.3: a shorter CAPI decision was added next to a longer list element")
	}

	// Same origin, shorter (the second, older batch of a list refresh pair): no change.
	soApply(t, n, []*models.Decision{soDec("10.1.0.1", "Ip", "lists", "firehol_voipbl", "22h")}, nil)

	if e := soSet(t, soVoip)["10.1.0.1"]; e.timeout != 24*time.Hour {
		t.Fatalf("10.1.0.1 after a shorter decision: timeout %s, want 24h unchanged", e.timeout)
	}
}

// TestServeropsPermanentUntouched: an element without a timeout is never rewritten.
func TestServeropsPermanentUntouched(t *testing.T) {
	n := soBackend(t)

	soApply(t, n, []*models.Decision{soDec("10.4.0.1", "Ip", "crowdsec", "manual", "0s")}, nil)

	if e, ok := soSet(t, soLocal)["10.4.0.1"]; !ok || e.timeout != 0 {
		t.Fatalf("10.4.0.1 should start permanent: present %t timeout %s", ok, e.timeout)
	}

	soApply(t, n, []*models.Decision{
		soDec("10.4.0.1", "Ip", "crowdsec", "manual", "24h"),
		soDec("10.4.0.1", "Ip", "lists", "firehol_voipbl", "48h"),
	}, nil)

	if e := soSet(t, soLocal)["10.4.0.1"]; e.timeout != 0 {
		t.Fatalf("permanent 10.4.0.1 was given a timeout of %s", e.timeout)
	}

	if _, ok := soSet(t, soVoip)["10.4.0.1"]; ok {
		t.Fatal("permanent 10.4.0.1 was copied into a list set")
	}
}
