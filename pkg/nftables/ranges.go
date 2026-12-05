//go:build linux

package nftables

import (
	"net/netip"
	"strings"
	"sync"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/crowdsecurity/crowdsec/pkg/models"
)

// skippedRangeDecisions counts Range (CIDR) decisions the nftables backend does not enforce.
// The backend's sets hold single addresses (no interval flag), so a range used to be cut down to
// its network address: a /16 ban blocked one address and the other 65535 stayed open while the
// decision looked enforced (cs-firewall-bouncer#396, #412). Ranges are now skipped openly and
// counted so a coverage check can account for them.
var skippedRangeDecisions = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "fw_bouncer_serverops_skipped_range_decisions_total",
	Help: "Range (CIDR) decisions the nftables backend did not enforce because its sets hold single addresses.",
}, []string{"origin", "ip_type"})

var registerRangeMetric sync.Once

func registerRangeMetrics() {
	registerRangeMetric.Do(func() { prometheus.MustRegister(skippedRangeDecisions) })
}

// singleAddress returns the one address a decision covers, or false when it covers a range.
// A full-length prefix (/32, /128) is a single address.
func singleAddress(d *models.Decision) (string, string, bool) {
	value := *d.Value
	if !strings.Contains(value, "/") {
		return value, "", true
	}

	prefix, err := netip.ParsePrefix(value)
	if err != nil {
		return "", "invalid", false
	}

	ipType := "ipv4"
	if prefix.Addr().Is6() && !prefix.Addr().Is4In6() {
		ipType = "ipv6"
	}

	if prefix.IsSingleIP() {
		return prefix.Addr().Unmap().String(), ipType, true
	}

	return "", ipType, false
}
