package adapters

import (
	"context"
	"strings"
	"testing"

	"github.com/nizartuanku/auditlight/internal/finding"
)

// Every SSH server opens with "SSH-2.0-<software>" (RFC 4253 section 4.2). The
// 2.0 is the protocol version. Reading it as an OpenSSH release reports two 2016
// CVEs against every SSH server there is.
func TestVulnSigIgnoresSSHProtocolVersion(t *testing.T) {
	cases := []struct {
		banner string
		want   []string // observed product/version titles, in any order
	}{
		{"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20", []string{"OpenSSH 9.6 observed"}},
		{"SSH-2.0-OpenSSH_7.2p2 Ubuntu-4ubuntu2.8", []string{"OpenSSH 7.2 is affected by known issues"}},
		{"SSH-2.0-dropbear_2022.83", nil},
		{"SSH-2.0-Cisco-1.25", nil},
		{"SSH-1.99-Cisco-1.25", nil},
		{"SSH-2.0-Go", nil},
	}
	for _, c := range cases {
		tgt := NewTarget("192.0.2.10")
		b := finding.New(tgt.Raw, 22, finding.CategoryNetwork, finding.SeverityInfo,
			finding.ConfidenceConfirmed, "banner:22", "SSH on port 22 identifies itself", "d", "banner")
		b.AddEvidence("banner", "192.0.2.10:22", c.banner)
		res, err := (&VulnSig{}).Run(context.Background(), tgt, DefaultPolicy(), []*finding.Finding{b})
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, f := range res.Findings {
			got = append(got, f.Title)
		}
		if strings.Join(got, "; ") != strings.Join(c.want, "; ") {
			t.Errorf("%q: got %q, want %q", c.banner, got, c.want)
		}
	}
}
