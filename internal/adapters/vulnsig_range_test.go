package adapters

import (
	"context"
	"sort"
	"strings"
	"testing"

	"github.com/nizartuanku/auditlight/internal/finding"
)

// A CVE may only be named for a release that the advisory lists as affected.
// Ranges checked against NVD on 1 January 2027.
func TestVulnSigNamesOnlyCVEsThatAffectTheVersion(t *testing.T) {
	cases := []struct {
		header string
		cves   string
		max    finding.Severity
	}{
		{"Apache/2.4.7 (Ubuntu)", "CVE-2021-44790", finding.SeverityMedium},
		{"Apache/2.4.37 (Red Hat Enterprise Linux)", "CVE-2021-44790", finding.SeverityMedium},
		{"Apache/2.4.49 (Unix)", "CVE-2021-41773 CVE-2021-42013 CVE-2021-44790", finding.SeverityHigh},
		{"Apache/2.4.50 (Unix)", "CVE-2021-42013 CVE-2021-44790", finding.SeverityHigh},
		{"Apache/2.4.51 (Debian)", "CVE-2021-44790", finding.SeverityMedium},
		{"Apache/2.4.58 (Ubuntu)", "", finding.SeverityInfo},
		{"PHP/7.4.33", "", finding.SeverityHigh},
		{"PHP/8.0.30", "", finding.SeverityHigh},
		{"PHP/8.1.2-1ubuntu2.14", "CVE-2024-4577", finding.SeverityMedium},
		{"PHP/8.1.29", "", finding.SeverityInfo},
		{"PHP/8.2.19", "CVE-2024-4577", finding.SeverityMedium},
		{"PHP/8.3.6", "CVE-2024-4577", finding.SeverityMedium},
		{"PHP/8.3.8", "", finding.SeverityInfo},
		{"ProFTPD 1.3.4", "", finding.SeverityInfo},
		{"ProFTPD 1.3.5", "CVE-2015-3306", finding.SeverityHigh},
	}
	for _, c := range cases {
		tgt := NewTarget("192.0.2.10")
		b := finding.New(tgt.Raw, 80, finding.CategoryNetwork, finding.SeverityInfo,
			finding.ConfidenceConfirmed, "http:80", "t", "d", "httpprobe")
		b.AddEvidence("header", "Server", c.header)
		res, err := (&VulnSig{}).Run(context.Background(), tgt, DefaultPolicy(), []*finding.Finding{b})
		if err != nil {
			t.Fatal(err)
		}
		var cves []string
		worst := finding.SeverityInfo
		for _, f := range res.Findings {
			cves = append(cves, f.CVE...)
			if f.Severity.Rank() > worst.Rank() {
				worst = f.Severity
			}
		}
		sort.Strings(cves)
		if got := strings.Join(cves, " "); got != c.cves {
			t.Errorf("%s: CVEs %q, want %q", c.header, got, c.cves)
		}
		if worst != c.max {
			t.Errorf("%s: severity %v, want %v", c.header, worst, c.max)
		}
	}
}
