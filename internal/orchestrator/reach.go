package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/nizartuanku/auditlight/internal/adapters"
)

// needsHost names the checks that have to connect to the target. The others
// (subdomain, dnsemail) ask DNS about the name itself, which is meaningful for
// a domain without an address, or read this machine (secrets, lynis).
var needsHost = map[string]bool{
	"portscan": true, "banner": true, "httpprobe": true, "headers": true,
	"tlsaudit": true, "vulnsig": true,
	"nuclei": true, "testssl": true, "nmap": true,
}

// unresolved returns, for every target whose name has no address, the reason in
// words. A check that cannot connect must not run and come back "ok, 0
// findings": that reads as a clean result for a host nobody looked at.
func unresolved(ctx context.Context, targets []string) map[string]string {
	out := map[string]string{}
	for _, raw := range targets {
		host := adapters.NewTarget(raw).Host
		if host == "" || net.ParseIP(host) != nil {
			continue
		}
		lctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		_, err := net.DefaultResolver.LookupHost(lctx, host)
		cancel()
		if err == nil {
			continue
		}
		var dns *net.DNSError
		if errors.As(err, &dns) && dns.IsNotFound {
			out[raw] = fmt.Sprintf("the name %s has no address in DNS as seen from this host", host)
		} else {
			out[raw] = fmt.Sprintf("the name %s could not be looked up from this host: %v", host, err)
		}
	}
	return out
}
