package gitmirror

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"gitslice.io/gitslice/internal/outbound"
)

// Origins is an exact scheme, hostname and effective port allowlist for mirrors.
type Origins map[string]struct{}

// ParseOrigins accepts HTTP(S) origins and bare host[:port] entries (HTTPS).
func ParseOrigins(entries []string) (Origins, error) {
	origins := make(Origins, len(entries))
	for i, entry := range entries {
		if !strings.Contains(entry, "://") {
			entry = "https://" + entry
		}
		u, err := url.Parse(entry)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" ||
			u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery ||
			strings.ContainsAny(entry, "#*") || strings.HasSuffix(u.Host, ":") {
			return nil, fmt.Errorf("invalid mirror origin at position %d: expected an HTTP(S) origin or host[:port]", i+1)
		}
		if port := u.Port(); port != "" {
			n, err := strconv.ParseUint(port, 10, 16)
			if err != nil || n == 0 {
				return nil, fmt.Errorf("invalid mirror port at position %d", i+1)
			}
		}
		origins[originKey(u)] = struct{}{}
	}
	return origins, nil
}

func originKey(u *url.URL) string {
	port := u.Port()
	if port == "" {
		port = map[string]string{"https": "443", "http": "80"}[u.Scheme]
	}
	return u.Scheme + "://" + net.JoinHostPort(strings.ToLower(u.Hostname()), port)
}

// policyForURL adds an explicitly matched origin only to this URL's policy.
// The outbound policy still rejects metadata and other blocked addresses.
func (origins Origins) policyForURL(policy outbound.Policy, u *url.URL) outbound.Policy {
	if u == nil || u.User != nil || u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return policy
	}
	if _, ok := origins[originKey(u)]; ok {
		policy.Allowlist = append(append([]string(nil), policy.Allowlist...), u.Hostname())
		if u.Scheme == "http" {
			policy.AllowInsecureHTTP = true
		}
	}
	return policy
}
