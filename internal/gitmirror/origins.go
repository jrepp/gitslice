package gitmirror

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// Origins identifies private Git remotes by scheme, hostname and effective port.
// A bare authority opts into HTTPS. HTTP requires an explicit origin of its own.
type Origins map[string]struct{}

func ParseOrigins(entries []string) (Origins, error) {
	origins := make(Origins, len(entries))
	for i, entry := range entries {
		if !strings.Contains(entry, "://") {
			entry = "https://" + entry
		}
		u, err := url.Parse(entry)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" ||
			u.User != nil || u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.ForceQuery ||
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
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	return u.Scheme + "://" + net.JoinHostPort(strings.ToLower(u.Hostname()), port)
}

func (origins Origins) permits(u *url.URL) bool {
	if u == nil || u.User != nil || u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return false
	}
	_, ok := origins[originKey(u)]
	return ok
}
