package vulnhub

import (
	"net/url"
	"strings"

	"github.com/Autumn-27/artex/selfupdate"
)

// ParseProxy validates an explicit VulnHub egress proxy. It reuses the
// selfupdate proxy parser (http/https/socks5/socks5h, optional credentials,
// no path/query/fragment, port 1–65535) so every ARTEX outbound channel
// shares one proxy grammar. Empty input returns (nil, nil) = direct.
func ParseProxy(raw string) (*url.URL, error) {
	return selfupdate.ParseProxy(raw)
}

// MaskProxy returns a display-safe proxy string: scheme://host:port with any
// credentials stripped. Invalid or empty input returns "" (direct).
func MaskProxy(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return ""
	}
	u, err := ParseProxy(raw)
	if err != nil || u == nil {
		return ""
	}
	return maskProxyURL(u)
}

func maskProxyURL(u *url.URL) string {
	if u == nil {
		return ""
	}
	cp := *u
	cp.User = nil
	return cp.String()
}
