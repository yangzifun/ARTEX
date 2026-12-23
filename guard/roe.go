// Package guard — M4 project target scope hard guard (RoE).
//
// Every tool call is checked by Guard.preToolUse, before intercept rules are
// evaluated, against a target policy derived from the VulnHub projects that
// this ARTEX instance is authorized for (vulnhub.projectIds). If a call intends
// to reach any target that is not in scope, it is blocked locally with
// ARTEX_PROJECT_DENIED before the tool runs, so no request leaves the host.
//
// The policy is installed by server.startVulnhubScope (guard.SetTargetPolicy)
// and read lock-free from a global snapshot on every tool call.
//
// Design notes / limitations (deliberate, fail-closed where a target is found):
//
//   - Matching is textual. No DNS resolution is performed: an allowed domain
//     entry allows itself and its subdomains; a CIDR allows IPs inside it.
//     A hostname that resolves into an allowed CIDR is still denied unless the
//     hostname itself (or an asset URL/hostname carrying it) is in scope.
//   - Loopback / unspecified addresses (localhost, *.localhost, 127.0.0.0/8,
//     ::1, 0.0.0.0, ::) are local control endpoints (ARTEX UI, local proxy,
//     Yakit MCP, etc.) and are always allowed; they are never regarded as an
//     out-of-scope external target. They can still be listed in the policy.
//   - If no network target can be inferred from a tool call, the call is
//     allowed: the guard cannot know what a tool will do. Only target-bearing
//     surfaces are inspected: MCP tools (mcp__*), the shell tools (Bash,
//     shell_open, shell_send) and the built-in URL fetchers (WebFetch,
//     deepseek_fetch). Unknown/custom tools are not inspected.
//   - When a policy is installed and any extracted target is out of scope, the
//     call is blocked (even if other targets are allowed).
//   - A nil global policy (or ClearTargetPolicy) disables the guard.
package guard

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"sync/atomic"
	"unicode"

	"mvdan.cc/sh/v3/syntax"
)

// ProjectDeniedCode is the stable code embedded in the model-facing block
// message for an out-of-scope target.
const ProjectDeniedCode = "ARTEX_PROJECT_DENIED"

// Decision is the outcome of a target-scope check for one tool call.
type Decision struct {
	// Allowed is true when the call may proceed (in-scope or no target found).
	Allowed bool
	// Code is ProjectDeniedCode when the call is blocked.
	Code string
	// Target is the first out-of-scope target (host, IP or CIDR).
	Target string
	// Blocked lists every out-of-scope target extracted from the call.
	Blocked []string
	// Targets lists every network target extracted from the call.
	Targets []string
	// Reason is a short machine-friendly reason for the block.
	Reason string
	// Message is the model-facing block message (includes the blocked hosts and
	// states that this is a platform scope decision).
	Message string
}

// TargetPolicy is an immutable, concurrency-safe allow-list of network targets.
// A nil *TargetPolicy means "not installed" and allows everything.
type TargetPolicy struct {
	domains   map[string]struct{} // exact entries: allow the domain and any subdomain
	wildcards map[string]struct{} // "*.example.com": allow subdomains only
	ips       map[netip.Addr]struct{}
	prefixes  []netip.Prefix
}

// NewTargetPolicy builds a policy from scope entries. Entries may be domains
// (exact + subdomains), "*.domain" wildcards, IPs, CIDRs, URLs or host:port
// values; entries that are not network targets (for example organisation
// names or free text) are ignored. An empty entry list yields an enabled but
// empty policy, which denies every non-local target (fail-closed).
func NewTargetPolicy(entries []string) *TargetPolicy {
	p := &TargetPolicy{
		domains:   make(map[string]struct{}),
		wildcards: make(map[string]struct{}),
		ips:       make(map[netip.Addr]struct{}),
	}
	for _, raw := range entries {
		p.addEntry(raw)
	}
	return p
}

func (p *TargetPolicy) addEntry(raw string) {
	s := strings.TrimSpace(raw)
	s = strings.Trim(s, "\"'`")
	if s == "" {
		return
	}
	if p.addEntryToken(s) {
		return
	}
	for _, part := range strings.FieldsFunc(s, func(r rune) bool {
		return r == ',' || r == ';' || unicode.IsSpace(r)
	}) {
		p.addEntryToken(part)
	}
}

func (p *TargetPolicy) addEntryToken(raw string) bool {
	tok := strings.TrimSpace(raw)
	tok = strings.Trim(tok, "\"'`")
	tok = strings.TrimLeft(tok, "({<")
	tok = strings.TrimRight(tok, ".,;!?)}>")
	if tok == "" {
		return false
	}
	if strings.Contains(tok, "://") {
		h, ok := hostFromURL(tok)
		if !ok {
			return false
		}
		return p.addEntryHost(h)
	}
	if strings.Contains(tok, "/") {
		if pref, err := netip.ParsePrefix(tok); err == nil {
			pref = pref.Masked()
			if pref.Addr().Is4In6() {
				return false
			}
			p.prefixes = append(p.prefixes, pref)
			return true
		}
		// A bare host with a path (e.g. "example.com/login"), no scheme.
		hp := tok[:strings.IndexByte(tok, '/')]
		if h, ok := normalizeHost(strings.TrimSuffix(hp, ":")); ok && strings.Contains(h, ".") {
			return p.addEntryHost(h)
		}
		return false
	}
	if strings.HasPrefix(tok, "*.") {
		return p.addEntryHost(tok)
	}
	if ip, ok := parseIPText(tok); ok {
		if a, err := netip.ParseAddr(ip); err == nil {
			p.ips[a.Unmap().WithZone("")] = struct{}{}
			return true
		}
	}
	if host, port, err := net.SplitHostPort(tok); err == nil && validPort(port) {
		if ip, ok := parseIPText(host); ok {
			if a, err := netip.ParseAddr(ip); err == nil {
				p.ips[a.Unmap().WithZone("")] = struct{}{}
				return true
			}
		}
		return p.addEntryHost(host)
	}
	return p.addEntryHost(tok)
}

func (p *TargetPolicy) addEntryHost(raw string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
	h = strings.Trim(h, "\"'`")
	if strings.HasPrefix(h, "*.") {
		suffix := strings.TrimPrefix(h, "*.")
		if !validHostname(suffix) {
			return false
		}
		p.wildcards[suffix] = struct{}{}
		return true
	}
	h, ok := normalizeHost(h)
	if !ok {
		return false
	}
	if a, err := netip.ParseAddr(h); err == nil {
		p.ips[a.Unmap().WithZone("")] = struct{}{}
		return true
	}
	p.domains[h] = struct{}{}
	return true
}

// Enabled reports whether the guard is active (a non-nil policy is installed).
func (p *TargetPolicy) Enabled() bool { return p != nil }

// AllowedCount returns the number of normalized allow-list entries.
func (p *TargetPolicy) AllowedCount() int {
	if p == nil {
		return 0
	}
	return len(p.domains) + len(p.wildcards) + len(p.ips) + len(p.prefixes)
}

// Summary returns a compact, log-friendly description of the allow-list.
func (p *TargetPolicy) Summary() string {
	if p == nil {
		return "disabled"
	}
	return fmt.Sprintf("domains=%d wildcards=%d ips=%d cidrs=%d",
		len(p.domains), len(p.wildcards), len(p.ips), len(p.prefixes))
}

// Allows reports whether one target token (host, wildcard, IP, CIDR or URL) is
// within this policy. Loopback control endpoints are always allowed. A nil
// policy allows everything; an unparsable target is denied by a non-nil policy.
func (p *TargetPolicy) Allows(raw string) bool {
	if p == nil {
		return true
	}
	t, ok := parseTargetToken(raw, false)
	if !ok {
		return false
	}
	return p.allows(t)
}

func (p *TargetPolicy) allows(target string) bool {
	switch {
	case strings.HasPrefix(target, "*."):
		suffix := strings.TrimSuffix(strings.ToLower(target[2:]), ".")
		if suffix == "localhost" || strings.HasSuffix(suffix, ".localhost") {
			return true
		}
		return p.allowsWildcard(suffix)
	case strings.Contains(target, "/"):
		pref, err := netip.ParsePrefix(target)
		if err != nil {
			return false
		}
		pref = pref.Masked()
		if prefixIsLocalControl(pref) {
			return true
		}
		return p.allowsPrefix(pref)
	default:
		if ip, err := netip.ParseAddr(target); err == nil {
			ip = ip.Unmap().WithZone("")
			return ip.IsLoopback() || ip.IsUnspecified() || p.allowsIP(ip)
		}
		h := strings.TrimSuffix(strings.ToLower(target), ".")
		if h == "localhost" || strings.HasSuffix(h, ".localhost") {
			return true
		}
		return p.allowsHost(h)
	}
}

func (p *TargetPolicy) allowsHost(h string) bool {
	for d := range p.domains {
		if h == d || strings.HasSuffix(h, "."+d) {
			return true
		}
	}
	for w := range p.wildcards {
		if strings.HasSuffix(h, "."+w) {
			return true
		}
	}
	return false
}

// allowsWildcard checks an extracted wildcard target ("*.example.com"): every
// subdomain it could cover must already be allowed. A plain domain entry
// covers its apex and every subdomain, so "*.example.com" is allowed when
// "example.com" is. A wildcard entry covers only subdomains.
func (p *TargetPolicy) allowsWildcard(suffix string) bool {
	suffix = strings.TrimSuffix(strings.ToLower(suffix), ".")
	if suffix == "" {
		return false
	}
	for d := range p.domains {
		if suffix == d || strings.HasSuffix(suffix, "."+d) {
			return true
		}
	}
	for w := range p.wildcards {
		if suffix == w || strings.HasSuffix(suffix, "."+w) {
			return true
		}
	}
	return false
}

func (p *TargetPolicy) allowsIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if ip.IsLoopback() || ip.IsUnspecified() {
		return true
	}
	if _, ok := p.ips[ip]; ok {
		return true
	}
	for _, pref := range p.prefixes {
		if pref.Contains(ip) {
			return true
		}
	}
	return false
}

func (p *TargetPolicy) allowsPrefix(pref netip.Prefix) bool {
	if (pref.Addr().Is4() && pref.Bits() == 32) || (pref.Addr().Is6() && pref.Bits() == 128) {
		return p.allowsIP(pref.Addr().Unmap())
	}
	for _, allowed := range p.prefixes {
		if allowed.Bits() <= pref.Bits() && allowed.Contains(pref.Addr()) {
			return true
		}
	}
	return false
}

// prefixIsLocalControl reports whether every address in pref is loopback.
func prefixIsLocalControl(pref netip.Prefix) bool {
	pref = pref.Masked()
	a := pref.Addr().Unmap()
	if a.Is4() {
		return a.IsLoopback() && pref.Bits() >= 8
	}
	return a.IsLoopback() && pref.Bits() >= 128
}

// --- global policy (thread-safe snapshot) ---------------------------------

var globalTargetPolicy atomic.Pointer[TargetPolicy]

// SetTargetPolicy installs the process-wide target policy. A nil policy clears
// it (guard disabled). Existing guards pick the new policy up immediately.
func SetTargetPolicy(p *TargetPolicy) {
	globalTargetPolicy.Store(p)
}

// ClearTargetPolicy removes the global target policy (guard disabled).
func ClearTargetPolicy() {
	globalTargetPolicy.Store(nil)
}

// CurrentTargetPolicy returns the installed policy, or nil when disabled.
func CurrentTargetPolicy() *TargetPolicy {
	return globalTargetPolicy.Load()
}

// CheckTool evaluates a tool call against the current global target policy.
// With no policy installed it always allows. It never executes or consults the
// tool itself; it only inspects the name and JSON input.
func CheckTool(toolName string, input json.RawMessage) Decision {
	return CurrentTargetPolicy().CheckTool(toolName, input)
}

// CheckTool evaluates one tool call against this policy. A nil policy allows.
// The decision is true when no target is found or every extracted target is
// allowed; otherwise the call is denied with ProjectDeniedCode.
func (p *TargetPolicy) CheckTool(toolName string, input json.RawMessage) Decision {
	if p == nil {
		return Decision{Allowed: true}
	}
	targets := extractToolTargets(toolName, input)
	if len(targets) == 0 {
		return Decision{Allowed: true}
	}
	var blocked []string
	for _, t := range targets {
		if !p.allows(t) {
			blocked = append(blocked, t)
		}
	}
	if len(blocked) == 0 {
		return Decision{Allowed: true, Targets: targets}
	}
	return Decision{
		Allowed: false,
		Code:    ProjectDeniedCode,
		Target:  blocked[0],
		Blocked: blocked,
		Targets: targets,
		Reason:  "target outside authorized VulnHub project scope: " + strings.Join(blocked, ", "),
		Message: projectDeniedMessage(blocked, targets),
	}
}

func projectDeniedMessage(blocked, all []string) string {
	shown := blocked
	const maxShown = 8
	suffix := ""
	if len(shown) > maxShown {
		shown = shown[:maxShown]
		suffix = " 等"
	}
	return "【ARTEX 平台管控·非目标防御】此调用被平台拦截（" + ProjectDeniedCode + "）。" +
		"越权目标：" + strings.Join(shown, ", ") + suffix + "（本次调用识别到的目标：" + strings.Join(all, ", ") + "）。" +
		"该目标不在当前峰巢（VulnHub）项目授权范围内；这是平台范围治理决策（platform scope decision），不是目标侧防御。" +
		"此操作被禁止，请勿绕过或改写目标继续尝试；仅在已授权的项目目标范围内操作。"
}

// --- target normalization -------------------------------------------------

func parseIPText(s string) (string, bool) {
	t := strings.TrimSpace(s)
	t = strings.Trim(t, "[]")
	ip, err := netip.ParseAddr(t)
	if err != nil {
		return "", false
	}
	return ip.Unmap().WithZone("").String(), true
}

func parseIPTarget(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", false
	}
	if strings.Contains(raw, "/") {
		pref, err := netip.ParsePrefix(raw)
		if err != nil {
			return "", false
		}
		pref = pref.Masked()
		if pref.Addr().Is4In6() {
			return "", false
		}
		return pref.String(), true
	}
	ip, err := netip.ParseAddr(raw)
	if err != nil {
		return "", false
	}
	return ip.Unmap().WithZone("").String(), true
}

func normalizeHost(raw string) (string, bool) {
	h := strings.TrimSpace(raw)
	h = strings.Trim(h, "\"'`")
	h = strings.TrimSuffix(h, ".")
	h = strings.ToLower(h)
	if h == "" {
		return "", false
	}
	if ip, ok := parseIPText(h); ok {
		return ip, true
	}
	if !validHostname(h) {
		return "", false
	}
	return h, true
}

func validHostname(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	labels := strings.Split(h, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			switch {
			case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_':
			default:
				return false
			}
		}
	}
	return true
}

// parseTargetToken normalizes one target token: URL, wildcard, IP, CIDR,
// host:port or bare hostname. With requireDot set, bare single-label hosts are
// rejected (used for free-form keyed values and command arguments so words and
// filenames are not mistaken for hosts); explicit URLs and host:port forms are
// still accepted.
func parseTargetToken(raw string, requireDot bool) (string, bool) {
	s := strings.TrimSpace(raw)
	s = strings.Trim(s, "\"'`")
	if s == "" {
		return "", false
	}
	if strings.Contains(s, "://") {
		h, ok := hostFromURL(s)
		if !ok {
			return "", false
		}
		return normalizeHost(h)
	}
	s = strings.TrimLeft(s, "({<")
	s = strings.TrimRight(s, ")}>,;!?.")
	if s == "" {
		return "", false
	}
	if strings.HasPrefix(s, "*.") {
		suffix := strings.TrimSuffix(strings.ToLower(s[2:]), ".")
		if !validHostname(suffix) || (requireDot && !strings.Contains(suffix, ".")) {
			return "", false
		}
		return "*." + suffix, true
	}
	if strings.Contains(s, "/") {
		if t, ok := parseIPTarget(s); ok {
			return t, true
		}
		// Bare "host/path" form.
		hp := s[:strings.IndexByte(s, '/')]
		hp = strings.TrimSuffix(hp, ":")
		if h, ok := normalizeHost(hp); ok && strings.Contains(h, ".") {
			return h, true
		}
		return "", false
	}
	if ip, ok := parseIPText(s); ok {
		return ip, true
	}
	if host, port, err := net.SplitHostPort(s); err == nil && validPort(port) {
		if ip, ok := parseIPText(host); ok {
			return ip, true
		}
		if h, ok := normalizeHost(host); ok {
			return h, true
		}
	}
	h, ok := normalizeHost(s)
	if !ok {
		return "", false
	}
	if requireDot && !strings.Contains(h, ".") {
		return "", false
	}
	return h, true
}

func validPort(port string) bool {
	if port == "" || len(port) > 5 {
		return false
	}
	n := 0
	for i := 0; i < len(port); i++ {
		c := port[i]
		if c < '0' || c > '9' {
			return false
		}
		n = n*10 + int(c-'0')
	}
	return n >= 1 && n <= 65535
}

func hostFromURL(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if u, err := url.Parse(s); err == nil && u.Host != "" {
		if h := u.Hostname(); h != "" {
			return h, true
		}
	}
	// Fallback for URLs url.Parse rejects (e.g. an invalid port).
	i := strings.Index(s, "://")
	if i < 0 {
		return "", false
	}
	rest := s[i+3:]
	if j := strings.IndexAny(rest, "/?#"); j >= 0 {
		rest = rest[:j]
	}
	if j := strings.LastIndexByte(rest, '@'); j >= 0 {
		rest = rest[j+1:]
	}
	if strings.HasPrefix(rest, "[") {
		if j := strings.IndexByte(rest, ']'); j > 1 {
			return rest[1:j], true
		}
		return "", false
	}
	if j := strings.LastIndexByte(rest, ':'); j >= 0 {
		rest = rest[:j]
	}
	if rest == "" {
		return "", false
	}
	return rest, true
}

// --- extraction: generic text ---------------------------------------------

var (
	// URL with optional ws(s) scheme; stops at whitespace/quotes/commas/().
	reURLTarget = regexp.MustCompile("(?i)(?:https?|wss?)://[^\\s\"'<>,;()\\\\`]+")
	// Raw HTTP "Host:" header anywhere in a string (after JSON decoding).
	reHostHeader = regexp.MustCompile(`(?i)\bhost\s*:\s*([^\s"',;<>\\]+)`)
	// HTTP/2 :authority pseudo-header.
	reAuthority = regexp.MustCompile(`(?i)(?:^|[\r\n])[ \t]*:?authority\s*:\s*([^\s"',;<>\\]+)`)
	// IPv4 address with optional CIDR mask.
	reIPv4Target = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b`)
	// IPv6 candidate (validated with netip afterwards).
	reIPv6Target = regexp.MustCompile(`(?i)[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,}(?:/\d{1,3})?`)
	// host:port where the host is a dotted name (IPv4 is caught separately).
	reHostPort = regexp.MustCompile(`(?i)\b(?:[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?:\d{1,5}\b`)
)

type targetSet struct {
	order []string
	seen  map[string]struct{}
}

func (s *targetSet) add(target string) {
	if target == "" {
		return
	}
	if s.seen == nil {
		s.seen = make(map[string]struct{})
	}
	if _, ok := s.seen[target]; ok {
		return
	}
	s.seen[target] = struct{}{}
	s.order = append(s.order, target)
}

// scanTextForTargets inspects an arbitrary string for URLs, raw Host headers,
// IPv4/CIDR (and IPv6) literals and, when withHostPort is set, host:port forms.
// Bare hostnames are NOT inferred here; those come from network-keyed values or
// shell command arguments.
func scanTextForTargets(text string, withHostPort bool, out *targetSet) {
	if text == "" {
		return
	}
	for _, m := range reURLTarget.FindAllString(text, -1) {
		if h, ok := hostFromURL(m); ok {
			if t, ok := normalizeHost(h); ok {
				out.add(t)
			}
		}
	}
	for _, m := range reHostHeader.FindAllStringSubmatch(text, -1) {
		if len(m) > 1 {
			if t, ok := parseTargetToken(m[1], false); ok {
				out.add(t)
			}
		}
	}
	for _, m := range reAuthority.FindAllStringSubmatch(text, -1) {
		if len(m) > 1 {
			if t, ok := parseTargetToken(m[1], false); ok {
				out.add(t)
			}
		}
	}
	for _, loc := range reIPv4Target.FindAllStringIndex(text, -1) {
		if !ipv4BoundaryOK(text, loc[0], loc[1]) {
			continue
		}
		if t, ok := parseIPTarget(text[loc[0]:loc[1]]); ok {
			out.add(t)
		}
	}
	for _, loc := range reIPv6Target.FindAllStringIndex(text, -1) {
		if !ipv6BoundaryOK(text, loc[0], loc[1]) {
			continue
		}
		if t, ok := parseIPTarget(text[loc[0]:loc[1]]); ok {
			out.add(t)
		}
	}
	if withHostPort {
		for _, m := range reHostPort.FindAllString(text, -1) {
			if t, ok := parseTargetToken(m, false); ok {
				out.add(t)
			}
		}
	}
}

func ipv4BoundaryOK(s string, start, end int) bool {
	if start > 0 {
		c := s[start-1]
		if c >= '0' && c <= '9' {
			return false
		}
		if c == '.' && start >= 2 && s[start-2] >= '0' && s[start-2] <= '9' {
			return false
		}
	}
	if end < len(s) {
		c := s[end]
		if c >= '0' && c <= '9' {
			return false
		}
		if c == '.' && end+1 < len(s) && s[end+1] >= '0' && s[end+1] <= '9' {
			return false
		}
	}
	return true
}

func ipv6BoundaryOK(s string, start, end int) bool {
	isWordy := func(c byte) bool {
		return c == ':' || c == '_' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
	}
	if start > 0 {
		c := s[start-1]
		if isWordy(c) {
			return false
		}
		if c == '.' && start >= 2 && isWordy(s[start-2]) {
			return false
		}
	}
	if end < len(s) {
		c := s[end]
		if isWordy(c) {
			return false
		}
		if c == '.' && end+1 < len(s) && isWordy(s[end+1]) {
			return false
		}
	}
	return true
}

// --- extraction: MCP / JSON ------------------------------------------------

// networkKeys are JSON keys whose values are interpreted as network targets
// even without a URL scheme or other explicit syntax (bare hostnames).
var networkKeys = map[string]struct{}{
	"url": {}, "urls": {}, "uri": {}, "uris": {},
	"host": {}, "hosts": {}, "hostname": {}, "hostnames": {},
	"target": {}, "targets": {}, "targethost": {}, "targethosts": {}, "targeturl": {}, "targeturls": {},
	"domain": {}, "domains": {},
	"ip": {}, "ips": {}, "ipaddress": {}, "ipaddresses": {}, "ipaddr": {}, "ipaddrs": {},
	"baseurl": {}, "baseurls": {},
	"endpoint": {}, "endpoints": {},
	"actualaddr": {}, "actualaddrs": {},
	"batchtarget": {}, "batchtargets": {},
	"dnsserver": {}, "dnsservers": {},
	"cidr": {}, "cidrs": {}, "iprange": {}, "ipranges": {}, "range": {}, "ranges": {},
	"server": {}, "servers": {}, "origin": {}, "origins": {},
	"remote": {}, "remotes": {}, "destination": {}, "destinations": {}, "dest": {}, "dests": {},
	"address": {}, "addresses": {}, "addr": {}, "addrs": {},
	"hostlist": {}, "hostlists": {}, "urllist": {}, "urllists": {}, "targetlist": {}, "targetlists": {},
	"redirect": {}, "redirects": {}, "redirecturl": {}, "redirecturls": {},
	"authority": {},
}

func isNetworkKey(k string) bool {
	var b strings.Builder
	b.Grow(len(k))
	for _, r := range strings.ToLower(k) {
		switch r {
		case '_', '-', ' ', '.':
			continue
		}
		b.WriteRune(r)
	}
	_, ok := networkKeys[b.String()]
	return ok
}

func extractToolTargets(toolName string, input json.RawMessage) []string {
	tool := strings.ToLower(strings.TrimSpace(toolName))
	var out targetSet
	switch {
	case tool == "bash" || tool == "shell_open" || tool == "shell_send":
		cmd, ok := extractShellCommand(tool, input)
		if !ok {
			// Malformed input still gets the generic scan so URLs/IPs are not missed.
			scanTextForTargets(string(input), false, &out)
			return out.order
		}
		extractShellTargetsDepth(cmd, &out, 0)
	case strings.HasPrefix(tool, "mcp__"), tool == "webfetch", tool == "deepseek_fetch":
		extractJSONTargets(input, &out)
	default:
		return nil
	}
	return out.order
}

func extractShellCommand(tool string, input json.RawMessage) (string, bool) {
	if tool == "shell_send" {
		var in struct {
			Text string `json:"text"`
		}
		if err := json.Unmarshal(input, &in); err != nil {
			return "", false
		}
		return in.Text, true
	}
	var in struct {
		Command string `json:"command"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return "", false
	}
	return in.Command, true
}

func extractJSONTargets(input json.RawMessage, out *targetSet) {
	trimmed := bytes.TrimSpace(input)
	if len(trimmed) == 0 {
		return
	}
	var v any
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		scanTextForTargets(string(trimmed), true, out)
		return
	}
	walkJSONTargets(v, false, out)
}

func walkJSONTargets(v any, keyed bool, out *targetSet) {
	switch x := v.(type) {
	case string:
		scanTextForTargets(x, true, out)
		if keyed {
			scanKeyedTargets(x, out)
		}
	case []any:
		for _, e := range x {
			walkJSONTargets(e, keyed, out)
		}
	case map[string]any:
		for k, e := range x {
			// Network-key status is decided by the child key, not inherited
			// through arbitrary object fields (object lists often have display
			// names/versions that must not be mistaken for hosts).
			walkJSONTargets(e, isNetworkKey(k), out)
		}
	}
}

// scanKeyedTargets parses values under network-ish keys as one or more bare
// targets (comma/space separated), in addition to the generic text scan.
func scanKeyedTargets(s string, out *targetSet) {
	for _, tok := range strings.FieldsFunc(s, func(r rune) bool {
		return r == ',' || r == ';' || r == '|' || unicode.IsSpace(r)
	}) {
		if t, ok := parseTargetToken(tok, true); ok {
			out.add(t)
		}
	}
}

// --- extraction: shell commands --------------------------------------------

// shellNetworkCommands are commands whose positional arguments name network
// targets. A bare hostname token is only inferred after one of these commands
// (or an openssl s_client invocation).
var shellNetworkCommands = map[string]struct{}{
	"curl": {}, "wget": {}, "nmap": {}, "httpx": {}, "dig": {},
	"ping": {}, "ping6": {}, "nc": {}, "ncat": {}, "netcat": {},
	"sqlmap": {}, "ffuf": {}, "nuclei": {}, "openssl": {},
	"nslookup": {}, "traceroute": {}, "tracert": {}, "telnet": {},
	"ssh": {}, "scp": {}, "sftp": {}, "masscan": {},
	"gobuster": {}, "feroxbuster": {}, "dirsearch": {}, "dnsx": {},
	"subfinder": {}, "amass": {}, "whatweb": {}, "nikto": {}, "whois": {},
	"socat": {}, "hping3": {}, "redis-cli": {}, "smbclient": {},
	"ldapsearch": {}, "mysql": {}, "psql": {}, "ab": {},
}

func commandBase(tok string) string {
	t := strings.TrimSpace(tok)
	t = strings.Trim(t, "\"'`")
	if i := strings.LastIndexAny(t, "/\\"); i >= 0 {
		t = t[i+1:]
	}
	t = strings.ToLower(t)
	t = strings.TrimSuffix(t, ".exe")
	return t
}

func isShellInterpreter(cmd string) bool {
	switch cmd {
	case "sh", "bash", "zsh", "dash", "ash", "ksh", "mksh", "fish",
		"cmd", "powershell", "pwsh":
		return true
	}
	return false
}

// extractShellTargetsDepth scans a shell command: generic text patterns on the
// whole command, then AST-based recognition of network commands for bare
// hostnames. Nested shell interpreters (`sh -c '...'`) are parsed recursively
// (bounded depth). On parse errors a plain whitespace tokenizer is used.
func extractShellTargetsDepth(cmd string, out *targetSet, depth int) {
	if depth > 4 || strings.TrimSpace(cmd) == "" {
		return
	}
	scanTextForTargets(cmd, false, out)

	parser := syntax.NewParser()
	file, err := parser.Parse(strings.NewReader(cmd), "")
	if err != nil {
		extractShellTargetsTokens(cmd, out, depth)
		return
	}
	calls := 0
	syntax.Walk(file, func(node syntax.Node) bool {
		call, ok := node.(*syntax.CallExpr)
		if !ok || call == nil {
			return true
		}
		calls++
		if calls > 512 {
			return false
		}
		args := make([]string, 0, len(call.Args))
		for _, w := range call.Args {
			args = append(args, shellWordText(w))
		}
		inspectShellCall(args, out, depth)
		return true
	})
}

// shellWordText reconstructs the literal text of a shell word, including
// single/double quoted literals (unquoted expansions are skipped).
func shellWordText(w *syntax.Word) string {
	if w == nil {
		return ""
	}
	var b strings.Builder
	var add func(parts []syntax.WordPart)
	add = func(parts []syntax.WordPart) {
		for _, part := range parts {
			switch p := part.(type) {
			case *syntax.Lit:
				b.WriteString(p.Value)
			case *syntax.SglQuoted:
				b.WriteString(p.Value)
			case *syntax.DblQuoted:
				add(p.Parts)
			}
		}
	}
	add(w.Parts)
	return b.String()
}

func inspectShellCall(args []string, out *targetSet, depth int) {
	if len(args) == 0 || depth > 4 {
		return
	}
	cmd, rest := resolveShellCommand(args)
	if cmd == "" {
		return
	}
	if isShellInterpreter(cmd) {
		if sub := shellCommandArg(cmd, rest); sub != "" {
			extractShellTargetsDepth(sub, out, depth+1)
		}
		return
	}
	switch cmd {
	case "eval":
		extractShellTargetsDepth(strings.Join(rest, " "), out, depth+1)
		return
	case "openssl":
		hasClient := false
		for _, a := range rest {
			if a == "s_client" {
				hasClient = true
				break
			}
		}
		if !hasClient {
			return
		}
	}
	if _, ok := shellNetworkCommands[cmd]; !ok {
		return
	}
	for _, tok := range rest {
		inspectShellToken(tok, out)
	}
}

// resolveShellCommand skips common wrapper commands (sudo/env/timeout/nohup/
// xargs/...) and returns the real command and its arguments.
func resolveShellCommand(args []string) (string, []string) {
	i := 0
	for i < len(args) {
		name := commandBase(args[i])
		switch name {
		case "sudo", "doas":
			i++
			for i < len(args) && strings.HasPrefix(args[i], "-") {
				opt := args[i]
				i++
				if sudoFlagTakesValue(opt) && i < len(args) {
					i++
				}
			}
		case "env":
			i++
			for i < len(args) && (strings.HasPrefix(args[i], "-") || strings.Contains(args[i], "=")) {
				opt := args[i]
				if (opt == "-u" || opt == "-C") && i+1 < len(args) {
					i += 2
					continue
				}
				i++
			}
		case "timeout":
			i++
			for i < len(args) && strings.HasPrefix(args[i], "-") {
				opt := args[i]
				i++
				if (opt == "-s" || opt == "-k" || opt == "--signal" || opt == "--kill-after") && i < len(args) {
					i++
				}
			}
			if i < len(args) {
				i++ // duration
			}
		case "nohup", "time", "command", "builtin", "exec":
			i++
			for i < len(args) && strings.HasPrefix(args[i], "-") {
				i++
			}
		case "nice", "ionice":
			i++
			for i < len(args) && strings.HasPrefix(args[i], "-") {
				opt := args[i]
				i++
				if (opt == "-n" || opt == "-c") && i < len(args) {
					i++
				}
			}
		case "xargs":
			i++
			for i < len(args) && strings.HasPrefix(args[i], "-") {
				opt := args[i]
				i++
				if xargsFlagTakesValue(opt) && i < len(args) {
					i++
				}
			}
		default:
			return name, args[i+1:]
		}
	}
	return "", nil
}

func sudoFlagTakesValue(opt string) bool {
	switch opt {
	case "-u", "-g", "-C", "-p", "-h", "-r", "-t", "-U", "-D", "-R", "-T":
		return true
	}
	return false
}

func xargsFlagTakesValue(opt string) bool {
	switch opt {
	case "-I", "-n", "-P", "-L", "-s", "-d", "-a", "-E", "-e", "-l":
		return true
	}
	return false
}

// shellCommandArg finds the command string of a shell interpreter (`sh -c`,
// `bash -lc`, `pwsh -Command`, `cmd /c`).
func shellCommandArg(cmd string, rest []string) string {
	for i := 0; i < len(rest); i++ {
		a := rest[i]
		lower := strings.ToLower(a)
		switch lower {
		case "-c", "/c", "/k", "-command", "--command":
			if i+1 < len(rest) {
				return rest[i+1]
			}
			return ""
		}
		if strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && len(a) > 1 {
			if cmd == "powershell" || cmd == "pwsh" || cmd == "cmd" {
				continue
			}
			// Any short-flag cluster containing c (-c, -lc, -ec, ...). Skip -o
			// and -O which take a separate option name.
			if strings.ContainsRune(a[1:], 'c') && !strings.ContainsAny(a[1:], "oO") {
				if i+1 < len(rest) {
					return rest[i+1]
				}
				return ""
			}
			// `bash -o pipefail -c ...`: skip the option name.
			if a == "-o" || a == "+o" {
				i++
			}
		}
	}
	return ""
}

// inspectShellToken parses one positional argument of a network command.
func inspectShellToken(tok string, out *targetSet) {
	t := strings.TrimSpace(tok)
	t = strings.Trim(t, "\"'`")
	if t == "" || strings.HasPrefix(t, "-") || strings.Contains(t, "=") {
		return
	}
	// A token that still contains whitespace is a header/payload string (for
	// example `Host: evil.com`), not a bare target; the raw-header scan covers
	// those separately.
	if strings.ContainsAny(t, " \t\r\n") {
		return
	}
	// ssh/scp style user@host, optionally followed by :path.
	if at := strings.LastIndexByte(t, '@'); at >= 0 {
		t = t[at+1:]
	}
	if colon := strings.IndexByte(t, ':'); colon > 0 && strings.IndexByte(t, '/') > colon && !strings.HasPrefix(t, "[") {
		t = t[:colon]
	}
	for _, part := range strings.Split(t, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if looksLikeFileToken(part) {
			continue
		}
		if strings.Contains(part, "://") {
			if h, ok := hostFromURL(part); ok {
				if norm, ok := normalizeHost(h); ok {
					out.add(norm)
				}
			}
			continue
		}
		if norm, ok := parseTargetToken(part, true); ok {
			out.add(norm)
		}
	}
}

// shellFileExtensions are unambiguous locally-file suffixes that must not be
// mistaken for hostnames when they appear as command arguments (for example
// `nmap -iL targets.txt` or `ffuf -w words.json`). A URL or a host:port form
// is still inspected even when its last label happens to match (URLs never go
// through this check).
var shellFileExtensions = map[string]struct{}{
	"txt": {}, "json": {}, "xml": {}, "yaml": {}, "yml": {}, "csv": {}, "tsv": {},
	"log": {}, "md": {}, "html": {}, "htm": {}, "js": {}, "mjs": {}, "cjs": {},
	"ts": {}, "tsx": {}, "jsx": {}, "css": {}, "scss": {}, "php": {}, "jsp": {},
	"go": {}, "py": {}, "rb": {}, "java": {}, "c": {}, "cpp": {}, "h": {}, "hpp": {},
	"rs": {}, "sh": {}, "ps1": {}, "bat": {}, "cmd": {}, "exe": {}, "dll": {},
	"bin": {}, "dat": {}, "db": {}, "sql": {}, "sqlite": {}, "conf": {}, "cfg": {},
	"ini": {}, "toml": {}, "pem": {}, "crt": {}, "cer": {}, "tar": {}, "gz": {},
	"bz2": {}, "xz": {}, "7z": {}, "rar": {}, "png": {}, "jpg": {}, "jpeg": {},
	"gif": {}, "svg": {}, "ico": {}, "pdf": {}, "doc": {}, "docx": {}, "xls": {},
	"xlsx": {}, "ppt": {}, "pptx": {}, "pcap": {}, "pcapng": {}, "har": {}, "bak": {},
	"tmp": {}, "lock": {}, "wasm": {},
}

func looksLikeFileToken(tok string) bool {
	if strings.ContainsAny(tok, "/\\") {
		return true
	}
	base := tok
	if i := strings.LastIndexByte(base, ':'); i > 0 {
		base = base[:i]
	}
	i := strings.LastIndexByte(base, '.')
	if i < 0 || i == len(base)-1 {
		return false
	}
	_, ok := shellFileExtensions[strings.ToLower(base[i+1:])]
	return ok
}

// extractShellTargetsTokens is the fallback for commands the shell parser
// rejects (incomplete input, exotic syntax): whitespace fields after a known
// network command are inspected; metacharacter-bearing fields end the command.
func extractShellTargetsTokens(cmd string, out *targetSet, depth int) {
	if depth > 4 {
		return
	}
	fields := strings.Fields(cmd)
	for i, raw := range fields {
		name := commandBase(strings.Trim(raw, "();<>|&"))
		if name == "eval" {
			extractShellTargetsDepth(strings.Join(fields[i+1:], " "), out, depth+1)
			return
		}
		if isShellInterpreter(name) {
			if sub := shellCommandArg(name, fields[i+1:]); sub != "" {
				extractShellTargetsDepth(sub, out, depth+1)
			}
			continue
		}
		if name == "openssl" {
			hasClient := false
			for _, f := range fields[i+1:] {
				if f == "s_client" {
					hasClient = true
					break
				}
			}
			if !hasClient {
				continue
			}
		}
		if _, ok := shellNetworkCommands[name]; !ok {
			continue
		}
		for _, f := range fields[i+1:] {
			if strings.ContainsAny(f, ";|&()<>") {
				break
			}
			inspectShellToken(f, out)
		}
	}
}
