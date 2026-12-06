package visitorfingerprint

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

var botSignatures = []string{
	"bot", "spider", "crawl", "slurp", "facebookexternalhit", "preview", "headless", "phantomjs",
	"curl/", "wget/", "python-requests", "axios/", "googlebot", "bingbot", "yandexbot",
	"duckduckbot", "baiduspider", "discordbot", "telegrambot", "whatsapp", "linkedinbot",
	"pingdom", "uptimerobot", "ahrefsbot", "semrushbot", "mj12bot",
}

// Minimum plausible major version per evergreen browser token (real visitors auto-update).
var minMajorVersions = []struct {
	pattern *regexp.Regexp
	min     int
}{
	{regexp.MustCompile(`\bchrome/(\d+)`), 80},
	{regexp.MustCompile(`\bfirefox/(\d+)`), 70},
}

var (
	browserProduct = regexp.MustCompile(`chrome/|crios/|safari/|version/|mobile/`)
	gecko          = regexp.MustCompile(`gecko/\d`)
	firefox        = regexp.MustCompile(`firefox/|fxios/`)
	tablet         = regexp.MustCompile(`(?i)tablet|ipad`)
	mobile         = regexp.MustCompile(`(?i)mobile|android|iphone|ipod`)
)

// IsBot reports crawlers, scripts, headless browsers and empty, obsolete or truncated user agents.
func IsBot(userAgent string) bool {
	if strings.TrimSpace(userAgent) == "" {
		return true
	}
	ua := strings.ToLower(userAgent)
	for _, signature := range botSignatures {
		if strings.Contains(ua, signature) {
			return true
		}
	}
	return claimsObsoleteBrowser(ua) || lacksBrowserProduct(ua)
}

func claimsObsoleteBrowser(ua string) bool {
	if strings.Contains(ua, "msie ") || strings.Contains(ua, "trident/") {
		return true
	}
	for _, version := range minMajorVersions {
		if m := version.pattern.FindStringSubmatch(ua); m != nil {
			if major, err := strconv.Atoi(m[1]); err == nil && major < version.min {
				return true
			}
		}
	}
	return false
}

func lacksBrowserProduct(ua string) bool {
	// ponytail: Macintosh exempt wholesale (macOS WKWebView), so truncated Mac scraper UAs pass.
	return (strings.Contains(ua, "applewebkit/") && !strings.Contains(ua, "macintosh") && !browserProduct.MatchString(ua)) ||
		(gecko.MatchString(ua) && !firefox.MatchString(ua))
}

// DeviceType is "tablet", "mobile" or "desktop".
func DeviceType(userAgent string) string {
	switch {
	case tablet.MatchString(userAgent):
		return "tablet"
	case mobile.MatchString(userAgent):
		return "mobile"
	default:
		return "desktop"
	}
}

// UserAgent is a parsed user agent; empty strings mean unknown.
type UserAgent struct {
	Browser                string
	BrowserVersion         string
	OperatingSystem        string
	OperatingSystemVersion string
}

type rule struct {
	pattern *regexp.Regexp
	name    string
}

var operatingSystems = []rule{
	{regexp.MustCompile(`(?i)iphone|ipad|ipod`), "iOS"},
	{regexp.MustCompile(`(?i)windows`), "Windows"},
	{regexp.MustCompile(`(?i)mac os x|macintosh`), "macOS"},
	{regexp.MustCompile(`(?i)android`), "Android"},
	{regexp.MustCompile(`(?i)linux`), "Linux"},
}

// Ordered: Edge and Opera before Chrome, Chrome before Safari.
var browsers = []rule{
	{regexp.MustCompile(`(?i)edg/([\d.]+)`), "Edge"},
	{regexp.MustCompile(`(?i)(?:opr|opera)/([\d.]+)`), "Opera"},
	{regexp.MustCompile(`(?i)chrome/([\d.]+)`), "Chrome"},
	{regexp.MustCompile(`(?i)firefox/([\d.]+)`), "Firefox"},
	{regexp.MustCompile(`(?i)version/([\d.]+).*safari`), "Safari"},
	{regexp.MustCompile(`(?i)(?:msie |trident.*rv:)([\d.]+)`), "Internet Explorer"},
}

var osVersions = []*regexp.Regexp{
	regexp.MustCompile(`(?i)windows nt ([\d.]+)`),
	regexp.MustCompile(`(?i)mac os x ([\d_.]+)`),
	regexp.MustCompile(`(?i)android ([\d.]+)`),
	regexp.MustCompile(`(?i)os ([\d_]+) like mac os x`),
}

// OperatingSystem is the OS family, or "" when unknown.
func OperatingSystem(userAgent string) string {
	for _, r := range operatingSystems {
		if r.pattern.MatchString(userAgent) {
			return r.name
		}
	}
	return ""
}

// ParseUserAgent returns browser + version and OS + version.
func ParseUserAgent(userAgent string) UserAgent {
	ua := UserAgent{OperatingSystem: OperatingSystem(userAgent)}
	for _, r := range browsers {
		if m := r.pattern.FindStringSubmatch(userAgent); m != nil {
			ua.Browser, ua.BrowserVersion = r.name, m[1]
			break
		}
	}
	for _, pattern := range osVersions {
		if m := pattern.FindStringSubmatch(userAgent); m != nil {
			ua.OperatingSystemVersion = strings.ReplaceAll(m[1], "_", ".")
			break
		}
	}
	return ua
}

// AnonymizeIP zeroes an IPv4's last octet and keeps an IPv6's first 3 groups + "::". Invalid
// input is returned as is.
func AnonymizeIP(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	if addr.Is4() {
		b := addr.As4()
		return fmt.Sprintf("%d.%d.%d.0", b[0], b[1], b[2])
	}
	b := addr.As16()
	return fmt.Sprintf("%02x%02x:%02x%02x:%02x%02x::", b[0], b[1], b[2], b[3], b[4], b[5])
}

// HashIP is sha256(salt + ip) as hex.
func HashIP(ip, salt string) string {
	sum := sha256.Sum256([]byte(salt + ip))
	return hex.EncodeToString(sum[:])
}

// PreferredLanguage is the first tag of an Accept-Language header ("pt-BR,pt;q=0.9" → "pt-BR").
func PreferredLanguage(acceptLanguage string) string {
	first, _, _ := strings.Cut(acceptLanguage, ",")
	first, _, _ = strings.Cut(first, ";")
	return strings.TrimSpace(first)
}

var (
	social = []string{"facebook.com", "instagram.com", "twitter.com", "x.com", "t.co", "linkedin.com",
		"lnkd.in", "tiktok.com", "pinterest.com", "reddit.com", "whatsapp.com", "telegram.org", "t.me",
		"threads.net", "youtube.com"}
	search = []string{"google.com", "google.com.br", "google.co.uk", "google.ca", "google.de",
		"google.fr", "google.es", "google.it", "google.pt", "google.com.mx", "google.com.ar",
		"google.co.jp", "google.co.in", "google.com.au", "bing.com", "yahoo.com", "duckduckgo.com",
		"baidu.com", "yandex.ru", "yandex.com", "ecosia.org", "search.brave.com"}
	email = []string{"mail.google.com", "outlook.live.com", "outlook.office.com",
		"outlook.office365.com", "mail.yahoo.com"}
)

// RefererDomains are extra domains per referer type, merged with the built-in lists.
type RefererDomains struct {
	Social []string
	Search []string
	Email  []string
}

func normalizeHost(host string) string {
	return strings.TrimPrefix(strings.ToLower(host), "www.")
}

// ClassifyReferer is "direct", "internal", "social", "email" or "search" (email is checked before
// search, so mail.google.com isn't "search").
func ClassifyReferer(referer, appHost string, extra RefererDomains) string {
	if strings.TrimSpace(referer) == "" {
		return "direct"
	}
	host := referer
	if _, rest, ok := strings.Cut(host, "://"); ok {
		host = rest
	}
	if i := strings.IndexAny(host, "/?#"); i >= 0 {
		host = host[:i]
	}
	if i := strings.LastIndex(host, "@"); i >= 0 {
		host = host[i+1:]
	}
	host, _, _ = strings.Cut(host, ":")
	host = normalizeHost(host)
	if host == normalizeHost(appHost) {
		return "internal"
	}
	for _, list := range []struct {
		kind    string
		domains [][]string
	}{
		{"social", [][]string{social, extra.Social}},
		{"email", [][]string{email, extra.Email}},
		{"search", [][]string{search, extra.Search}},
	} {
		for _, domains := range list.domains {
			for _, domain := range domains {
				domain = normalizeHost(domain)
				if host == domain || strings.HasSuffix(host, "."+domain) {
					return list.kind
				}
			}
		}
	}
	return "direct"
}
