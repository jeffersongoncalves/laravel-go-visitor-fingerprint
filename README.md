![Laravel Go Visitor Fingerprint](banners/laravel-go-visitor-fingerprint.png)

# Laravel Go Visitor Fingerprint

[![Release](https://img.shields.io/github/v/release/jeffersongoncalves/laravel-go-visitor-fingerprint?style=flat-square)](https://github.com/jeffersongoncalves/laravel-go-visitor-fingerprint/releases)
[![Tests](https://img.shields.io/github/actions/workflow/status/jeffersongoncalves/laravel-go-visitor-fingerprint/tests.yml?branch=main&label=tests&style=flat-square)](https://github.com/jeffersongoncalves/laravel-go-visitor-fingerprint/actions/workflows/tests.yml)
[![License](https://img.shields.io/github/license/jeffersongoncalves/laravel-go-visitor-fingerprint?style=flat-square)](LICENSE.md)

Privacy-first visitor fingerprinting for [Laravel for Go](https://go.laravel.com). It covers:

- user-agent parsing (browser, OS and device) and bot detection;
- IP anonymization and salted hashing;
- the preferred language and the referer's source type;
- geo-IP, from CDN headers or ip-api.com;
- VPN, proxy, Tor and datacenter detection via ip-api.com or proxycheck.io, cached.

Go port of [jeffersongoncalves/laravel-visitor-fingerprint](https://github.com/jeffersongoncalves/laravel-visitor-fingerprint). The MaxMind driver, its database download command and the database-backed personal-data exporter aren't ported. The base for the `laravel-go-scanner-guard` family.

> Laravel for Go is in beta (0.x). This module follows it and may break with it until 1.0.

## Installation

```bash
go get github.com/jeffersongoncalves/laravel-go-visitor-fingerprint
```

```go
import vf "github.com/jeffersongoncalves/laravel-go-visitor-fingerprint"

laravel.Options{
	Packages: []laravel.Package{vf.New()},
}
```

## Configuration

| Env | Default | Meaning |
|---|---|---|
| `VISITOR_FINGERPRINT_HASH_SALT` | `APP_KEY` | Salt for `HashIP` |
| `VISITOR_FINGERPRINT_GEOIP_DRIVER` | `headers` | `headers` (Cloudflare/CloudFront) or `ip_api` |
| `VISITOR_FINGERPRINT_VPN_DRIVER` | `ip_api` | `ip_api` or `proxycheck` |
| `VISITOR_FINGERPRINT_PROXYCHECK_API_KEY` | — | Optional, raises proxycheck.io limits |
| `VISITOR_FINGERPRINT_VPN_CACHE_TTL` | `3600` | Seconds a verdict is cached per IP |

Extra referer domains go in code: `vf.New(func(cfg *vf.Config) { cfg.RefererDomains.Search = []string{"kagi.com"} })`.

## Usage

```go
func track(r *web.Request) *web.Response {
	v := vf.From(r)
	ua := r.Header.Get("User-Agent")
	if vf.IsBot(ua) {
		return web.NoContent()
	}

	parsed := vf.ParseUserAgent(ua)     // Browser, BrowserVersion, OperatingSystem, OperatingSystemVersion
	device := vf.DeviceType(ua)         // "desktop" | "mobile" | "tablet"
	ip := r.IP()
	storedIP := vf.AnonymizeIP(ip)      // 203.0.113.0 / 2001:0db8:85a3::
	ipHash := v.HashIP(ip)              // sha256(salt + ip)
	language := vf.PreferredLanguage(r.Header.Get("Accept-Language"))
	source := v.ClassifyReferer(r.Header.Get("Referer"), "example.com") // direct|internal|social|email|search
	geo := v.GeoLocate(r, ip, r.Header)
	threat := v.CheckThreat(r, ip)      // IsVPN, IsProxy, IsTor, IsDatacenter, Confidence
	// ...
}
```

A failed geo or threat lookup returns an empty result (nothing flagged), never an error: tracking must not break a request.

## Bot detection

A user agent counts as a bot when any of these hold:

- it's empty;
- it contains a crawler or script signature (Googlebot, curl, python-requests, headless browsers…);
- it claims an obsolete browser (IE, Chrome < 80, Firefox < 70);
- it names a rendering engine without a browser product, as truncated scraper strings do.

## Testing

```bash
go test ./...
```

## License

The MIT License (MIT). See [LICENSE](LICENSE.md).
