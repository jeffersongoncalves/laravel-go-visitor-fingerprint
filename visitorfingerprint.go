// Package visitorfingerprint is visitor fingerprinting for Laravel for Go: user-agent parsing,
// bot detection, IP anonymization/hashing, preferred language, referer classification, geo-IP
// (CDN headers or ip-api.com) and VPN/proxy/datacenter detection (ip-api.com or proxycheck.io),
// cached.
package visitorfingerprint

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/httpclient"
)

// Geo-IP drivers.
const (
	GeoIPHeaders = "headers" // Cloudflare / CloudFront request headers (free, no lookup)
	GeoIPIPAPI   = "ip_api"  // ip-api.com (free tier, HTTP, 45 req/min)
)

// VPN drivers.
const (
	VPNIPAPI      = "ip_api"
	VPNProxyCheck = "proxycheck"
)

// Config holds the package settings, read from VISITOR_FINGERPRINT_* env vars.
type Config struct {
	HashSalt         string        // VISITOR_FINGERPRINT_HASH_SALT, falls back to APP_KEY
	GeoIP            string        // VISITOR_FINGERPRINT_GEOIP_DRIVER: headers | ip_api
	VPN              string        // VISITOR_FINGERPRINT_VPN_DRIVER: ip_api | proxycheck
	ProxyCheckAPIKey string        // VISITOR_FINGERPRINT_PROXYCHECK_API_KEY
	VPNCacheTTL      time.Duration // VISITOR_FINGERPRINT_VPN_CACHE_TTL (seconds), default 1h
	RefererDomains   RefererDomains
}

// DefaultConfig is the config without env vars.
func DefaultConfig() Config {
	return Config{GeoIP: GeoIPHeaders, VPN: VPNIPAPI, VPNCacheTTL: time.Hour}
}

// GeoLocation is where a visitor is; empty fields mean unknown.
type GeoLocation struct {
	Country     string
	CountryCode string
	Region      string
	City        string
	Latitude    *float64
	Longitude   *float64
	Timezone    string
	ISP         string
	ASN         string
}

// ThreatResult is a VPN/proxy verdict.
type ThreatResult struct {
	IsVPN        bool
	IsProxy      bool
	IsTor        bool
	IsDatacenter bool
	Confidence   float64
	Provider     string
}

// GeoFromHeaders reads Cloudflare/CloudFront geo headers.
func GeoFromHeaders(header http.Header) GeoLocation {
	first := func(names ...string) string {
		for _, name := range names {
			if v := header.Get(name); v != "" {
				return v
			}
		}
		return ""
	}
	number := func(name string) *float64 {
		if v, err := strconv.ParseFloat(header.Get(name), 64); err == nil {
			return &v
		}
		return nil
	}
	return GeoLocation{
		Country:     first("CF-IPCountry-Name", "CloudFront-Viewer-Country-Name"),
		CountryCode: first("CF-IPCountry", "CloudFront-Viewer-Country"),
		Region:      header.Get("CloudFront-Viewer-Country-Region-Name"),
		City:        header.Get("CloudFront-Viewer-City"),
		Latitude:    number("CloudFront-Viewer-Latitude"),
		Longitude:   number("CloudFront-Viewer-Longitude"),
		Timezone:    header.Get("CloudFront-Viewer-Time-Zone"),
	}
}

type cached struct {
	result ThreatResult
	at     time.Time
}

// VisitorFingerprint is the package and the service.
type VisitorFingerprint struct {
	configure []func(cfg *Config)
	config    Config
	// ponytail: per-process VPN cache; move to the framework cache to share across instances.
	vpnCache sync.Map
}

// New returns the package. Configure functions run after the env is read.
func New(configure ...func(cfg *Config)) *VisitorFingerprint {
	return &VisitorFingerprint{configure: configure}
}

// WithConfig returns the service for cfg, without the package's env reading.
func WithConfig(cfg Config) *VisitorFingerprint {
	return &VisitorFingerprint{config: cfg}
}

// Register reads VISITOR_FINGERPRINT_* and installs the service.
func (v *VisitorFingerprint) Register(app *laravel.Registrar) error {
	env := app.Env()
	cfg := DefaultConfig()
	cfg.HashSalt = env.String("VISITOR_FINGERPRINT_HASH_SALT", env.String("APP_KEY", ""))
	if env.String("VISITOR_FINGERPRINT_GEOIP_DRIVER", "") == GeoIPIPAPI {
		cfg.GeoIP = GeoIPIPAPI
	}
	if env.String("VISITOR_FINGERPRINT_VPN_DRIVER", "") == VPNProxyCheck {
		cfg.VPN = VPNProxyCheck
	}
	cfg.ProxyCheckAPIKey = env.String("VISITOR_FINGERPRINT_PROXYCHECK_API_KEY", "")
	cfg.VPNCacheTTL = time.Duration(env.Int("VISITOR_FINGERPRINT_VPN_CACHE_TTL", 3600)) * time.Second
	for _, configure := range v.configure {
		configure(&cfg)
	}
	v.config = cfg
	v.vpnCache.Clear()
	app.Services(v)
	return nil
}

// From returns the service installed on ctx's application.
func From(ctx context.Context) *VisitorFingerprint {
	return laravel.ServicesOf[*VisitorFingerprint](ctx)
}

// Config returns the settings in use.
func (v *VisitorFingerprint) Config() Config { return v.config }

// HashIP hashes ip with the configured salt.
func (v *VisitorFingerprint) HashIP(ip string) string { return HashIP(ip, v.config.HashSalt) }

// ClassifyReferer classifies referer with the configured extra domains.
func (v *VisitorFingerprint) ClassifyReferer(referer, appHost string) string {
	return ClassifyReferer(referer, appHost, v.config.RefererDomains)
}

// GeoLocate uses the configured driver; "headers" reads header (the request's headers). A failed
// lookup is an empty GeoLocation.
func (v *VisitorFingerprint) GeoLocate(ctx context.Context, ip string, header http.Header) GeoLocation {
	if v.config.GeoIP != GeoIPIPAPI {
		return GeoFromHeaders(header)
	}
	var body struct {
		Status, Country, CountryCode, RegionName, City, Timezone, ISP, AS string
		Lat, Lon                                                          *float64
	}
	fields := "status,country,countryCode,regionName,city,lat,lon,timezone,isp,as"
	if !getJSON(ctx, httpclient.Timeout(time.Second).QueryParam("fields", fields), "http://ip-api.com/json/"+url.PathEscape(ip), &body) || body.Status != "success" {
		return GeoLocation{}
	}
	return GeoLocation{Country: body.Country, CountryCode: body.CountryCode, Region: body.RegionName,
		City: body.City, Latitude: body.Lat, Longitude: body.Lon, Timezone: body.Timezone, ISP: body.ISP, ASN: body.AS}
}

// CheckThreat is a VPN/proxy/datacenter check with the configured driver, cached per IP. A failed
// lookup is a clean result (nothing flagged), not cached as such by the provider.
func (v *VisitorFingerprint) CheckThreat(ctx context.Context, ip string) ThreatResult {
	if hit, ok := v.vpnCache.Load(ip); ok && time.Since(hit.(cached).at) < v.config.VPNCacheTTL {
		return hit.(cached).result
	}
	var result ThreatResult
	if v.config.VPN == VPNProxyCheck {
		result = proxyCheckThreat(ctx, ip, v.config.ProxyCheckAPIKey)
	} else {
		result = ipAPIThreat(ctx, ip)
	}
	v.vpnCache.Store(ip, cached{result, time.Now()})
	return result
}

func getJSON(ctx context.Context, client *httpclient.Client, uri string, into any) bool {
	res, err := client.Get(ctx, uri)
	return err == nil && !res.Failed() && json.Unmarshal(res.Body, into) == nil
}

func ipAPIThreat(ctx context.Context, ip string) ThreatResult {
	result := ThreatResult{Provider: "ip_api"}
	var body struct {
		Status         string
		Proxy, Hosting bool
	}
	if !getJSON(ctx, httpclient.Timeout(2*time.Second).QueryParam("fields", "status,proxy,hosting"), "http://ip-api.com/json/"+url.PathEscape(ip), &body) || body.Status != "success" {
		return result
	}
	result.IsProxy, result.IsDatacenter = body.Proxy, body.Hosting
	if result.IsProxy || result.IsDatacenter {
		result.Confidence = 0.6
	}
	return result
}

func proxyCheckThreat(ctx context.Context, ip, apiKey string) ThreatResult {
	result := ThreatResult{Provider: "proxycheck_io"}
	client := httpclient.Timeout(2*time.Second).QueryParam("vpn", "1").QueryParam("asn", "1")
	if apiKey != "" {
		client = client.QueryParam("key", apiKey)
	}
	var body map[string]json.RawMessage
	if !getJSON(ctx, client, fmt.Sprintf("https://proxycheck.io/v2/%s", url.PathEscape(ip)), &body) {
		return result
	}
	var data struct{ Proxy, Type string }
	if json.Unmarshal(body[ip], &data) != nil || data.Proxy != "yes" {
		return result
	}
	kind := strings.ToLower(data.Type)
	result.IsVPN, result.IsProxy, result.IsTor, result.Confidence = kind == "vpn", true, kind == "tor", 0.8
	return result
}
