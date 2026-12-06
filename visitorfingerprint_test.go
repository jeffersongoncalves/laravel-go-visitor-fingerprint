package visitorfingerprint_test

import (
	"net/http"
	"testing"

	laravel "go.laravel.com"
	"go.laravel.com/httpclienttest"
	"go.laravel.com/laraveltest"

	vf "github.com/jeffersongoncalves/laravel-go-visitor-fingerprint"
)

const (
	chrome = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	iphone = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1"
)

func TestUserAgentsAndBots(t *testing.T) {
	if got := vf.ParseUserAgent(chrome); got != (vf.UserAgent{Browser: "Chrome", BrowserVersion: "131.0.0.0", OperatingSystem: "Windows", OperatingSystemVersion: "10.0"}) {
		t.Errorf("chrome = %+v", got)
	}
	if got := vf.ParseUserAgent(iphone); got.Browser != "Safari" || got.OperatingSystem != "iOS" || got.OperatingSystemVersion != "17.4" {
		t.Errorf("iphone = %+v", got)
	}
	if vf.DeviceType(iphone) != "mobile" || vf.DeviceType(chrome) != "desktop" {
		t.Error("device types")
	}
	if vf.IsBot(chrome) || vf.IsBot(iphone) {
		t.Error("browsers flagged as bots")
	}
	for _, bot := range []string{
		"",
		"Googlebot/2.1",
		"curl/8.0",
		"Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/49.0 Safari/537.36",
		"Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1)",
		"Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101",
	} {
		if !vf.IsBot(bot) {
			t.Errorf("%q should be a bot", bot)
		}
	}
}

func TestIPsLanguagesReferers(t *testing.T) {
	if got := vf.AnonymizeIP("203.0.113.42"); got != "203.0.113.0" {
		t.Error(got)
	}
	if got := vf.AnonymizeIP("2001:db8:85a3::8a2e:370:7334"); got != "2001:0db8:85a3::" {
		t.Error(got)
	}
	if len(vf.HashIP("1.2.3.4", "salt")) != 64 || vf.HashIP("1.2.3.4", "a") == vf.HashIP("1.2.3.4", "b") {
		t.Error("hash")
	}
	if vf.PreferredLanguage("pt-BR,pt;q=0.9") != "pt-BR" || vf.PreferredLanguage("") != "" {
		t.Error("language")
	}

	none := vf.RefererDomains{}
	for referer, want := range map[string]string{
		"":                           "direct",
		"https://www.app.test/x":     "internal",
		"https://m.facebook.com/":    "social",
		"https://mail.google.com/":   "email",
		"https://www.google.com.br/": "search",
	} {
		if got := vf.ClassifyReferer(referer, "app.test", none); got != want {
			t.Errorf("%q = %s, want %s", referer, got, want)
		}
	}
	if got := vf.ClassifyReferer("https://kagi.com/q", "app.test", vf.RefererDomains{Search: []string{"kagi.com"}}); got != "search" {
		t.Error(got)
	}
}

func TestGeoFromCDNHeaders(t *testing.T) {
	header := http.Header{}
	header.Set("CF-IPCountry", "BR")
	header.Set("CloudFront-Viewer-City", "São Paulo")
	header.Set("CloudFront-Viewer-Latitude", "-23.5")
	geo := vf.GeoFromHeaders(header)
	if geo.CountryCode != "BR" || geo.City != "São Paulo" || geo.Latitude == nil || *geo.Latitude != -23.5 || geo.Longitude != nil {
		t.Errorf("geo = %+v", geo)
	}
}

func TestThreatChecksAreCached(t *testing.T) {
	client := laraveltest.New(t, laravel.Options{Packages: []laravel.Package{vf.New()}},
		laraveltest.Env(map[string]string{"VISITOR_FINGERPRINT_VPN_DRIVER": "proxycheck"}))
	fake := httpclienttest.New(client).
		Respond("https://proxycheck.io/v2/1.2.3.4*", httpclienttest.JSON(map[string]any{"1.2.3.4": map[string]any{"proxy": "yes", "type": "VPN"}})).
		Respond("http://ip-api.com/json/5.6.7.8*", httpclienttest.JSON(map[string]any{"status": "success", "proxy": false, "hosting": true}))
	ctx := client.Context()

	proxycheck := vf.From(ctx)
	result := proxycheck.CheckThreat(ctx, "1.2.3.4")
	if !result.IsVPN || !result.IsProxy || result.Provider != "proxycheck_io" {
		t.Errorf("proxycheck = %+v", result)
	}
	proxycheck.CheckThreat(ctx, "1.2.3.4")

	ipAPI := vf.WithConfig(vf.DefaultConfig()).CheckThreat(ctx, "5.6.7.8")
	if !ipAPI.IsDatacenter || ipAPI.IsProxy || ipAPI.Confidence != 0.6 {
		t.Errorf("ip_api = %+v", ipAPI)
	}

	fake.AssertSentCount(2) // proxycheck result cached
}
