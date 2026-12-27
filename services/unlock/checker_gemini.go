package unlock

import (
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sublink/models"
)

// Gemini landing pages are ~870-940 KB and still growing, with the region
// field near the tail; keep enough headroom to read the whole document.
const geminiUnlockProbeBodyLimit = 2 * 1024 * 1024

var geminiRestrictedMarkers = []string{
	"gemini isn't available in your country",
	"gemini is not available in your country",
	"gemini isn't available in your region",
	"gemini is not available in your region",
	"not available in your country",
	"not available in your region",
}

// WIZ experiment flags embedded in the page. Each flag appears as a JSON
// fragment ("45617354":true), as an escaped inline-JS value (\"45617354\":true)
// or in the legacy array form (45617354,null,true); whitespace around the
// separators varies. 45617354 is the active gating experiment; 45631641 is the
// historical one and is only consulted when the page carries no 45617354.
var (
	geminiCurrentExperimentID  = "45617354"
	geminiLegacyExperimentID   = "45631641"
	geminiExperimentPatternFmt = `\\?"%s\\?"\s*:\s*(true|false)|(?:^|[^0-9])%s\s*,\s*null\s*,\s*(true|false)`
	geminiCurrentExperiment    = regexp.MustCompile(fmt.Sprintf(geminiExperimentPatternFmt, geminiCurrentExperimentID, geminiCurrentExperimentID))
	geminiLegacyExperiment     = regexp.MustCompile(fmt.Sprintf(geminiExperimentPatternFmt, geminiLegacyExperimentID, geminiLegacyExperimentID))
)

// geminiExperimentValue reports the boolean carried by the given experiment
// flag ("true"/"false") and whether the page carries a boolean value for it.
func geminiExperimentValue(body string, pattern *regexp.Regexp, experimentID string) (string, bool) {
	if !strings.Contains(body, experimentID) {
		return "", false
	}
	matches := pattern.FindStringSubmatch(body)
	if len(matches) < 2 {
		return "", false
	}
	for _, group := range matches[1:] {
		if group != "" {
			return group, true
		}
	}
	return "", false
}

// Google WIZ region code, e.g. `,2,1,200,"USA"`; the number pair before it
// varies and the quotes may be escaped inside inline JS.
var geminiRegionPattern = regexp.MustCompile(`,\s*2\s*,\s*1\s*,\s*200\s*,\s*\\?"([A-Z]{3})\\?"`)

var geminiUnsupportedRegions = []string{"CHN", "HKG", "MAC", "RUS", "BLR", "IRN", "PRK", "SYR", "CUB"}

type geminiUnlockChecker struct{}

func (geminiUnlockChecker) Key() string { return models.UnlockProviderGemini }

func (geminiUnlockChecker) Aliases() []string { return []string{"gemini"} }

func (geminiUnlockChecker) Meta() models.UnlockProviderMeta {
	return models.UnlockProviderMeta{Value: models.UnlockProviderGemini, Label: "Gemini", Description: "检测 Google Gemini 服务地区可访问性", Category: "ai"}
}

func (geminiUnlockChecker) RenameVariableMeta() models.UnlockRenameVariableMeta {
	return models.UnlockRenameVariableMeta{Provider: models.UnlockProviderGemini}
}

func (geminiUnlockChecker) Check(runtime UnlockRuntime) models.UnlockProviderResult {
	if runtime.LandingCountry == "CN" {
		return models.UnlockProviderResult{Provider: models.UnlockProviderGemini, Status: models.UnlockStatusRestricted, Region: runtime.LandingCountry, Reason: "workspace_only_region"}
	}
	resp, err := fetchUnlockProbeWithBodyLimit(runtime, "https://gemini.google.com/", nil, geminiUnlockProbeBodyLimit)
	if err != nil {
		return models.UnlockProviderResult{Provider: models.UnlockProviderGemini, Status: models.UnlockStatusError, Region: runtime.LandingCountry, Reason: err.Error()}
	}
	return evaluateGeminiUnlockProbe(runtime, resp)
}

func evaluateGeminiUnlockProbe(runtime UnlockRuntime, resp *unlockHTTPResponse) models.UnlockProviderResult {
	unknown := func(reason string) models.UnlockProviderResult {
		return models.UnlockProviderResult{Provider: models.UnlockProviderGemini, Status: models.UnlockStatusUnknown, Region: runtime.LandingCountry, Reason: reason}
	}
	final, err := url.Parse(strings.TrimSpace(resp.FinalURL))
	if err != nil {
		return unknown("unexpected_redirect")
	}
	host := strings.ToLower(final.Hostname())
	// Google serves verification pages with both success and error statuses.
	googleHost := host == "google.com" || host == "www.google.com" || host == "sorry.google.com"
	if (googleHost && (final.Path == "/sorry" || strings.HasPrefix(final.Path, "/sorry/"))) ||
		strings.Contains(resp.Body, "our systems have detected unusual traffic from your computer network") {
		return unknown("google_challenge")
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		switch host {
		case "consent.google.com":
			return unknown("consent_required")
		case "accounts.google.com":
			return unknown("login_required")
		}
		if resp.FinalURL != "" && host != "gemini.google.com" && host != "support.google.com" {
			return unknown("unexpected_redirect")
		}
		// An explicit unavailability notice outranks every experiment flag.
		if containsAny(resp.Body, geminiRestrictedMarkers) {
			return models.UnlockProviderResult{Provider: models.UnlockProviderGemini, Status: models.UnlockStatusRestricted, Region: runtime.LandingCountry, Reason: "region_blocked"}
		}
		if host == "support.google.com" {
			return unknown("unexpected_redirect")
		}
		if strings.TrimSpace(resp.Body) == "" {
			return unknown("empty_response")
		}
		if value, present := geminiExperimentValue(resp.Body, geminiCurrentExperiment, geminiCurrentExperimentID); present {
			return geminiExperimentResult(runtime, value)
		}
		if value, present := geminiExperimentValue(resp.Body, geminiLegacyExperiment, geminiLegacyExperimentID); present {
			return geminiExperimentResult(runtime, value)
		}
		if strings.Contains(resp.Body, "bardchatui") {
			if region := extractGeminiRegion(resp.RawBody); region != "" {
				for _, unsupported := range geminiUnsupportedRegions {
					if region == unsupported {
						return models.UnlockProviderResult{Provider: models.UnlockProviderGemini, Status: models.UnlockStatusRestricted, Region: runtime.LandingCountry, Reason: "region_blocked"}
					}
				}
				return models.UnlockProviderResult{Provider: models.UnlockProviderGemini, Status: models.UnlockStatusAvailable, Region: runtime.LandingCountry}
			}
		}
		return unknown("gemini_marker_missing")
	}
	if resp.StatusCode == http.StatusForbidden {
		return models.UnlockProviderResult{Provider: models.UnlockProviderGemini, Status: models.UnlockStatusRestricted, Region: runtime.LandingCountry, Reason: "status_403"}
	}
	if resp.StatusCode == http.StatusUnavailableForLegalReasons {
		return models.UnlockProviderResult{Provider: models.UnlockProviderGemini, Status: models.UnlockStatusRestricted, Region: runtime.LandingCountry, Reason: "status_451"}
	}
	return unknown(fmt.Sprintf("status_%d", resp.StatusCode))
}

func geminiExperimentResult(runtime UnlockRuntime, value string) models.UnlockProviderResult {
	if value == "true" {
		return models.UnlockProviderResult{Provider: models.UnlockProviderGemini, Status: models.UnlockStatusAvailable, Region: runtime.LandingCountry}
	}
	return models.UnlockProviderResult{Provider: models.UnlockProviderGemini, Status: models.UnlockStatusRestricted, Region: runtime.LandingCountry, Reason: "region_blocked"}
}

func extractGeminiRegion(body string) string {
	if matches := geminiRegionPattern.FindStringSubmatch(body); len(matches) >= 2 {
		return strings.ToUpper(strings.TrimSpace(matches[1]))
	}
	return ""
}

func init() {
	RegisterUnlockChecker(geminiUnlockChecker{})
}
