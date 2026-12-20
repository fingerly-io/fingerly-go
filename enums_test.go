package fingerly

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The wire values are the server's own and permanent: a stored weight map and
// every customer's comparisons are keyed on them.
func TestEnumWireValues(t *testing.T) {
	cases := map[string]string{
		// Signal groups.
		string(SignalTor):                   "tor",
		string(SignalDatacenterProxy):       "datacenter_proxy",
		string(SignalResidentialProxy):      "residential_proxy",
		string(SignalVPN):                   "vpn",
		string(SignalIPBlocklist):           "ip_blocklist",
		string(SignalIPReputation):          "ip_reputation",
		string(SignalNetworkAnomaly):        "network_anomaly",
		string(SignalLocationSpoofing):      "location_spoofing",
		string(SignalIOSSimulator):          "ios_simulator",
		string(SignalAndroidEmulator):       "android_emulator",
		string(SignalVirtualMachine):        "virtual_machine",
		string(SignalJailbrokenDevice):      "jailbroken_device",
		string(SignalRootedDevice):          "rooted_device",
		string(SignalBootloaderUnlocked):    "bootloader_unlocked",
		string(SignalClonedApp):             "cloned_app",
		string(SignalDeviceFarm):            "device_farm",
		string(SignalMITMAttack):            "mitm_attack",
		string(SignalFridaDetected):         "frida_detected",
		string(SignalBrowserTampering):      "browser_tampering",
		string(SignalFingerprintSuppressed): "fingerprint_suppressed",
		string(SignalIdentityObfuscated):    "identity_obfuscated",
		string(SignalDeveloperTools):        "developer_tools",
		string(SignalRemoteControl):         "remote_control",
		string(SignalBot):                   "bot",
		string(SignalHighActivity):          "high_activity",
		string(SignalIncognitoMode):         "incognito_mode",
		string(SignalPrivacySettings):       "privacy_settings",
		string(SignalEmbeddedWebView):       "embedded_web_view",
		string(SignalActiveCall):            "active_call",
		string(SignalAttestationMissing):    "attestation_missing",
		string(SignalAttestationFailed):     "attestation_failed",
		string(SignalDeviceInconsistent):    "device_inconsistent",
		string(SignalReportIncomplete):      "report_incomplete",
		string(SignalCustomRootCA):          "custom_root_ca",
		string(SignalSecondaryUserProfile):  "secondary_user_profile",
		string(SignalPrivateProfile):        "private_profile",
		// Raw detectors.
		string(SignalProxy):                            "proxy",
		string(SignalDatacenterIP):                     "datacenter_ip",
		string(SignalResidentialProxyLowConfidence):    "residential_proxy_low_confidence",
		string(SignalResidentialProxyMediumConfidence): "residential_proxy_medium_confidence",
		string(SignalResidentialProxyHighConfidence):   "residential_proxy_high_confidence",
		string(SignalVPNPublic):                        "vpn_public",
		string(SignalVPNRelay):                         "vpn_relay",
		string(SignalVPNMobile):                        "vpn_mobile",
		string(SignalVPNOSMismatch):                    "vpn_os_mismatch",
		string(SignalVPNLowConfidence):                 "vpn_low_confidence",
		string(SignalVPNMediumConfidence):              "vpn_medium_confidence",
		string(SignalVPNHighConfidence):                "vpn_high_confidence",
		string(SignalIPBlocklistEmailSpam):             "ip_blocklist_email_spam",
		string(SignalIPBlocklistAttackSource):          "ip_blocklist_attack_source",
		string(SignalIPAbuser):                         "ip_abuser",
		string(SignalBogonIP):                          "bogon_ip",
		string(SignalAnycastIP):                        "anycast_ip",
		string(SignalGeoMismatch):                      "geo_mismatch",
		string(SignalSimulator):                        "simulator",
		string(SignalEmulator):                         "emulator",
		string(SignalJailbreak):                        "jailbreak",
		string(SignalRootApps):                         "root_apps",
		string(SignalPlayDeviceIntegrityFailed):        "play_device_integrity_failed",
		string(SignalAppCloner):                        "app_cloner",
		string(SignalPlayAppUnrecognized):              "play_app_unrecognized",
		string(SignalRepeatedReinstall):                "repeated_reinstall",
		string(SignalDeviceActivityHigh):               "device_activity_high",
		string(SignalDeviceActivityVeryHigh):           "device_activity_very_high",
		string(SignalFrida):                            "frida",
		string(SignalTampering):                        "tampering",
		string(SignalAntidetectBrowser):                "antidetect_browser",
		string(SignalAutomation):                       "automation",
		string(SignalBadBot):                           "bad_bot",
		string(SignalAISpoofed):                        "ai_spoofed",
		string(SignalFetchMetadataMissing):             "fetch_metadata_missing",
		string(SignalWebTicketMissing):                 "web_ticket_missing",
		string(SignalWebTicketInvalid):                 "web_ticket_invalid",
		string(SignalIncognito):                        "incognito",
		string(SignalPrivateRecurrence):                "private_recurrence",
		string(SignalAttestationDowngrade):             "attestation_downgrade",
		string(SignalProbeErrors):                      "probe_errors",
	}
	if len(cases) != 77 {
		t.Errorf("%d distinct signal values, want 77: a constant duplicates another", len(cases))
	}
	for got, want := range cases {
		if got != want {
			t.Errorf("signal constant %q, want %q", got, want)
		}
	}

	others := []struct{ got, want string }{
		{string(SuspectLevelLow), "low"},
		{string(SuspectLevelMedium), "medium"},
		{string(SuspectLevelHigh), "high"},
		{string(ConfidenceLow), "low"},
		{string(ConfidenceMedium), "medium"},
		{string(ConfidenceHigh), "high"},
		{string(AttestationStateAttested), "attested"},
		{string(AttestationStateNotAttested), "not_attested"},
		{string(AttestationStateFailed), "failed"},
		{string(AttestationStatusVerified), "verified"},
		{string(AttestationStatusIndeterminate), "indeterminate"},
		{string(AttestationStatusInvalid), "invalid"},
		{string(AttestationStatusAbsent), "absent"},
		{string(AttestationStatusUnconfigured), "unconfigured"},
		{string(AttestSkippedNotOffered), "not_offered"},
		{string(AttestSkippedUnsupported), "unsupported"},
		{string(AttestSkippedChallengeUnavailable), "challenge_unavailable"},
		{string(AttestSkippedKeyError), "key_error"},
		{string(AttestSkippedTimeout), "timeout"},
		{string(AttestSkippedBackoff), "backoff"},
		{string(AttestSkippedInstallUnavailable), "install_unavailable"},
		{string(EventStatePending), "pending"},
		{string(EventStateEnriched), "enriched"},
		{string(EventStateUnavailable), "unavailable"},
		{string(AnonymityNetworkTor), "tor"},
		{string(AnonymityNetworkRelay), "relay"},
		{string(AnonymityNetworkVPN), "vpn"},
		{string(AnonymityNetworkProxy), "proxy"},
		{string(AnonymityNetworkHosting), "hosting"},
		{BrowserBrave, "Brave"},
		{BrowserChrome, "Chrome"},
		{BrowserDuckDuckGo, "DuckDuckGo"},
		{BrowserEdge, "Edge"},
		{BrowserFirefox, "Firefox"},
		{BrowserOpera, "Opera"},
		{BrowserSafari, "Safari"},
		{BrowserSamsungInternet, "Samsung Internet"},
		{BrowserTor, "Tor Browser"},
		{BrowserVivaldi, "Vivaldi"},
		{BrowserYandex, "Yandex Browser"},
		{string(OSAndroid), "Android"},
		{string(OSChromeOS), "ChromeOS"},
		{string(OSIOS), "iOS"},
		{string(OSLinux), "Linux"},
		{string(OSMacOS), "macOS"},
		{string(OSWindows), "Windows"},
		{string(SDKPlatformWeb), "web"},
		{string(SDKPlatformIOS), "ios"},
		{string(SDKPlatformAndroid), "android"},
		{string(SDKPlatformReactNativeIOS), "react-native-ios"},
		{string(SDKPlatformReactNativeAndroid), "react-native-android"},
		{string(SDKPlatformFlutterIOS), "flutter-ios"},
		{string(SDKPlatformFlutterAndroid), "flutter-android"},
		{string(SDKPlatformLynxIOS), "lynx-ios"},
		{string(SDKPlatformLynxAndroid), "lynx-android"},
		{string(DeviceKindDesktop), "desktop"},
		{string(DeviceKindMobile), "mobile"},
		{string(DeviceKindTablet), "tablet"},
		{string(DeviceKindServer), "server"},
		{string(RefusalExpiredKey), "expired_key"},
		{string(RefusalRevokedKey), "revoked_key"},
		{string(RefusalOriginNotAllowed), "origin_not_allowed"},
		{string(RefusalSecretKeyInApp), "secret_key_in_app"},
		{string(RefusalAppNotConfigured), "app_not_configured"},
		{string(RefusalAppNotAllowed), "app_not_allowed"},
		{string(RefusalOrganizationSuspended), "organization_suspended"},
		{string(RefusalBillingBlocked), "billing_blocked"},
		{string(RefusalNoCredit), "no_credit"},
		{string(RefusalRateLimited), "rate_limited"},
		{string(RateLimitScopeKey), "key"},
		{string(RateLimitScopeOrganization), "organization"},
		{string(RateLimitScopeOrganizationNonproduction), "organization_nonproduction"},
		{string(RateLimitScopeOrganizationReserve), "organization_reserve"},
		{string(RateLimitScopeProjectShare), "project_share"},
		{string(RateLimitScopeAddress), "address"},
		{string(RateLimitScopeDaily), "daily"},
		{string(BillingStatusFree), "free"},
		{string(BillingStatusActive), "active"},
		{string(BillingStatusPastDue), "past_due"},
		{string(BillingStatusBlocked), "blocked"},
		{string(VisitorKindHuman), "human"},
		{string(VisitorKindAIBot), "ai_bot"},
		{string(VisitorKindAutomation), "automation"},
		{string(VisitorKindSearchCrawler), "search_crawler"},
		{string(VisitorKindUnknown), "unknown"},
		{string(AIPurposeTraining), "training"},
		{string(AIPurposeSearch), "search"},
		{string(AIPurposeUserFetch), "user_fetch"},
		{string(AIPurposeAgent), "agent"},
		{string(AIRuntimeProviderCloud), "provider_cloud"},
		{string(AIRuntimeHostedBrowser), "hosted_browser"},
		{string(AIRuntimeUserDevice), "user_device"},
		{string(AIVerificationSignature), "signature"},
		{string(AIVerificationIPList), "ip_list"},
		{string(AIVerificationReverseDNS), "reverse_dns"},
		{string(AIVerificationNone), "none"},
		{string(AIVerificationPass), "pass"},
		{string(AIVerificationFail), "fail"},
		{string(AIVerificationNotAttempted), "not_attempted"},
		{string(EnvironmentProduction), "production"},
		{string(EnvironmentStaging), "staging"},
		{string(EnvironmentDevelopment), "development"},
		{string(RiskPlatformWeb), "web"},
		{string(RiskPlatformIOS), "ios"},
		{string(RiskPlatformAndroid), "android"},
		{string(RiskSourceKey), "key"},
		{string(RiskSourceOrganization), "organization"},
		{string(RiskSourceDefault), "default"},
		{string(VerifyReasonOK), ""},
		{string(VerifyNotFound), "not_found"},
		{string(VerifyTooOld), "too_old"},
		{string(VerifyTagMismatch), "tag_mismatch"},
		{string(VerifyUnidentifiable), "unidentifiable"},
		{string(VerifyUnscored), "unscored"},
		{string(VerifyAlreadyConsumed), "already_consumed"},
		{string(WebhookIdentificationCompleted), "identification.completed"},
		{string(WebhookIdentificationRefused), "identification.refused"},
		{string(WebhookVisitorSuspect), "visitor.suspect"},
		{string(WebhookBillingStatusChanged), "billing.status_changed"},
		{string(WebhookUsageDailySettled), "usage.daily_settled"},
		{string(WebhookTest), "webhook.test"},
		{string(WebhookEnvironmentLive), "live"},
		{string(WebhookEnvironmentTest), "test"},
	}
	for _, c := range others {
		if c.got != c.want {
			t.Errorf("constant %q, want %q", c.got, c.want)
		}
	}
}

// The typed fields decode the wire values into the constants, and keep a
// value this build has no constant for exactly as it arrived.
func TestEnumFieldsDecode(t *testing.T) {
	var event Event
	body := `{
		"request_id": "r", "visitor_id": "v", "occurred_at": "2026-09-17T12:00:00Z",
		"state": "enriched", "environment": "production", "platform": "ios",
		"sdk_platform": "react-native-ios", "sdk_version": "0.3.0",
		"anonymity_network": "relay", "suspect_score": 9, "suspect_level": "high",
		"triggers": [
			{"signal": "fingerprint_suppressed", "weight": 5, "confidence": "medium"},
			{"signal": "signal_from_the_future", "weight": 1, "confidence": "certain"}
		],
		"has_document": false
	}`
	if err := json.Unmarshal([]byte(body), &event); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if event.State != EventStateEnriched || event.Environment != EnvironmentProduction ||
		event.Platform != RiskPlatformIOS || event.AnonymityNetwork != AnonymityNetworkRelay ||
		event.SuspectLevel != SuspectLevelHigh {
		t.Errorf("unexpected event fields: %+v", event)
	}
	if event.Triggers[0].Signal != SignalFingerprintSuppressed || event.Triggers[0].Confidence != ConfidenceMedium {
		t.Errorf("trigger 0 = %+v", event.Triggers[0])
	}
	if event.Triggers[1].Signal != "signal_from_the_future" || event.Triggers[1].Confidence != "certain" {
		t.Errorf("unknown values were not kept: %+v", event.Triggers[1])
	}

	var envelope WebhookEvent
	if err := json.Unmarshal([]byte(`{"type":"visitor.suspect","environment":"test"}`), &envelope); err != nil {
		t.Fatalf("decode envelope: %v", err)
	}
	if envelope.Type != WebhookVisitorSuspect || envelope.Environment != WebhookEnvironmentTest {
		t.Errorf("envelope = %+v", envelope)
	}

	var report EventRiskReport
	if err := json.Unmarshal([]byte(`{"platform":"web","level":"low","source":"organization","triggers":[{"signal":"vpn_public","weight":6}]}`), &report); err != nil {
		t.Fatalf("decode report: %v", err)
	}
	if report.Platform != RiskPlatformWeb || report.Level != SuspectLevelLow || report.Source != RiskSourceOrganization ||
		report.Triggers[0].Signal != SignalVPNPublic {
		t.Errorf("report = %+v", report)
	}
}

// The AI agent and provider identifiers, listed literally, are exactly the
// closed sets the server's contract declares, in its order: a catalogue
// addition fails here until the constant is added.
func TestAIIdentifiersMatchTheContract(t *testing.T) {
	agents := []struct {
		got  AIAgentID
		want string
	}{
		{AIAgentIDGPTBot, "gptbot"},
		{AIAgentIDOAISearchBot, "oai-searchbot"},
		{AIAgentIDChatGPTUser, "chatgpt-user"},
		{AIAgentIDChatGPTAgent, "chatgpt-agent"},
		{AIAgentIDClaudeAgent, "claude-agent"},
		{AIAgentIDClaudeUser, "claude-user"},
		{AIAgentIDClaudeSearchBot, "claude-searchbot"},
		{AIAgentIDClaudeBot, "claudebot"},
		{AIAgentIDClaudeWeb, "claude-web"},
		{AIAgentIDAnthropicAI, "anthropic-ai"},
		{AIAgentIDGoogleAgent, "google-agent"},
		{AIAgentIDGoogleNotebookLM, "google-notebooklm"},
		{AIAgentIDGeminiDeepResearch, "gemini-deep-research"},
		{AIAgentIDGoogleCloudVertexBot, "google-cloudvertexbot"},
		{AIAgentIDPerplexityUser, "perplexity-user"},
		{AIAgentIDPerplexityBot, "perplexitybot"},
		{AIAgentIDMetaExternalFetcher, "meta-externalfetcher"},
		{AIAgentIDMetaExternalAgent, "meta-externalagent"},
		{AIAgentIDMetaWebIndexer, "meta-webindexer"},
		{AIAgentIDAmznUser, "amzn-user"},
		{AIAgentIDAmznSearchBot, "amzn-searchbot"},
		{AIAgentIDAmazonbot, "amazonbot"},
		{AIAgentIDMistralAIUser, "mistralai-user"},
		{AIAgentIDDuckAssistBot, "duckassistbot"},
		{AIAgentIDBytespider, "bytespider"},
		{AIAgentIDCCBot, "ccbot"},
		{AIAgentIDYouBot, "youbot"},
		{AIAgentIDDiffbot, "diffbot"},
		{AIAgentIDCohereAI, "cohere-ai"},
		{AIAgentIDTimpibot, "timpibot"},
		{AIAgentIDOmgili, "omgili"},
		{AIAgentIDImagesiftBot, "imagesiftbot"},
		{AIAgentIDAI2Bot, "ai2bot"},
		{AIAgentIDBrowserbase, "browserbase"},
		{AIAgentIDAnchorBrowser, "anchor-browser"},
	}
	providers := []struct {
		got  AIProvider
		want string
	}{
		{AIProviderOpenAI, "openai"},
		{AIProviderAnthropic, "anthropic"},
		{AIProviderGoogle, "google"},
		{AIProviderPerplexity, "perplexity"},
		{AIProviderMeta, "meta"},
		{AIProviderAmazon, "amazon"},
		{AIProviderMistralAI, "mistral-ai"},
		{AIProviderDuckDuckGo, "duckduckgo"},
		{AIProviderByteDance, "bytedance"},
		{AIProviderCommonCrawl, "common-crawl"},
		{AIProviderYouCom, "you-com"},
		{AIProviderDiffbot, "diffbot"},
		{AIProviderCohere, "cohere"},
		{AIProviderTimpi, "timpi"},
		{AIProviderWebzIO, "webz-io"},
		{AIProviderImageSift, "imagesift"},
		{AIProviderAllenInstituteForAI, "allen-institute-for-ai"},
		{AIProviderBrowserbase, "browserbase"},
		{AIProviderAnchorBrowser, "anchor-browser"},
	}

	var agentValues, providerValues []string
	for _, c := range agents {
		if string(c.got) != c.want {
			t.Errorf("agent constant %q, want %q", c.got, c.want)
		}
		agentValues = append(agentValues, string(c.got))
	}
	for _, c := range providers {
		if string(c.got) != c.want {
			t.Errorf("provider constant %q, want %q", c.got, c.want)
		}
		providerValues = append(providerValues, string(c.got))
	}

	raw, err := os.ReadFile(filepath.Join(contractDir, "openapi.json"))
	if err != nil {
		t.Fatalf("read openapi: %v", err)
	}
	type enumSchema struct {
		Enum []string `json:"enum"`
	}
	var spec struct {
		Paths map[string]map[string]struct {
			Parameters []struct {
				Name   string     `json:"name"`
				Schema enumSchema `json:"schema"`
			} `json:"parameters"`
		} `json:"paths"`
		Components struct {
			Schemas struct {
				AIAgentOut struct {
					Properties struct {
						ID       enumSchema `json:"id"`
						Provider enumSchema `json:"provider"`
					} `json:"properties"`
				} `json:"AIAgentOut"`
			} `json:"schemas"`
		} `json:"components"`
	}
	if err := json.Unmarshal(raw, &spec); err != nil {
		t.Fatalf("decode openapi: %v", err)
	}
	properties := spec.Components.Schemas.AIAgentOut.Properties
	sameSet(t, "AIAgentOut.id", agentValues, properties.ID.Enum)
	sameSet(t, "AIAgentOut.provider", providerValues, properties.Provider.Enum)

	params := map[string][]string{}
	for _, p := range spec.Paths["/api/v1/events"]["get"].Parameters {
		params[p.Name] = p.Schema.Enum
	}
	sameSet(t, "ai_agent", agentValues, params["ai_agent"])
	sameSet(t, "ai_provider", providerValues, params["ai_provider"])
}

func sameSet(t *testing.T, name string, got, want []string) {
	t.Helper()
	if len(want) == 0 {
		t.Errorf("%s: the contract declares no values", name)
		return
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("%s:\n constants %v\n contract  %v", name, got, want)
	}
}
