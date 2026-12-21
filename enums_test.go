package fingerly

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// The wire values are the server's own and permanent: a stored weight map and
// every customer's comparisons are keyed on them.
func TestEnumWireValues(t *testing.T) {
	cases := map[string]string{
		// Signal groups.
		string(SignalTor):                     "tor",
		string(SignalDatacenterProxy):         "datacenter_proxy",
		string(SignalResidentialProxy):        "residential_proxy",
		string(SignalVPN):                     "vpn",
		string(SignalIPBlocklist):             "ip_blocklist",
		string(SignalIPReputation):            "ip_reputation",
		string(SignalNetworkAnomaly):          "network_anomaly",
		string(SignalLocationSpoofing):        "location_spoofing",
		string(SignalIOSSimulator):            "ios_simulator",
		string(SignalAndroidEmulator):         "android_emulator",
		string(SignalVirtualMachine):          "virtual_machine",
		string(SignalJailbrokenDevice):        "jailbroken_device",
		string(SignalRootedDevice):            "rooted_device",
		string(SignalBootloaderUnlocked):      "bootloader_unlocked",
		string(SignalClonedApp):               "cloned_app",
		string(SignalDeviceFarm):              "device_farm",
		string(SignalMITMAttack):              "mitm_attack",
		string(SignalInstrumentationDetected): "instrumentation_detected",
		string(SignalBrowserTampering):        "browser_tampering",
		string(SignalFingerprintSuppressed):   "fingerprint_suppressed",
		string(SignalIdentityObfuscated):      "identity_obfuscated",
		string(SignalDeveloperTools):          "developer_tools",
		string(SignalRemoteControl):           "remote_control",
		string(SignalBot):                     "bot",
		string(SignalHighActivity):            "high_activity",
		string(SignalIncognitoMode):           "incognito_mode",
		string(SignalPrivacySettings):         "privacy_settings",
		string(SignalEmbeddedWebView):         "embedded_web_view",
		string(SignalActiveCall):              "active_call",
		string(SignalAttestationMissing):      "attestation_missing",
		string(SignalAttestationFailed):       "attestation_failed",
		string(SignalDeviceInconsistent):      "device_inconsistent",
		string(SignalReportIncomplete):        "report_incomplete",
		string(SignalCustomRootCA):            "custom_root_ca",
		string(SignalSecondaryUserProfile):    "secondary_user_profile",
		string(SignalPrivateProfile):          "private_profile",
		// Signals.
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
		string(SignalInstrumentation):                  "instrumentation",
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
		{string(StateReasonNoIPDatabase), "no-ip-database"},
		{string(StateReasonClientAddressUnusable), "client-address-unusable"},
		{string(StateReasonIPDatabaseNotLoaded), "ip-database-not-loaded"},
		{string(StateReasonIPDatabaseRecordUnreadable), "ip-database-record-unreadable"},
		{string(StateReasonNoEnricherConfigured), "no-enricher-configured"},
		{string(StateReasonUnknown), "unknown"},
		{string(AnonymityNetworkTor), "tor"},
		{string(AnonymityNetworkRelay), "relay"},
		{string(AnonymityNetworkVPN), "vpn"},
		{string(AnonymityNetworkProxy), "proxy"},
		{string(AnonymityNetworkHosting), "hosting"},
		{string(AnonymityNetworkNone), "none"},
		{string(CheckResultFound), "found"},
		{string(CheckResultNotFound), "not_found"},
		{string(CheckResultNotChecked), "not_checked"},
		{string(CheckReasonNoHistory), "no_history"},
		{string(CheckReasonLearning), "learning"},
		{string(CheckReasonNotInReport), "not_in_report"},
		{string(CheckReasonNotSupported), "not_supported"},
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
	raw, err := json.Marshal(eventObject(map[string]any{
		"environment":       "production",
		"device.platform":   "ios",
		"sdk.platform":      "react-native-ios",
		"network.anonymity": "relay",
		"risk":              map[string]any{"score": 9, "level": "high", "threshold": 8},
		"signals.bot": map[string]any{
			"result": "found", "confidence": "certain", "partial": false, "reason": nil,
			"fired": []any{
				map[string]any{"signal": "fingerprint_suppressed", "weight": 5, "confidence": "medium"},
				map[string]any{"signal": "signal_from_the_future", "weight": 1, "confidence": "certain"},
			},
		},
		"signals.tor": map[string]any{
			"result": "not_checked", "confidence": nil, "partial": false, "reason": "reason_from_the_future", "fired": []any{},
		},
		"state":        "unavailable",
		"state_reason": "reason_from_the_future",
	}))
	if err != nil {
		t.Fatal(err)
	}
	var event EventObject
	if err := json.Unmarshal(raw, &event); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if event.State != EventStateUnavailable || event.Environment != EnvironmentProduction ||
		event.Device.Platform != RiskPlatformIOS || event.SDK.Platform != SDKPlatformReactNativeIOS ||
		*event.Network.Anonymity != AnonymityNetworkRelay || event.Risk.Level != SuspectLevelHigh ||
		*event.StateReason != "reason_from_the_future" {
		t.Errorf("unexpected event fields: %+v", event)
	}
	bot := event.Signals.Bot
	if *bot.Confidence != "certain" || bot.Fired[0].Signal != SignalFingerprintSuppressed ||
		*bot.Fired[0].Confidence != ConfidenceMedium {
		t.Errorf("bot = %+v", bot)
	}
	if bot.Fired[1].Signal != "signal_from_the_future" || *bot.Fired[1].Confidence != "certain" {
		t.Errorf("unknown values were not kept: %+v", bot.Fired[1])
	}
	if tor := event.Signals.Tor; tor.Result != CheckResultNotChecked || *tor.Reason != "reason_from_the_future" {
		t.Errorf("tor = %+v", tor)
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

// Each closed set the API document declares on the event object, the refusal
// and the webhook envelope is one this release names: a value the server
// adds fails here until its constant is added.
func TestEventEnumsMatchTheAPIDocument(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(contractDir, "openapi.json"))
	if err != nil {
		t.Fatalf("read openapi: %v", err)
	}
	var spec struct {
		Components struct {
			Schemas map[string]struct {
				Properties map[string]struct {
					Enum []any `json:"enum"`
				} `json:"properties"`
			} `json:"schemas"`
		} `json:"components"`
	}
	if err := json.Unmarshal(raw, &spec); err != nil {
		t.Fatalf("decode openapi: %v", err)
	}
	strs := func(values ...string) []string { return values }
	signals := []string{}
	for _, s := range allSignals {
		signals = append(signals, string(s))
	}
	for _, c := range []struct {
		schema, property string
		names            []string
	}{
		{"EventObject", "environment", strs(string(EnvironmentProduction), string(EnvironmentStaging), string(EnvironmentDevelopment))},
		{"EventObject", "state", strs(string(EventStateEnriched), string(EventStateUnavailable))},
		{"EventObject", "state_reason", strs(string(StateReasonNoIPDatabase), string(StateReasonClientAddressUnusable),
			string(StateReasonIPDatabaseNotLoaded), string(StateReasonIPDatabaseRecordUnreadable),
			string(StateReasonNoEnricherConfigured), string(StateReasonUnknown))},
		{"EventVisitor", "kind", strs(string(VisitorKindHuman), string(VisitorKindAIBot), string(VisitorKindAutomation), string(VisitorKindSearchCrawler))},
		{"EventRisk", "level", strs(string(SuspectLevelLow), string(SuspectLevelMedium), string(SuspectLevelHigh))},
		{"EventSignalGroup", "result", strs(string(CheckResultFound), string(CheckResultNotFound), string(CheckResultNotChecked))},
		{"EventSignalGroup", "confidence", strs(string(ConfidenceLow), string(ConfidenceMedium), string(ConfidenceHigh))},
		{"EventSignalGroup", "reason", strs(string(CheckReasonNoHistory), string(CheckReasonLearning), string(CheckReasonNotInReport), string(CheckReasonNotSupported))},
		{"EventFiredSignal", "confidence", strs(string(ConfidenceLow), string(ConfidenceMedium), string(ConfidenceHigh))},
		{"EventFiredSignal", "signal", signals},
		{"EventDevice", "platform", strs(string(RiskPlatformWeb), string(RiskPlatformAndroid), string(RiskPlatformIOS))},
		{"EventDevice", "kind", strs(string(DeviceKindDesktop), string(DeviceKindMobile), string(DeviceKindTablet), string(DeviceKindServer))},
		{"EventDevice", "os", strs(string(OSAndroid), string(OSChromeOS), string(OSIOS), string(OSLinux), string(OSMacOS), string(OSWindows))},
		{"EventSDK", "platform", strs(string(SDKPlatformWeb), string(SDKPlatformIOS), string(SDKPlatformAndroid),
			string(SDKPlatformReactNativeIOS), string(SDKPlatformReactNativeAndroid), string(SDKPlatformFlutterIOS),
			string(SDKPlatformFlutterAndroid), string(SDKPlatformLynxIOS), string(SDKPlatformLynxAndroid))},
		{"EventNetwork", "anonymity", strs(string(AnonymityNetworkTor), string(AnonymityNetworkRelay), string(AnonymityNetworkVPN),
			string(AnonymityNetworkProxy), string(AnonymityNetworkHosting), string(AnonymityNetworkNone))},
		{"EventAIVerification", "method", strs(string(AIVerificationSignature), string(AIVerificationIPList), string(AIVerificationReverseDNS), string(AIVerificationNone))},
		{"EventAIVerification", "result", strs(string(AIVerificationPass), string(AIVerificationFail), string(AIVerificationNotAttempted))},
		{"EventAI", "purpose", strs(string(AIPurposeTraining), string(AIPurposeSearch), string(AIPurposeUserFetch), string(AIPurposeAgent))},
		{"EventAI", "runtime", strs(string(AIRuntimeProviderCloud), string(AIRuntimeHostedBrowser), string(AIRuntimeUserDevice))},
	} {
		schema, ok := spec.Components.Schemas[c.schema]
		if !ok {
			t.Errorf("no %s schema", c.schema)
			continue
		}
		var declared []string
		for _, value := range schema.Properties[c.property].Enum {
			if s, ok := value.(string); ok {
				declared = append(declared, s)
			}
		}
		sort.Strings(declared)
		names := append([]string(nil), c.names...)
		sort.Strings(names)
		if strings.Join(declared, ",") != strings.Join(names, ",") {
			t.Errorf("%s.%s:\n constants %v\n contract  %v", c.schema, c.property, names, declared)
		}
	}

	// The refusal reasons the document declares all have a constant.
	have := map[string]bool{}
	for _, r := range []RefusalReason{RefusalExpiredKey, RefusalRevokedKey, RefusalOriginNotAllowed,
		RefusalSecretKeyInApp, RefusalAppNotConfigured, RefusalAppNotAllowed, RefusalOrganizationSuspended,
		RefusalBillingBlocked, RefusalNoCredit, RefusalRateLimited} {
		have[string(r)] = true
	}
	for _, value := range spec.Components.Schemas["Refusal"].Properties["reason"].Enum {
		if !have[value.(string)] {
			t.Errorf("Refusal.reason %q has no constant", value)
		}
	}
}

// allSignals is every signal an EventFiredSignal can name: the signals, and
// the groups that are also a signal.
var allSignals = []Signal{
	SignalIncognito, SignalPrivateRecurrence, SignalTampering, SignalAntidetectBrowser, SignalAutomation,
	SignalFetchMetadataMissing, SignalWebTicketMissing, SignalWebTicketInvalid, SignalBadBot, SignalAISpoofed,
	SignalDeviceFarm, SignalHighActivity, SignalVirtualMachine, SignalFingerprintSuppressed,
	SignalIdentityObfuscated, SignalEmbeddedWebView, SignalPrivacySettings, SignalRemoteControl,
	SignalDeveloperTools, SignalGeoMismatch, SignalDeviceInconsistent, SignalReportIncomplete,
	SignalVPNPublic, SignalVPNOSMismatch, SignalVPNRelay, SignalVPNLowConfidence, SignalVPNMediumConfidence,
	SignalVPNHighConfidence, SignalTor, SignalProxy, SignalResidentialProxy, SignalResidentialProxyLowConfidence,
	SignalResidentialProxyMediumConfidence, SignalResidentialProxyHighConfidence, SignalIPBlocklistEmailSpam,
	SignalIPBlocklistAttackSource, SignalIPAbuser, SignalDatacenterIP, SignalBogonIP, SignalAnycastIP,
	SignalEmulator, SignalRootApps, SignalBootloaderUnlocked, SignalAppCloner, SignalPlayDeviceIntegrityFailed,
	SignalPlayAppUnrecognized, SignalDeviceActivityHigh, SignalDeviceActivityVeryHigh, SignalInstrumentation,
	SignalMITMAttack, SignalActiveCall, SignalAttestationFailed, SignalAttestationMissing,
	SignalAttestationDowngrade, SignalProbeErrors, SignalCustomRootCA, SignalSecondaryUserProfile,
	SignalPrivateProfile, SignalVPNMobile, SignalJailbreak, SignalSimulator, SignalRepeatedReinstall,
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
