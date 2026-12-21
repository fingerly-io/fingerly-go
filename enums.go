package fingerly

// The closed string sets the API reports, as named types.
//
// Each type is a string, so a value decoded from the API is kept exactly as it
// arrived: one this build has no constant for, because the server added it
// later, decodes and compares like any other. Compare against the constants
// rather than against string literals:
//
//	if event.SuspectLevel == fingerly.SuspectLevelHigh { /* ... */ }
//
// An untyped literal still compiles against these types; a variable of type
// string needs a conversion, such as fingerly.Signal(name).

// Signal is a signal group or signal identifier. EventSignals is keyed by
// group, such as SignalVPN, the name a console shows, and each
// EventFiredSignal names the signal that counted in its group, such as
// SignalVPNPublic. Some names, such as SignalDeviceFarm, are both a group and
// a signal, so one type serves both.
type Signal string

// Signal groups, the keys of EventSignals.
const (
	SignalTor                     Signal = "tor"
	SignalDatacenterProxy         Signal = "datacenter_proxy"
	SignalResidentialProxy        Signal = "residential_proxy"
	SignalVPN                     Signal = "vpn"
	SignalIPBlocklist             Signal = "ip_blocklist"
	SignalIPReputation            Signal = "ip_reputation"
	SignalNetworkAnomaly          Signal = "network_anomaly"
	SignalLocationSpoofing        Signal = "location_spoofing"
	SignalIOSSimulator            Signal = "ios_simulator"
	SignalAndroidEmulator         Signal = "android_emulator"
	SignalVirtualMachine          Signal = "virtual_machine"
	SignalJailbrokenDevice        Signal = "jailbroken_device"
	SignalRootedDevice            Signal = "rooted_device"
	SignalBootloaderUnlocked      Signal = "bootloader_unlocked"
	SignalClonedApp               Signal = "cloned_app"
	SignalDeviceFarm              Signal = "device_farm"
	SignalMITMAttack              Signal = "mitm_attack"
	SignalInstrumentationDetected Signal = "instrumentation_detected"
	SignalBrowserTampering        Signal = "browser_tampering"
	SignalFingerprintSuppressed   Signal = "fingerprint_suppressed"
	SignalIdentityObfuscated      Signal = "identity_obfuscated"
	SignalDeveloperTools          Signal = "developer_tools"
	SignalRemoteControl           Signal = "remote_control"
	SignalBot                     Signal = "bot"
	SignalHighActivity            Signal = "high_activity"
	SignalIncognitoMode           Signal = "incognito_mode"
	SignalPrivacySettings         Signal = "privacy_settings"
	SignalEmbeddedWebView         Signal = "embedded_web_view"
	SignalActiveCall              Signal = "active_call"
	SignalAttestationMissing      Signal = "attestation_missing"
	SignalAttestationFailed       Signal = "attestation_failed"
	SignalDeviceInconsistent      Signal = "device_inconsistent"
	SignalReportIncomplete        Signal = "report_incomplete"
	SignalCustomRootCA            Signal = "custom_root_ca"
	SignalSecondaryUserProfile    Signal = "secondary_user_profile"
	SignalPrivateProfile          Signal = "private_profile"
)

// Signals, reported on EventFiredSignal.Signal and an archived
// EventRiskReport. A group above whose name is also a signal, such as
// SignalTor or SignalDeviceFarm, is not repeated here.
const (
	SignalProxy                            Signal = "proxy"
	SignalDatacenterIP                     Signal = "datacenter_ip"
	SignalResidentialProxyLowConfidence    Signal = "residential_proxy_low_confidence"
	SignalResidentialProxyMediumConfidence Signal = "residential_proxy_medium_confidence"
	SignalResidentialProxyHighConfidence   Signal = "residential_proxy_high_confidence"
	SignalVPNPublic                        Signal = "vpn_public"
	SignalVPNRelay                         Signal = "vpn_relay"
	SignalVPNMobile                        Signal = "vpn_mobile"
	SignalVPNOSMismatch                    Signal = "vpn_os_mismatch"
	SignalVPNLowConfidence                 Signal = "vpn_low_confidence"
	SignalVPNMediumConfidence              Signal = "vpn_medium_confidence"
	SignalVPNHighConfidence                Signal = "vpn_high_confidence"
	SignalIPBlocklistEmailSpam             Signal = "ip_blocklist_email_spam"
	SignalIPBlocklistAttackSource          Signal = "ip_blocklist_attack_source"
	SignalIPAbuser                         Signal = "ip_abuser"
	SignalBogonIP                          Signal = "bogon_ip"
	SignalAnycastIP                        Signal = "anycast_ip"
	SignalGeoMismatch                      Signal = "geo_mismatch"
	SignalSimulator                        Signal = "simulator"
	SignalEmulator                         Signal = "emulator"
	SignalJailbreak                        Signal = "jailbreak"
	SignalRootApps                         Signal = "root_apps"
	SignalPlayDeviceIntegrityFailed        Signal = "play_device_integrity_failed"
	SignalAppCloner                        Signal = "app_cloner"
	SignalPlayAppUnrecognized              Signal = "play_app_unrecognized"
	SignalRepeatedReinstall                Signal = "repeated_reinstall"
	SignalDeviceActivityHigh               Signal = "device_activity_high"
	SignalDeviceActivityVeryHigh           Signal = "device_activity_very_high"
	SignalInstrumentation                  Signal = "instrumentation"
	SignalTampering                        Signal = "tampering"
	SignalAntidetectBrowser                Signal = "antidetect_browser"
	SignalAutomation                       Signal = "automation"
	SignalBadBot                           Signal = "bad_bot"
	SignalAISpoofed                        Signal = "ai_spoofed"
	SignalFetchMetadataMissing             Signal = "fetch_metadata_missing"
	SignalWebTicketMissing                 Signal = "web_ticket_missing"
	SignalWebTicketInvalid                 Signal = "web_ticket_invalid"
	SignalIncognito                        Signal = "incognito"
	SignalPrivateRecurrence                Signal = "private_recurrence"
	SignalAttestationDowngrade             Signal = "attestation_downgrade"
	SignalProbeErrors                      Signal = "probe_errors"
)

// SuspectLevel is the band a suspect score falls into.
type SuspectLevel string

const (
	SuspectLevelLow    SuspectLevel = "low"
	SuspectLevelMedium SuspectLevel = "medium"
	SuspectLevelHigh   SuspectLevel = "high"
)

// Confidence is how sure one detection is.
type Confidence string

const (
	ConfidenceLow    Confidence = "low"
	ConfidenceMedium Confidence = "medium"
	ConfidenceHigh   Confidence = "high"
)

// CheckResult is the answer one group's check gives on an event.
type CheckResult string

const (
	// CheckResultFound means at least one of the group's signals counts on
	// this event; EventSignalGroup.Confidence says how sure it is.
	CheckResultFound CheckResult = "found"
	// CheckResultNotFound means the group was checked and none of its signals
	// counts. It does not prove the group absent, and EventSignalGroup.Partial
	// marks an answer some of whose signals could not run.
	CheckResultNotFound CheckResult = "not_found"
	// CheckResultNotChecked means the group could not be checked on this
	// event; EventSignalGroup.Reason says why.
	CheckResultNotChecked CheckResult = "not_checked"
)

// CheckReason says why a group was not checked. The server may add reasons,
// so a value with no constant here decodes and is kept as it arrived.
type CheckReason string

const (
	// CheckReasonNoHistory means the check needs the visitor's or address's
	// request history, and none could be read for this event.
	CheckReasonNoHistory CheckReason = "no_history"
	// CheckReasonLearning means the check needs a learned baseline, and the
	// project's baseline is not active yet.
	CheckReasonLearning CheckReason = "learning"
	// CheckReasonNotInReport means the evidence the check needs is not in
	// this event, such as an embedded or missing report.
	CheckReasonNotInReport CheckReason = "not_in_report"
	// CheckReasonNotSupported means Fingerly does not run the check on this
	// platform yet.
	CheckReasonNotSupported CheckReason = "not_supported"
)

// AttestationState is the server's single verdict on a native event's
// hardware evidence.
type AttestationState string

const (
	AttestationStateAttested    AttestationState = "attested"
	AttestationStateNotAttested AttestationState = "not_attested"
	AttestationStateFailed      AttestationState = "failed"
)

// AttestationStatus is the detail behind an AttestationState.
type AttestationStatus string

const (
	AttestationStatusVerified      AttestationStatus = "verified"
	AttestationStatusIndeterminate AttestationStatus = "indeterminate"
	AttestationStatusInvalid       AttestationStatus = "invalid"
	AttestationStatusAbsent        AttestationStatus = "absent"
	AttestationStatusUnconfigured  AttestationStatus = "unconfigured"
)

// AttestSkippedReason is the app's own reason for sending no hardware
// attestation. Diagnostic only: it never lowers the score.
type AttestSkippedReason string

const (
	// AttestSkippedNotOffered means the challenge offered no attestation: on iOS
	// the SDK key has no Apple app ID for App Attest, on Android the app's
	// transport returned no challenge offer.
	AttestSkippedNotOffered AttestSkippedReason = "not_offered"
	// AttestSkippedUnsupported means the device cannot make an attested key: App
	// Attest is not supported on the iOS device, or Android is older than 7.0
	// (API 24).
	AttestSkippedUnsupported AttestSkippedReason = "unsupported"
	// AttestSkippedChallengeUnavailable means there was no usable challenge
	// ticket: the challenge request failed, or on Android the ticket it
	// returned was malformed.
	AttestSkippedChallengeUnavailable AttestSkippedReason = "challenge_unavailable"
	// AttestSkippedKeyError means the platform key store failed to create, attest
	// or sign with the key, or on Android the stored key record could not be
	// read.
	AttestSkippedKeyError AttestSkippedReason = "key_error"
	// AttestSkippedTimeout means attestation did not finish in time: a key store
	// call ran past its budget, or another identification held the
	// attestation step too long.
	AttestSkippedTimeout AttestSkippedReason = "timeout"
	// AttestSkippedBackoff means the server rejected a new key from this install
	// (on iOS, also when it asked for a replacement), and the SDK is waiting
	// out a backoff before it registers another.
	AttestSkippedBackoff AttestSkippedReason = "backoff"
	// AttestSkippedInstallUnavailable means the report has no usable install ID,
	// or on iOS the stored key record could not be read or saved.
	AttestSkippedInstallUnavailable AttestSkippedReason = "install_unavailable"
)

// EventState says whether an event was enriched.
type EventState string

const (
	// EventStatePending is accepted and not written yet. A read answers it
	// with ErrEventPending rather than an event, so an EventObject is never in
	// it.
	EventStatePending EventState = "pending"
	// EventStateEnriched is an event whose network lookup ran.
	EventStateEnriched EventState = "enriched"
	// EventStateUnavailable is an event whose network lookup could not run;
	// EventObject.StateReason says why.
	EventStateUnavailable EventState = "unavailable"
)

// StateReason says why an event is unavailable, as a short stable token. The
// server may add reasons, so a value with no constant here decodes and is
// kept as it arrived.
type StateReason string

const (
	// StateReasonNoIPDatabase means no address database was available.
	StateReasonNoIPDatabase StateReason = "no-ip-database"
	// StateReasonClientAddressUnusable means the request's address could not
	// be used.
	StateReasonClientAddressUnusable StateReason = "client-address-unusable"
	// StateReasonIPDatabaseNotLoaded means the address database was not
	// loaded yet.
	StateReasonIPDatabaseNotLoaded StateReason = "ip-database-not-loaded"
	// StateReasonIPDatabaseRecordUnreadable means the address's record could
	// not be read.
	StateReasonIPDatabaseRecordUnreadable StateReason = "ip-database-record-unreadable"
	// StateReasonNoEnricherConfigured means no address lookup was configured.
	StateReasonNoEnricherConfigured StateReason = "no-enricher-configured"
	// StateReasonUnknown means the lookup failed for another reason.
	StateReasonUnknown StateReason = "unknown"
)

// AnonymityNetwork is the kind of anonymizing network an address belongs to,
// the value of EventNetwork.Anonymity.
type AnonymityNetwork string

const (
	AnonymityNetworkTor     AnonymityNetwork = "tor"
	AnonymityNetworkRelay   AnonymityNetwork = "relay"
	AnonymityNetworkVPN     AnonymityNetwork = "vpn"
	AnonymityNetworkProxy   AnonymityNetwork = "proxy"
	AnonymityNetworkHosting AnonymityNetwork = "hosting"
	// AnonymityNetworkNone is an ordinary address, which is most of them.
	AnonymityNetworkNone AnonymityNetwork = "none"
)

// VisitorKind is what sort of client made a request.
type VisitorKind string

const (
	VisitorKindHuman         VisitorKind = "human"
	VisitorKindAIBot         VisitorKind = "ai_bot"
	VisitorKindAutomation    VisitorKind = "automation"
	VisitorKindSearchCrawler VisitorKind = "search_crawler"
	// VisitorKindUnknown is only in an agent sightings answer: a request the
	// server could not use; TTL 0, never remembered. An event never carries
	// it.
	VisitorKindUnknown VisitorKind = "unknown"
)

// AIPurpose is what an AI agent's operator says its traffic is for.
type AIPurpose string

const (
	// AIPurposeTraining is collecting content to train models.
	AIPurposeTraining AIPurpose = "training"
	// AIPurposeSearch is indexing for an AI answer or search product.
	AIPurposeSearch AIPurpose = "search"
	// AIPurposeUserFetch is reading a page a person asked an assistant to read.
	AIPurposeUserFetch AIPurpose = "user_fetch"
	// AIPurposeAgent is driving a browser on a person's behalf.
	AIPurposeAgent AIPurpose = "agent"
)

// AIAgentID is the fixed identifier of one AI agent, such as
// AIAgentIDChatGPTAgent. Code compares EventAI.ID against it, never
// EventAI.Name, which is display text. It names a claim, not a verified
// identity: a decision to let an agent in also checks that
// EventAI.Verification.Result is AIVerificationPass.
type AIAgentID string

// AI agent identifiers, in catalogue order, grouped by provider.
const (
	AIAgentIDGPTBot               AIAgentID = "gptbot"
	AIAgentIDOAISearchBot         AIAgentID = "oai-searchbot"
	AIAgentIDChatGPTUser          AIAgentID = "chatgpt-user"
	AIAgentIDChatGPTAgent         AIAgentID = "chatgpt-agent"
	AIAgentIDClaudeAgent          AIAgentID = "claude-agent"
	AIAgentIDClaudeUser           AIAgentID = "claude-user"
	AIAgentIDClaudeSearchBot      AIAgentID = "claude-searchbot"
	AIAgentIDClaudeBot            AIAgentID = "claudebot"
	AIAgentIDClaudeWeb            AIAgentID = "claude-web"
	AIAgentIDAnthropicAI          AIAgentID = "anthropic-ai"
	AIAgentIDGoogleAgent          AIAgentID = "google-agent"
	AIAgentIDGoogleNotebookLM     AIAgentID = "google-notebooklm"
	AIAgentIDGeminiDeepResearch   AIAgentID = "gemini-deep-research"
	AIAgentIDGoogleCloudVertexBot AIAgentID = "google-cloudvertexbot"
	AIAgentIDPerplexityUser       AIAgentID = "perplexity-user"
	AIAgentIDPerplexityBot        AIAgentID = "perplexitybot"
	AIAgentIDMetaExternalFetcher  AIAgentID = "meta-externalfetcher"
	AIAgentIDMetaExternalAgent    AIAgentID = "meta-externalagent"
	AIAgentIDMetaWebIndexer       AIAgentID = "meta-webindexer"
	AIAgentIDAmznUser             AIAgentID = "amzn-user"
	AIAgentIDAmznSearchBot        AIAgentID = "amzn-searchbot"
	AIAgentIDAmazonbot            AIAgentID = "amazonbot"
	AIAgentIDMistralAIUser        AIAgentID = "mistralai-user"
	AIAgentIDDuckAssistBot        AIAgentID = "duckassistbot"
	AIAgentIDBytespider           AIAgentID = "bytespider"
	AIAgentIDCCBot                AIAgentID = "ccbot"
	AIAgentIDYouBot               AIAgentID = "youbot"
	AIAgentIDDiffbot              AIAgentID = "diffbot"
	AIAgentIDCohereAI             AIAgentID = "cohere-ai"
	AIAgentIDTimpibot             AIAgentID = "timpibot"
	AIAgentIDOmgili               AIAgentID = "omgili"
	AIAgentIDImagesiftBot         AIAgentID = "imagesiftbot"
	AIAgentIDAI2Bot               AIAgentID = "ai2bot"
	AIAgentIDBrowserbase          AIAgentID = "browserbase"
	AIAgentIDAnchorBrowser        AIAgentID = "anchor-browser"
)

// AIProvider is the fixed identifier of the company that operates an AI
// agent, such as AIProviderOpenAI. Code compares EventAI.Provider against it,
// never EventAI.ProviderName, which is display text.
type AIProvider string

// AI agent provider identifiers, in catalogue order.
const (
	AIProviderOpenAI              AIProvider = "openai"
	AIProviderAnthropic           AIProvider = "anthropic"
	AIProviderGoogle              AIProvider = "google"
	AIProviderPerplexity          AIProvider = "perplexity"
	AIProviderMeta                AIProvider = "meta"
	AIProviderAmazon              AIProvider = "amazon"
	AIProviderMistralAI           AIProvider = "mistral-ai"
	AIProviderDuckDuckGo          AIProvider = "duckduckgo"
	AIProviderByteDance           AIProvider = "bytedance"
	AIProviderCommonCrawl         AIProvider = "common-crawl"
	AIProviderYouCom              AIProvider = "you-com"
	AIProviderDiffbot             AIProvider = "diffbot"
	AIProviderCohere              AIProvider = "cohere"
	AIProviderTimpi               AIProvider = "timpi"
	AIProviderWebzIO              AIProvider = "webz-io"
	AIProviderImageSift           AIProvider = "imagesift"
	AIProviderAllenInstituteForAI AIProvider = "allen-institute-for-ai"
	AIProviderBrowserbase         AIProvider = "browserbase"
	AIProviderAnchorBrowser       AIProvider = "anchor-browser"
)

// AIRuntime is where an AI agent runs.
type AIRuntime string

const (
	// AIRuntimeProviderCloud is the operator's own infrastructure.
	AIRuntimeProviderCloud AIRuntime = "provider_cloud"
	// AIRuntimeHostedBrowser is a third party's cloud browser.
	AIRuntimeHostedBrowser AIRuntime = "hosted_browser"
	// AIRuntimeUserDevice is a person's own browser.
	AIRuntimeUserDevice AIRuntime = "user_device"
)

// AIVerificationMethod names which check confirmed an AI agent's claimed
// identity.
type AIVerificationMethod string

const (
	// AIVerificationSignature is the method value "signature".
	AIVerificationSignature AIVerificationMethod = "signature"
	// AIVerificationIPList is the method value "ip_list".
	AIVerificationIPList AIVerificationMethod = "ip_list"
	// AIVerificationReverseDNS is the method value "reverse_dns".
	AIVerificationReverseDNS AIVerificationMethod = "reverse_dns"
	// AIVerificationNone means no check confirmed it.
	AIVerificationNone AIVerificationMethod = "none"
)

// AIVerificationResult is whether an AI agent's claimed identity was
// confirmed.
type AIVerificationResult string

const (
	// AIVerificationPass means it was confirmed to come from the operator it
	// names.
	AIVerificationPass AIVerificationResult = "pass"
	// AIVerificationFail means the name is borrowed: the request did not come
	// from that operator.
	AIVerificationFail AIVerificationResult = "fail"
	// AIVerificationNotAttempted means it could not be confirmed; the name is
	// only the client's claim.
	AIVerificationNotAttempted AIVerificationResult = "not_attempted"
)

// Environment is the deployment an event was recorded in, set by the key
// that submitted it.
type Environment string

const (
	EnvironmentProduction  Environment = "production"
	EnvironmentStaging     Environment = "staging"
	EnvironmentDevelopment Environment = "development"
)

// RiskPlatform is the platform a report came from, EventDevice.Platform, and
// the scoring profile an archived EventRiskReport was scored under. It is
// coarser than the SDK platform: a React Native app on iOS is RiskPlatformIOS.
type RiskPlatform string

const (
	RiskPlatformWeb     RiskPlatform = "web"
	RiskPlatformIOS     RiskPlatform = "ios"
	RiskPlatformAndroid RiskPlatform = "android"
)

// RiskSource says which risk profile scored an event.
type RiskSource string

const (
	// RiskSourceKey is the SDK key's own profile.
	RiskSourceKey RiskSource = "key"
	// RiskSourceOrganization is the organization's profile.
	RiskSourceOrganization RiskSource = "organization"
	// RiskSourceDefault is the weights the platform ships with.
	RiskSourceDefault RiskSource = "default"
)

// WebhookEventType is the Type of a webhook delivery.
type WebhookEventType string

const (
	WebhookIdentificationCompleted WebhookEventType = "identification.completed"
	WebhookIdentificationRefused   WebhookEventType = "identification.refused"
	WebhookVisitorSuspect          WebhookEventType = "visitor.suspect"
	WebhookBillingStatusChanged    WebhookEventType = "billing.status_changed"
	WebhookUsageDailySettled       WebhookEventType = "usage.daily_settled"
	// WebhookTest is sent when a test delivery is requested for one endpoint.
	// Nobody subscribes to it.
	WebhookTest WebhookEventType = "webhook.test"
)

// WebhookEnvironment is the Environment of a webhook delivery: live for
// production keys, test for every other environment.
type WebhookEnvironment string

const (
	WebhookEnvironmentLive WebhookEnvironment = "live"
	WebhookEnvironmentTest WebhookEnvironment = "test"
)

// The browsers EventDeviceAgent.Name can name, as plain strings. That field also names
// apps, crawlers, AI agents and tools, so it is not a closed set: compare
// with these and let any other value through.
const (
	BrowserBrave = "Brave"
	// BrowserChrome: Chrome, and a browser that names itself nowhere, such as
	// Vivaldi by default.
	BrowserChrome     = "Chrome"
	BrowserDuckDuckGo = "DuckDuckGo"
	BrowserEdge       = "Edge"
	// BrowserFirefox: Firefox, and Tor Browser on Android, which presents itself as Firefox.
	BrowserFirefox         = "Firefox"
	BrowserOpera           = "Opera"
	BrowserSafari          = "Safari"
	BrowserSamsungInternet = "Samsung Internet"
	// BrowserTor: Tor Browser. Its version is that of the Firefox it is built
	// on.
	BrowserTor = "Tor Browser"
	// BrowserVivaldi: Vivaldi, when its user lets it name itself.
	BrowserVivaldi = "Vivaldi"
	BrowserYandex  = "Yandex Browser"
)

// OperatingSystem is an operating system EventDevice.OS can name, without a
// release.
type OperatingSystem string

const (
	OSAndroid  OperatingSystem = "Android"
	OSChromeOS OperatingSystem = "ChromeOS"
	// OSIOS: iOS and iPadOS.
	OSIOS   OperatingSystem = "iOS"
	OSLinux OperatingSystem = "Linux"
	// OSMacOS: macOS. An iPad asking for desktop sites also says macOS.
	OSMacOS   OperatingSystem = "macOS"
	OSWindows OperatingSystem = "Windows"
)

// SDKPlatform is an SDK EventSDK.Platform can name. It is finer than
// EventDevice.Platform: a Flutter app on iOS comes from RiskPlatformIOS.
type SDKPlatform string

const (
	// SDKPlatformWeb is the browser SDK, and the framework packages built on
	// it.
	SDKPlatformWeb SDKPlatform = "web"
	// SDKPlatformIOS is the iOS SDK.
	SDKPlatformIOS SDKPlatform = "ios"
	// SDKPlatformAndroid is the Android SDK.
	SDKPlatformAndroid SDKPlatform = "android"
	// SDKPlatformReactNativeIOS: React Native on iOS.
	SDKPlatformReactNativeIOS SDKPlatform = "react-native-ios"
	// SDKPlatformReactNativeAndroid: React Native on Android.
	SDKPlatformReactNativeAndroid SDKPlatform = "react-native-android"
	// SDKPlatformFlutterIOS: Flutter on iOS.
	SDKPlatformFlutterIOS SDKPlatform = "flutter-ios"
	// SDKPlatformFlutterAndroid: Flutter on Android.
	SDKPlatformFlutterAndroid SDKPlatform = "flutter-android"
	// SDKPlatformLynxIOS: Lynx on iOS.
	SDKPlatformLynxIOS SDKPlatform = "lynx-ios"
	// SDKPlatformLynxAndroid: Lynx on Android.
	SDKPlatformLynxAndroid SDKPlatform = "lynx-android"
)

// DeviceKind is what the fingerprint was taken on.
type DeviceKind string

const (
	// DeviceKindDesktop is a desktop or laptop.
	DeviceKindDesktop DeviceKind = "desktop"
	// DeviceKindMobile is a phone.
	DeviceKindMobile DeviceKind = "mobile"
	// DeviceKindTablet is a tablet.
	DeviceKindTablet DeviceKind = "tablet"
	// DeviceKindServer is a client with no device at all.
	DeviceKindServer DeviceKind = "server"
)

// RefusalReason says why identify requests were refused: Refusal.Reason, in
// an identification.refused webhook.
type RefusalReason string

const (
	// RefusalExpiredKey: the key has expired.
	RefusalExpiredKey RefusalReason = "expired_key"
	// RefusalRevokedKey: the key was revoked.
	RefusalRevokedKey RefusalReason = "revoked_key"
	// RefusalOriginNotAllowed: the site is not among the key's allowed
	// origins.
	RefusalOriginNotAllowed RefusalReason = "origin_not_allowed"
	// RefusalSecretKeyInApp: a secret key was sent from a mobile app.
	RefusalSecretKeyInApp RefusalReason = "secret_key_in_app"
	// RefusalAppNotConfigured: the production key names no app for the
	// platform.
	RefusalAppNotConfigured RefusalReason = "app_not_configured"
	// RefusalAppNotAllowed: the app is not among the key's allowed apps.
	RefusalAppNotAllowed RefusalReason = "app_not_allowed"
	// RefusalOrganizationSuspended: the organization is suspended or closed.
	RefusalOrganizationSuspended RefusalReason = "organization_suspended"
	// RefusalBillingBlocked: billing is blocked.
	RefusalBillingBlocked RefusalReason = "billing_blocked"
	// RefusalNoCredit: the organization is out of credit.
	RefusalNoCredit RefusalReason = "no_credit"
	// RefusalRateLimited: a rate limit was exceeded; scope says which.
	RefusalRateLimited RefusalReason = "rate_limited"
)

// RateLimitScope names the limit that refused a request:
// APIError.RateLimitScope, and Refusal.Scope in an identification.refused
// webhook for rate_limited.
type RateLimitScope string

const (
	// RateLimitScopeKey is the key's own limit.
	RateLimitScopeKey RateLimitScope = "key"
	// RateLimitScopeOrganization is the organization's limit.
	RateLimitScopeOrganization RateLimitScope = "organization"
	// RateLimitScopeOrganizationNonproduction is the organization's limit on
	// staging and development traffic together.
	RateLimitScopeOrganizationNonproduction RateLimitScope = "organization_nonproduction"
	// RateLimitScopeOrganizationReserve: the share of the organization's limit
	// that is kept for production.
	RateLimitScopeOrganizationReserve RateLimitScope = "organization_reserve"
	// RateLimitScopeProjectShare is the project's share of the organization's
	// limit.
	RateLimitScopeProjectShare RateLimitScope = "project_share"
	// RateLimitScopeAddress is one visitor address sending too fast with a
	// public key.
	RateLimitScopeAddress RateLimitScope = "address"
	// RateLimitScopeDaily is the organization's daily allowance, renewed at
	// the next UTC day. Only agent sightings have one.
	RateLimitScopeDaily RateLimitScope = "daily"
)

// BillingStatus is an organization's billing status: previous_status and
// current_status of a billing.status_changed webhook.
type BillingStatus string

const (
	// BillingStatusFree is no payment method on file. Traffic is paid from
	// credit.
	BillingStatusFree BillingStatus = "free"
	// BillingStatusActive: a payment method is on file.
	BillingStatusActive BillingStatus = "active"
	// BillingStatusPastDue: a payment failed. Traffic is still accepted.
	BillingStatusPastDue BillingStatus = "past_due"
	// BillingStatusBlocked: identify requests are refused.
	BillingStatusBlocked BillingStatus = "blocked"
)
