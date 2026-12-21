package fingerly

import (
	"encoding/json"
	"time"
)

// Attestation is the platform-neutral hardware attestation verdict inside an
// archived event document.
type Attestation struct {
	// State is AttestationStateAttested, AttestationStateNotAttested or
	// AttestationStateFailed.
	State    AttestationState `json:"state"`
	Platform string           `json:"platform,omitempty"`
	// Status is AttestationStatusVerified, AttestationStatusIndeterminate,
	// AttestationStatusInvalid, AttestationStatusAbsent or
	// AttestationStatusUnconfigured.
	Status AttestationStatus `json:"status"`
	Reason string            `json:"reason,omitempty"`

	ChainLength              int    `json:"chain_length,omitempty"`
	AttestationSecurityLevel string `json:"attestation_security_level,omitempty"`
	KeyMintSecurityLevel     string `json:"keymint_security_level,omitempty"`
	DeviceLocked             *bool  `json:"device_locked,omitempty"`
	VerifiedBootState        string `json:"verified_boot_state,omitempty"`
	Nonce                    string `json:"nonce,omitempty"`
	RevocationChecked        bool   `json:"revocation_checked"`
	PackageBound             bool   `json:"package_bound"`
	SignerBound              bool   `json:"signer_bound"`

	// AttestSkipped is the app's own reason for sending no attestation, such
	// as AttestSkippedNotOffered, AttestSkippedUnsupported or
	// AttestSkippedTimeout. Diagnostic only; it never lowers the score.
	AttestSkipped AttestSkippedReason `json:"attest_skipped,omitempty"`
	// Downgrade is true when an unproven or rejected report named an install
	// an attested device owns, so it was answered unidentifiable.
	Downgrade bool `json:"downgrade,omitempty"`

	Mode        string `json:"mode,omitempty"`
	AppID       string `json:"app_id,omitempty"`
	Environment string `json:"environment,omitempty"`

	Receipt        string          `json:"receipt,omitempty"`
	RiskMetric     *int            `json:"risk_metric,omitempty"`
	RiskMetricAgeH *int            `json:"risk_metric_age_h,omitempty"`
	DeviceCheck    string          `json:"device_check,omitempty"`
	PlayIntegrity  json.RawMessage `json:"play_integrity,omitempty"`
}

// EventDocumentSDK identifies the client SDK recorded in an archived document.
type EventDocumentSDK struct {
	Platform SDKPlatform `json:"platform"`
	Version  string      `json:"version"`
}

// EventRiskTrigger is one raw detector recorded inside an archived risk report.
type EventRiskTrigger struct {
	// Signal is the raw detector, such as SignalVPNPublic.
	Signal     Signal     `json:"signal"`
	Weight     int        `json:"weight"`
	Confidence Confidence `json:"confidence,omitempty"`
	Reason     string     `json:"reason,omitempty"`
}

// EventRiskReport is the scoring assessment recorded inside an archived document.
type EventRiskReport struct {
	Platform  RiskPlatform       `json:"platform"`
	Score     int                `json:"score"`
	Level     SuspectLevel       `json:"level"`
	Threshold int                `json:"threshold"`
	Source    RiskSource         `json:"source"`
	Revision  int64              `json:"revision,omitempty"`
	Triggers  []EventRiskTrigger `json:"triggers"`
}

// EventDocument is the allow-listed view of an archived identification
// submission, read with EventRead.ParseDocument when EventRead.HasDocument is
// true.
type EventDocument struct {
	Schema      int              `json:"schema"`
	RequestID   string           `json:"request_id"`
	OccurredAt  time.Time        `json:"occurred_at"`
	SDK         EventDocumentSDK `json:"sdk"`
	IPNetwork   string           `json:"ip_network,omitempty"`
	IP          json.RawMessage  `json:"ip,omitempty"`
	IPError     string           `json:"ip_error,omitempty"`
	Risk        *EventRiskReport `json:"risk,omitempty"`
	Attestation *Attestation     `json:"attestation,omitempty"`
	Velocity    json.RawMessage  `json:"velocity,omitempty"`
}

// AIAgent is the AI agent behind an agent sightings answer whose VisitorKind
// is VisitorKindAIBot: who operates it, what its traffic is for and whether
// its claim was confirmed. An event names its agent in EventVisitor.AI.
//
// Verification.Result is AIVerificationPass (confirmed to come from the
// operator it names), AIVerificationFail (the name is borrowed: the request
// did not come from that operator) or AIVerificationNotAttempted with method
// AIVerificationNone (it could not be confirmed; the name is only the
// client's claim). Verification.Method names which check confirmed it.
//
// ID and Provider are what code compares, against the AIAgentID and
// AIProvider constants; Name and ProviderName are display text that can
// change. ID names a claim, not a verified identity, so a decision to let an
// agent in also checks that Verification.Result is AIVerificationPass:
//
//	if ai := answer.AI; ai != nil && ai.ID == fingerly.AIAgentIDChatGPTAgent &&
//		ai.Verification.Result == fingerly.AIVerificationPass {
//		// The agent, verified.
//	}
type AIAgent struct {
	// ID is the agent's fixed identifier, such as AIAgentIDChatGPTUser.
	// Present exactly when Declared is true, empty otherwise. A value this
	// build has no constant for is kept as it arrived.
	ID AIAgentID `json:"id,omitempty"`
	// Name is the agent as its operator names it, such as ChatGPT-User.
	// Display text: compare ID instead.
	Name string `json:"name"`
	// Provider is the fixed identifier of the company that operates it, such
	// as AIProviderOpenAI. Present exactly when Declared is true, empty
	// otherwise.
	Provider AIProvider `json:"provider,omitempty"`
	// ProviderName is the company as it writes its name, such as OpenAI.
	// Display text: compare Provider instead.
	ProviderName string `json:"provider_name"`
	// Purpose is AIPurposeTraining, AIPurposeSearch, AIPurposeUserFetch or
	// AIPurposeAgent.
	Purpose AIPurpose `json:"purpose"`
	// Runtime is AIRuntimeProviderCloud, AIRuntimeHostedBrowser or
	// AIRuntimeUserDevice.
	Runtime AIRuntime `json:"runtime"`
	// Declared is true when the agent named itself.
	Declared bool `json:"declared"`
	// Verification is whether the claimed identity was confirmed, and by
	// which check.
	Verification AIVerification `json:"verification"`
}

// AIVerification is whether an AI agent's claimed identity was confirmed,
// and by which check.
type AIVerification struct {
	// Method is AIVerificationSignature, AIVerificationIPList,
	// AIVerificationReverseDNS or AIVerificationNone.
	Method AIVerificationMethod `json:"method"`
	// Result is AIVerificationPass, AIVerificationFail or
	// AIVerificationNotAttempted.
	Result AIVerificationResult `json:"result"`
}

// EventListParams filters a listing. A zero field is not sent, so the server
// applies its own default.
type EventListParams struct {
	// From and To bound the window. The default is the last 24 hours; it may
	// be at most 30 days wide and start at most 30 days ago.
	From time.Time
	To   time.Time
	// Page is one-based. Limit is capped at 200 by the server.
	Page  int
	Limit int
	// Visitor restricts the listing to one exact visitor id.
	Visitor string
	// Level restricts it to SuspectLevelLow, SuspectLevelMedium or
	// SuspectLevelHigh.
	Level SuspectLevel
	// Kind restricts it to one visitor kind, such as VisitorKindAIBot.
	Kind VisitorKind
	// AIAgent restricts it to one AI agent, by its identifier, such as
	// AIAgentIDChatGPTAgent.
	AIAgent AIAgentID
	// AIProvider restricts it to the agents of one company, by its provider
	// identifier, such as AIProviderOpenAI (an identifier, not a name such as
	// OpenAI). With AIAgent too, both must match.
	AIProvider AIProvider
	// AIPurpose restricts it to one AI agent purpose, such as
	// AIPurposeUserFetch.
	AIPurpose AIPurpose
}
