package fingerly

import (
	"encoding/json"
	"time"
)

// EventObject is one identification, in the shape every surface answers it:
// the event read and list, and the data of the identification.completed and
// visitor.suspect webhooks.
//
// Every key is always present. A pointer is nil when the API sent null, which
// means the key has no value, for the reason its field documents; it is never
// a missing key, which fails decoding. Decoding keeps a value this build has
// no constant for exactly as it arrived, keeps a signal group it has no field
// for in EventSignals.Other, and keeps every key it does not know in Raw.
type EventObject struct {
	// RequestID identifies this identification; it is what EventsService.Get
	// reads.
	RequestID string `json:"request_id"`
	// ProjectID is the project of the key that sent the report.
	ProjectID string `json:"project_id"`
	// OccurredAt is when the identification happened.
	OccurredAt time.Time `json:"occurred_at"`
	// Environment is the environment of the key that sent the report.
	Environment Environment `json:"environment"`
	// Origin is the page origin a browser sent, such as
	// https://shop.example.com. Nil when there was none, as from an app.
	Origin *string `json:"origin"`
	// Tag is your own reference, as the SDK was given it. Nil when none was
	// set.
	Tag *string `json:"tag"`
	// State is EventStateEnriched, or EventStateUnavailable when the address
	// could not be looked up.
	State EventState `json:"state"`
	// StateReason says why the event is unavailable, such as
	// StateReasonNoIPDatabase. Nil when State is EventStateEnriched.
	StateReason *StateReason `json:"state_reason"`
	// Page is the page the report came from. Nil when the report named none.
	Page *EventPage `json:"page"`
	// Visitor is who the visitor is.
	Visitor EventVisitor `json:"visitor"`
	// Risk is the score and its level. Nil when the event was not scored,
	// which must never be read as a score of zero.
	Risk *EventRisk `json:"risk"`
	// Signals answers every signal group. Nil when the event was not scored.
	Signals *EventSignals `json:"signals"`
	// Device is what the report came from.
	Device EventDevice `json:"device"`
	// SDK is the SDK that sent the report and the key it used.
	SDK EventSDK `json:"sdk"`
	// Network is what is known about the address. Nil when the request had
	// no usable address.
	Network *EventNetwork `json:"network"`
	// Velocity is how often this visitor and this address were identified,
	// over three windows. Nil when nothing was counted.
	Velocity *EventVelocity `json:"velocity"`

	// Raw is the object exactly as it arrived, so a key the API adds after
	// this release is still reachable without an upgrade.
	Raw json.RawMessage `json:"-"`
}

// UnmarshalJSON decodes an event object, failing when a key is missing, and
// keeps the bytes in Raw.
func (e *EventObject) UnmarshalJSON(data []byte) error {
	type fields EventObject
	var decoded fields
	if err := decodeObject(data, &decoded, "event"); err != nil {
		return err
	}
	*e = EventObject(decoded)
	e.Raw = keep(data)
	return nil
}

// Identifiable reports whether the event names a visitor. It is safe on nil.
func (e *EventObject) Identifiable() bool { return e != nil && e.Visitor.Identifiable }

// Scored reports whether the event was scored. It is safe on nil.
//
// Prefer it to a nil check on Risk: it states the question being asked.
func (e *EventObject) Scored() bool { return e != nil && e.Risk != nil }

// Score returns the score and whether the event was scored at all.
//
//	score, ok := event.Score()
//	if !ok { /* unscored, decide on something else */ }
func (e *EventObject) Score() (int, bool) {
	if e == nil || e.Risk == nil {
		return 0, false
	}
	return e.Risk.Score, true
}

// EventPage is the page a report came from.
type EventPage struct {
	// Host is the page's host.
	Host string `json:"host"`
	// Path is the page's path; "/" when the report named only a host.
	Path string `json:"path"`
}

// UnmarshalJSON decodes a page, failing when a key is missing.
func (p *EventPage) UnmarshalJSON(data []byte) error {
	type fields EventPage
	return decodeObject(data, (*fields)(p), "page")
}

// EventVisitor is who an event came from.
type EventVisitor struct {
	// ID is who this visitor is, stable across their visits in this project.
	// Nil when Identifiable is false.
	ID *string `json:"id"`
	// Kind is VisitorKindHuman, VisitorKindAIBot, VisitorKindAutomation or
	// VisitorKindSearchCrawler.
	Kind VisitorKind `json:"kind"`
	// Identifiable is false when the report carried too little to identify
	// anyone.
	Identifiable bool `json:"identifiable"`
	// IsNew is whether this is the first time this visitor was seen; false
	// when Identifiable is false.
	IsNew bool `json:"is_new"`
	// Confidence is how sure the identification is, 0 to 100; 0 when
	// Identifiable is false.
	Confidence int `json:"confidence"`
	// FirstSeenAt is when this visitor was first seen. Nil when Identifiable
	// is false or the time was not recorded.
	FirstSeenAt *time.Time `json:"first_seen_at"`
	// LastSeenAt is when this visitor was seen before this event: exact
	// within the last 25 hours, otherwise to within a day. Nil on a first
	// visit (IsNew), when Identifiable is false, or when the time was not
	// recorded.
	LastSeenAt *time.Time `json:"last_seen_at"`
	// AI names the AI agent when Kind is VisitorKindAIBot. Nil otherwise.
	AI *EventAI `json:"ai"`
}

// UnmarshalJSON decodes a visitor, failing when a key is missing.
func (v *EventVisitor) UnmarshalJSON(data []byte) error {
	type fields EventVisitor
	return decodeObject(data, (*fields)(v), "visitor")
}

// EventAI is the AI agent behind a visitor of kind VisitorKindAIBot: who
// operates it, what its traffic is for and whether its claim was confirmed.
//
// ID and Provider are what code compares, against the AIAgentID and
// AIProvider constants; Name and ProviderName are display text that can
// change. ID names a claim, not a verified identity, so a decision to let an
// agent in also checks that Verification.Result is AIVerificationPass:
//
//	if ai := event.Visitor.AI; ai != nil && ai.ID != nil &&
//		*ai.ID == fingerly.AIAgentIDChatGPTAgent &&
//		ai.Verification.Result == fingerly.AIVerificationPass {
//		// The agent, verified.
//	}
type EventAI struct {
	// ID is the agent's fixed identifier, such as AIAgentIDChatGPTUser. Nil
	// when Declared is false.
	ID *AIAgentID `json:"id"`
	// Name is the agent as its operator names it, such as ChatGPT-User.
	// Display text: compare ID instead.
	Name string `json:"name"`
	// Provider is the fixed identifier of the company that operates it, such
	// as AIProviderOpenAI. Nil when Declared is false.
	Provider *AIProvider `json:"provider"`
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
	Verification EventAIVerification `json:"verification"`
}

// UnmarshalJSON decodes an AI agent, failing when a key is missing.
func (a *EventAI) UnmarshalJSON(data []byte) error {
	type fields EventAI
	return decodeObject(data, (*fields)(a), "visitor.ai")
}

// EventAIVerification is whether an AI agent's claimed identity was
// confirmed, and by which check.
//
// Result is AIVerificationPass (confirmed to come from the operator it
// names), AIVerificationFail (the name is borrowed: the request did not come
// from that operator) or AIVerificationNotAttempted with method
// AIVerificationNone (it could not be confirmed; the name is only the
// client's claim).
type EventAIVerification struct {
	// Method is AIVerificationSignature, AIVerificationIPList,
	// AIVerificationReverseDNS or AIVerificationNone.
	Method AIVerificationMethod `json:"method"`
	// Result is AIVerificationPass, AIVerificationFail or
	// AIVerificationNotAttempted.
	Result AIVerificationResult `json:"result"`
}

// UnmarshalJSON decodes a verification, failing when a key is missing.
func (v *EventAIVerification) UnmarshalJSON(data []byte) error {
	type fields EventAIVerification
	return decodeObject(data, (*fields)(v), "visitor.ai.verification")
}

// EventRisk is an event's score, its level and the threshold that set the
// level.
type EventRisk struct {
	// Score is the sum of the weights of the signals that counted, 0 to
	// 65,535.
	Score int `json:"score"`
	// Level is SuspectLevelLow, SuspectLevelMedium or SuspectLevelHigh,
	// against the project's threshold.
	Level SuspectLevel `json:"level"`
	// Threshold is the project's threshold the level was set against. Nil on
	// an event recorded before it was kept.
	Threshold *int `json:"threshold"`
}

// UnmarshalJSON decodes a risk, failing when a key is missing.
func (r *EventRisk) UnmarshalJSON(data []byte) error {
	type fields EventRisk
	return decodeObject(data, (*fields)(r), "risk")
}

// EventSignalGroup is one signal group's answer on an event.
//
// CheckResultNotFound means checked and not found, not proven absent: tell it
// from CheckResultNotChecked, and read Partial.
type EventSignalGroup struct {
	// Result is CheckResultFound when at least one of the group's signals
	// counts, CheckResultNotFound when the group ran and none counts, or
	// CheckResultNotChecked when the group could not run on this event.
	Result CheckResult `json:"result"`
	// Confidence is the highest confidence among Fired. Nil unless Result is
	// CheckResultFound, and nil when no fired signal carries one.
	Confidence *Confidence `json:"confidence"`
	// Partial is true when Result is CheckResultNotFound and some of the
	// group's signals could not run on this event.
	Partial bool `json:"partial"`
	// Reason says why the group was not checked, such as
	// CheckReasonNoHistory. Nil unless Result is CheckResultNotChecked.
	Reason *CheckReason `json:"reason"`
	// Fired lists the signals that count in this group, each with its weight.
	// Empty unless Result is CheckResultFound.
	Fired []EventFiredSignal `json:"fired"`
}

// UnmarshalJSON decodes a group entry, failing when a key is missing.
func (g *EventSignalGroup) UnmarshalJSON(data []byte) error {
	type fields EventSignalGroup
	return decodeObject(data, (*fields)(g), "signal group")
}

// EventFiredSignal is one signal that counts in a group.
type EventFiredSignal struct {
	// Signal is the signal, such as SignalVPNPublic.
	Signal Signal `json:"signal"`
	// Weight is what the signal added to the score, as weighted when the
	// event was scored.
	Weight int `json:"weight"`
	// Confidence is ConfidenceLow, ConfidenceMedium or ConfidenceHigh. Nil
	// when the signal carries none.
	Confidence *Confidence `json:"confidence"`
}

// UnmarshalJSON decodes a fired signal, failing when a key is missing.
func (f *EventFiredSignal) UnmarshalJSON(data []byte) error {
	type fields EventFiredSignal
	return decodeObject(data, (*fields)(f), "fired signal")
}

// EventDevice is what a report came from.
type EventDevice struct {
	// Platform is the platform the report came from: RiskPlatformWeb,
	// RiskPlatformAndroid or RiskPlatformIOS. EventSDK.Platform names the SDK
	// that sent it, which can be a bridge.
	Platform RiskPlatform `json:"platform"`
	// Kind is DeviceKindDesktop, DeviceKindMobile, DeviceKindTablet or
	// DeviceKindServer. Nil when not known.
	Kind *DeviceKind `json:"kind"`
	// OS is the operating system without a release, such as OSWindows. Nil
	// when not known.
	OS *OperatingSystem `json:"os"`
	// Agent is the browser or app that sent the report. Nil when not known.
	Agent *EventDeviceAgent `json:"agent"`
}

// UnmarshalJSON decodes a device, failing when a key is missing.
func (d *EventDevice) UnmarshalJSON(data []byte) error {
	type fields EventDevice
	return decodeObject(data, (*fields)(d), "device")
}

// EventDeviceAgent is the browser or app that sent a report.
type EventDeviceAgent struct {
	// Name is the browser or app, such as BrowserChrome. It also names apps,
	// crawlers, AI agents and tools, so it is an open string: compare with
	// the Browser constants and let any other value through.
	Name string `json:"name"`
	// Version is the browser's major version. Nil on an app, or when not
	// known.
	Version *string `json:"version"`
}

// UnmarshalJSON decodes an agent, failing when a key is missing.
func (a *EventDeviceAgent) UnmarshalJSON(data []byte) error {
	type fields EventDeviceAgent
	return decodeObject(data, (*fields)(a), "device.agent")
}

// EventSDK is the SDK that sent a report and the key it used.
type EventSDK struct {
	// Platform is the SDK, such as SDKPlatformWeb or
	// SDKPlatformReactNativeIOS.
	Platform SDKPlatform `json:"platform"`
	// Version is the SDK's version.
	Version string `json:"version"`
	// KeyID is the SDK key the report was sent with.
	KeyID string `json:"key_id"`
}

// UnmarshalJSON decodes an SDK, failing when a key is missing.
func (s *EventSDK) UnmarshalJSON(data []byte) error {
	type fields EventSDK
	return decodeObject(data, (*fields)(s), "sdk")
}

// EventNetwork is what is known about a request's address.
type EventNetwork struct {
	// IPNetwork is the network the request came from: an IPv4 /24 or an IPv6
	// /40, such as 203.0.113.0/24. The API never returns the address itself.
	IPNetwork string `json:"ip_network"`
	// ASN is the autonomous system announcing the address. Nil when State is
	// EventStateUnavailable or the system is not known.
	ASN *EventASN `json:"asn"`
	// Location is the country the address is in. Nil when State is
	// EventStateUnavailable or the country is not known.
	Location *EventLocation `json:"location"`
	// Anonymity is the kind of anonymizing network the address belongs to,
	// such as AnonymityNetworkTor, or AnonymityNetworkNone for an ordinary one. Nil when
	// State is EventStateUnavailable.
	//
	// It classifies the address; Signals says what counted for your project,
	// so the two can differ.
	Anonymity *AnonymityNetwork `json:"anonymity"`
}

// UnmarshalJSON decodes a network, failing when a key is missing.
func (n *EventNetwork) UnmarshalJSON(data []byte) error {
	type fields EventNetwork
	return decodeObject(data, (*fields)(n), "network")
}

// EventASN is the autonomous system an address belongs to.
type EventASN struct {
	// Number is the AS number, such as 3320.
	Number int `json:"number"`
	// Name is the network's name. Nil when not known.
	Name *string `json:"name"`
}

// UnmarshalJSON decodes an autonomous system, failing when a key is missing.
func (a *EventASN) UnmarshalJSON(data []byte) error {
	type fields EventASN
	return decodeObject(data, (*fields)(a), "network.asn")
}

// EventLocation is the country an address is in.
type EventLocation struct {
	// CountryCode is the ISO 3166 two letter country code.
	CountryCode string `json:"country_code"`
	// CountryName is the country's English name.
	CountryName string `json:"country_name"`
}

// UnmarshalJSON decodes a location, failing when a key is missing.
func (l *EventLocation) UnmarshalJSON(data []byte) error {
	type fields EventLocation
	return decodeObject(data, (*fields)(l), "network.location")
}

// EventVelocity is how often an event's visitor and address were identified,
// and from how many networks and countries the visitor came, in the 5
// minutes, hour and day up to and including the event. The counts are shown
// as they are and computed apart from scoring, so a high_activity group can
// be found next to small counts.
type EventVelocity struct {
	// Minutes5 is the 5 minutes up to and including this event.
	Minutes5 EventVelocityWindow `json:"minutes_5"`
	// Hours1 is the hour up to and including this event.
	Hours1 EventVelocityWindow `json:"hours_1"`
	// Hours24 is the 24 hours up to and including this event.
	Hours24 EventVelocityWindow `json:"hours_24"`
}

// UnmarshalJSON decodes the velocity, failing when a key is missing.
func (v *EventVelocity) UnmarshalJSON(data []byte) error {
	type fields EventVelocity
	return decodeObject(data, (*fields)(v), "velocity")
}

// EventVelocityWindow is the four counts of one window. A count that is nil
// in one window is nil in all three.
type EventVelocityWindow struct {
	// Events counts this visitor's identifications (an install's, in an app)
	// in this project, environment and platform. The 5 minute window is
	// exact; the hour and the day cover at least their window and at most
	// five minutes or an hour more. Nil when Visitor.Identifiable is false,
	// or when not counted.
	Events *int `json:"events"`
	// IPEvents counts the identifications from this event's address, by any
	// visitor. Nil when Network is nil, or when not counted.
	IPEvents *int `json:"ip_events"`
	// DistinctNetworks counts the distinct networks (an IPv4 /24 or an IPv6
	// /40) this visitor came from, including this event's. Exact to the
	// minute; at most 48, meaning 48 or more, and it can rarely be one low.
	// A dual-stack visitor, or one behind a relay that rotates exits, counts
	// each network. Nil when Visitor.Identifiable is false, Network is nil,
	// or when not counted.
	DistinctNetworks *int `json:"distinct_networks"`
	// DistinctCountries counts the distinct countries this visitor came
	// from, including this event's. Exact to the minute; at most 16, meaning
	// 16 or more. Nil when Visitor.Identifiable is false, Network.Location is
	// nil, or when not counted.
	DistinctCountries *int `json:"distinct_countries"`
}

// UnmarshalJSON decodes a window, failing when a key is missing.
func (w *EventVelocityWindow) UnmarshalJSON(data []byte) error {
	type fields EventVelocityWindow
	return decodeObject(data, (*fields)(w), "velocity window")
}

// EventRead is the answer to EventsService.Get: the event object, and what
// the archive and the consume route add beside it.
type EventRead struct {
	// Event is the identification.
	Event EventObject `json:"event"`
	// HasDocument says whether the archived submission can be read now. It is
	// false in the seconds after an identification, until the submission has
	// been archived.
	HasDocument bool `json:"has_document"`
	// ConsumedAt is when the event was first consumed with
	// EventsService.Consume. Nil while it has not been.
	ConsumedAt *time.Time `json:"consumed_at"`
	// Document is an allow-listed view of the archived submission: schema,
	// request id, time, SDK platform and version, IP network, the classified
	// IP or IP error, risk, attestation and velocity flags. It carries no raw
	// signals, no user agent and no IP address. Nil while HasDocument is
	// false, or when the archive could not answer in time. ParseDocument
	// decodes it into a typed EventDocument.
	Document json.RawMessage `json:"document"`

	// Raw is the response body exactly as it arrived.
	Raw json.RawMessage `json:"-"`
}

// UnmarshalJSON decodes an event read, failing when a key is missing, and
// keeps the bytes in Raw.
func (r *EventRead) UnmarshalJSON(data []byte) error {
	type fields EventRead
	var decoded fields
	if err := decodeObject(data, &decoded, "event read"); err != nil {
		return err
	}
	*r = EventRead(decoded)
	if isNull(r.Document) {
		r.Document = nil
	}
	r.Raw = keep(data)
	return nil
}

// ParseDocument decodes Document into a typed EventDocument. It answers nil
// and no error when there is no document.
func (r *EventRead) ParseDocument() (*EventDocument, error) {
	if r == nil || len(r.Document) == 0 || isNull(r.Document) {
		return nil, nil
	}
	var doc EventDocument
	if err := json.Unmarshal(r.Document, &doc); err != nil {
		return nil, err
	}
	return &doc, nil
}

// EventList is one page of events, newest first: the answer to
// EventsService.List.
type EventList struct {
	// Rows is never nil from the API: a window with no matching events is an
	// empty list.
	Rows     []EventObject `json:"rows"`
	Page     int           `json:"page"`
	PageSize int           `json:"page_size"`

	// Raw is the response body exactly as it arrived.
	Raw json.RawMessage `json:"-"`
}

// UnmarshalJSON decodes a page of events, failing when a key is missing, and
// keeps the bytes in Raw.
func (l *EventList) UnmarshalJSON(data []byte) error {
	type fields EventList
	var decoded fields
	if err := decodeObject(data, &decoded, "event list"); err != nil {
		return err
	}
	*l = EventList(decoded)
	l.Raw = keep(data)
	return nil
}

// Refusal is the data of an identification.refused webhook: which request
// was refused, and why.
type Refusal struct {
	// RequestID identifies the refused request.
	RequestID string `json:"request_id"`
	// SDKKeyID is the SDK key the request was sent with.
	SDKKeyID string `json:"sdk_key_id"`
	// ProjectID is the key's project. Nil when the request named no key that
	// exists.
	ProjectID *string `json:"project_id"`
	// Reason is why the request was refused, such as RefusalRateLimited.
	Reason RefusalReason `json:"reason"`
	// Status is the HTTP status the request was answered with.
	Status int `json:"status"`
	// RetryAfterSeconds is when a rate refusal can be retried. Nil for any
	// other reason.
	RetryAfterSeconds *int `json:"retry_after_seconds"`
	// Scope is which limit refused the request, such as RateLimitScopeKey.
	// Nil when none applies.
	Scope *RateLimitScope `json:"scope"`
	// Suppressed is how many refusals of the same reason were folded into
	// this one since the last one sent.
	Suppressed int `json:"suppressed"`

	// Raw is the object exactly as it arrived.
	Raw json.RawMessage `json:"-"`
}

// UnmarshalJSON decodes a refusal, failing when a key is missing, and keeps
// the bytes in Raw.
func (r *Refusal) UnmarshalJSON(data []byte) error {
	type fields Refusal
	var decoded fields
	if err := decodeObject(data, &decoded, "refusal"); err != nil {
		return err
	}
	*r = Refusal(decoded)
	r.Raw = keep(data)
	return nil
}
