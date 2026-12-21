<p align="center">
  <a href="https://fingerly.io">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/fingerly-io/.github/main/assets/logo-dark.svg">
      <img src="https://raw.githubusercontent.com/fingerly-io/.github/main/assets/logo-light.svg" alt="Fingerly" height="44">
    </picture>
  </a>
</p>

<p align="center"><b>Fingerly for Go</b><br>Read events, verify webhooks and serve a first-party proxy from your Go backend, using only the standard library.</p>

<p align="center">
  <a href="https://pkg.go.dev/github.com/fingerly-io/fingerly-go"><img src="https://img.shields.io/github/v/tag/fingerly-io/fingerly-go?style=flat-square&sort=semver&label=version" alt="Latest version"></a>
  <a href="https://github.com/fingerly-io/fingerly-go/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/fingerly-io/fingerly-go/ci.yml?branch=main&style=flat-square&label=CI" alt="CI status"></a>
  <img src="https://img.shields.io/badge/go-1.22%2B-blue?style=flat-square" alt="Go 1.22 or newer">
  <a href="https://github.com/fingerly-io/fingerly-go/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue?style=flat-square" alt="Apache-2.0 licence"></a>
  <a href="https://docs.fingerly.io/docs/sdks/go"><img src="https://img.shields.io/badge/docs-docs.fingerly.io-blue?style=flat-square" alt="Documentation"></a>
</p>

<p align="center"><img src="https://raw.githubusercontent.com/fingerly-io/.github/main/assets/banner.webp" alt="Fingerly" width="100%"></p>

## What is this

`fingerly-go` is the server-side Go package for [Fingerly](https://fingerly.io), which identifies the device behind every web and app session and scores how suspicious it is. Use it to protect signups, logins and payments: read the event the browser SDK produced with a server-only secret key, verify webhook signatures, and relay the browser SDK's traffic through your own domain.

Go 1.22 or newer. No dependencies outside the standard library.

## Getting started

**1. Prerequisites.** A Fingerly account and a secret key (see [API keys and environments](https://docs.fingerly.io/docs/api-keys)). A webhook signing secret to verify webhooks, and a proxy key (see [Proxy integrations](https://docs.fingerly.io/docs/proxy-integrations)) for the proxy.

**2. Install.**

```sh
go get github.com/fingerly-io/fingerly-go@v1.0.0
```

**3. Read an event.**

```go
import fingerly "github.com/fingerly-io/fingerly-go"

client := fingerly.New(os.Getenv("FINGERLY_SECRET_KEY"))

read, err := client.Events.Get(ctx, requestID)
event := read.Event // the event object: Visitor, Risk, Signals, Device, Network, Velocity
page, err := client.Events.List(ctx, &fingerly.EventListParams{Level: fingerly.SuspectLevelHigh, Limit: 50})
```

**4. Verify a webhook.**

```go
body, _ := io.ReadAll(r.Body)
ok := fingerly.VerifyWebhook(
	os.Getenv("FINGERLY_WEBHOOK_SECRET"),
	body,
	r.Header.Get("X-Fingerly-Timestamp"),
	r.Header.Get("X-Fingerly-Signature"),
)
delivery, err := fingerly.ParseWebhook(body) // after ok, on the same bytes
```

Full documentation: [docs.fingerly.io/docs/sdks/go](https://docs.fingerly.io/docs/sdks/go).

## Choose what you need

| I want to | Go to |
| --- | --- |
| Read an event, or verify and consume it for a backend action | [Read events](#read-events), [Verify a backend action](#verify-a-backend-action) |
| Handle errors, deadlines and unscored events | [Errors](#errors), [Deadlines and cancellation](#deadlines-and-cancellation), [Unscored events](#unscored-events) |
| Read or write an iOS device's DeviceCheck bits | [DeviceCheck bits on iOS](#devicecheck-bits-on-ios) |
| Check a webhook signature | [Verify webhooks](#verify-webhooks) |
| Keep identification working behind content blockers | [First-party proxy](#first-party-proxy) |
| See AI crawlers that never run JavaScript | [AI crawlers your server served](#ai-crawlers-your-server-served) |

## Contents

- [Read events](#read-events)
- [Deadlines and cancellation](#deadlines-and-cancellation)
- [Errors](#errors)
- [The event object](#the-event-object)
- [Unscored events](#unscored-events)
- [Signals](#signals)
- [Visitor, network and velocity](#visitor-network-and-velocity)
- [Read an event you just identified](#read-an-event-you-just-identified)
- [Named values](#named-values)
- [Verify a backend action](#verify-a-backend-action)
- [DeviceCheck bits on iOS](#devicecheck-bits-on-ios)
- [Verify webhooks](#verify-webhooks)
- [First-party proxy](#first-party-proxy)
- [AI crawlers your server served](#ai-crawlers-your-server-served)
- [Development and release preparation](#development-and-release-preparation)
- [Requirements](#requirements)
- [Documentation](#documentation)
- [Help](#help)
- [Licence](#licence)

## Read events

Event reads require `fly_sk_{production|staging|development}_…` keys. Requests go to `https://api.fingerly.io`; `WithEndpoint` overrides that for a local API. The endpoint must be a bare `https://` origin: scheme, host and optional port, with no path, query, fragment, credentials, space or control byte. A plain `http://` endpoint is accepted only for `127.0.0.1`, `localhost` or `[::1]`, and only together with `WithAllowInsecureLoopback()`, which is meant for a local test harness. Configuration errors never repeat the endpoint or the key. Public, proxy, management, malformed and unsupported keys are rejected before network access. Requests do not follow redirects. `Get` and `List` each perform one request and never retry.

`New` returns only a client, so it composes in a package-level `var`. An invalid key or option is reported by the first call, before anything is sent.

Every `Client` and `Proxy` in the process shares one connection pool, which keeps 256 idle connections per host and is replaced every five minutes so a DNS change is picked up. There is nothing to tune for a busy server. Pass `WithHTTPClient` or `ProxyOptions.Transport` only for a custom HTTP stack; an `http.Client` with a nil `Transport` still gets the shared pool.

## Deadlines and cancellation

Every call takes a `context.Context`, and a Go request context governs the whole exchange, so the deadline covers reading the response body too. The client applies `WithTimeout` (10s by default) on top of whatever the caller's context already carries, whichever is sooner. Cancelling the context stops the request.

## Errors

Any response outside 2xx, redirects included, returns an `*APIError` with `Status`, and optional `Code`, `Details`, `RequestID`, `RetryAfter` and `RateLimitScope` (from `Fingerly-RateLimit-Scope` on a `429`, such as `fingerly.RateLimitScopeDaily`). The secret key is stripped from all of them, and the response body is never echoed. `RetryAfter` is the number of seconds from the `Retry-After` header, or nil when there was none; the SDK never retries a read itself.

```go
var apiErr *fingerly.APIError
if errors.As(err, &apiErr) && apiErr.Status == http.StatusTooManyRequests && apiErr.RetryAfter != nil {
	wait := time.Duration(*apiErr.RetryAfter) * time.Second
	_ = wait // back off for at least this long
}
```

A `404` from `Events.Get` carries one of two codes, each with a sentinel, so neither needs a status check:

| Sentinel | Meaning |
| --- | --- |
| `fingerly.ErrEventPending` | Accepted but not recorded yet: retry after `apiErr.RetryAfter` seconds. |
| `fingerly.ErrEventNotFound` | Never issued for this key's environment, or past the 30-day retention. |

```go
switch {
case errors.Is(err, fingerly.ErrEventPending):
	// Accepted but not recorded yet: retry after apiErr.RetryAfter seconds.
case errors.Is(err, fingerly.ErrEventNotFound):
	// Never issued for this key's environment, or past the 30-day retention.
}
```

A read that got no complete answer (refused, reset, timed out, or broken off mid-body) returns a `*fingerly.ConnectionError`, and `errors.Is(err, fingerly.ErrTimeout)` is true when a deadline passed. Its message names neither the key nor the endpoint. An answer over 4 MiB returns `fingerly.ErrResponseTooLarge`.

Printing a `Client`, `Proxy`, `ProxyOptions` or `AgentSightings` with any `fmt` verb, `slog` or `encoding/json` shows the keys as `[redacted]`.

## The event object

`Events.Get` answers an `*EventRead`: the event object in `Event`, and beside it `HasDocument`, `ConsumedAt` and `Document`. `Events.List` answers an `*EventList` whose `Rows` are event objects, with `Page` and `PageSize`. A webhook delivery carries the same event object (see [Verify webhooks](#verify-webhooks)).

```go
read, err := client.Events.Get(ctx, requestID)
if err != nil {
	return err
}
event := read.Event
if event.Visitor.Identifiable && event.Risk != nil && event.Risk.Level == fingerly.SuspectLevelHigh {
	log.Printf("visitor %s scored %d", *event.Visitor.ID, event.Risk.Score)
}
```

| Field | Type | Nil when |
| --- | --- | --- |
| `RequestID`, `ProjectID` | `string` | never |
| `OccurredAt` | `time.Time` | never |
| `Environment` | `Environment` | never |
| `Origin`, `Tag` | `*string` | not sent with the request |
| `State` | `EventState` | never |
| `StateReason` | `*StateReason` | `State` is `EventStateEnriched` |
| `Page` | `*EventPage` (`Host`, `Path`) | the report named no page |
| `Visitor` | `EventVisitor` | never |
| `Risk` | `*EventRisk` (`Score`, `Level`, `Threshold`) | the event was not scored |
| `Signals` | `*EventSignals` | the event was not scored |
| `Device` | `EventDevice` (`Platform`, `Kind`, `OS`, `Agent`) | never |
| `SDK` | `EventSDK` (`Platform`, `Version`, `KeyID`) | never |
| `Network` | `*EventNetwork` (`IPNetwork`, `ASN`, `Location`, `Anonymity`) | the request had no usable address |
| `Velocity` | `*EventVelocity` (`Minutes5`, `Hours1`, `Hours24`) | nothing was counted |

Every key is always present in the answer. A pointer is nil when the API sent `null`, for the reason the table and each field's documentation give; a key missing from the answer fails decoding, so a nil never stands for a key that was not sent. Times are UTC. A value the server adds after this release, such as a new visitor kind, decodes as a value no constant names; a signal group it adds lands in `EventSignals.Other`; and a key it adds is kept in `EventObject.Raw`, the object exactly as it arrived. `EventRead.Raw` and `EventList.Raw` keep the whole response body.

## Unscored events

`EventObject.Risk` is nil when the event was not scored, which must never be read as zero: a visitor about whom nothing counted scores 0, while a submission that was never enriched has no score at all. `Scored()` and `Score()` state that distinction at the call site. `Risk.Threshold` is the project threshold the level was set against, nil on an event recorded before it was kept.

```go
score, ok := event.Score()
if !ok {
	// Unscored. Decide on something else; do not treat it as clean.
}
```

## Signals

`EventObject.Signals` answers every signal group on a scored event. Each group has a field, such as `Signals.VPN`, and `Signals.Get(group)` reads one by its `Signal` constant. Each `*EventSignalGroup` carries:

- `Result`: `CheckResultFound` (at least one of the group's signals counts), `CheckResultNotFound` (checked and none counts, which does not prove it absent) or `CheckResultNotChecked`;
- `Confidence`: the highest confidence among the fired signals, with `CheckResultFound`; nil otherwise;
- `Partial`: true with `CheckResultNotFound` when some of the group's signals could not run;
- `Reason`: why the group was not checked, such as `CheckReasonNoHistory` or `CheckReasonNotSupported`; nil otherwise;
- `Fired`: the signals that count, each with `Signal` (such as `SignalVPNPublic`), `Weight` and `Confidence`. Empty unless found.

A group is nil when the event did not record it, such as a group added after the event. A group this release has no field for lands in `Signals.Other`, and `Get` and `Each` read it too. `Signals` is nil on an unscored event, and `Get` and `Each` are safe on nil. The score is the sum of the fired weights.

```go
if g := event.Signals.Get(fingerly.SignalVPN); g != nil {
	switch g.Result {
	case fingerly.CheckResultFound:
		// A VPN counted.
	case fingerly.CheckResultNotChecked:
		// Not checked on this event: decide on something else.
	}
}
if g := event.Signals.ResidentialProxy; g != nil && g.Result == fingerly.CheckResultNotFound && !g.Partial {
	// Checked in full, and nothing counted.
}
event.Signals.Each(func(group fingerly.Signal, entry *fingerly.EventSignalGroup) {
	if entry != nil && entry.Result == fingerly.CheckResultFound {
		log.Printf("%s found", group)
	}
})
```

## Visitor, network and velocity

`EventObject.Visitor` says who the visitor is. `Identifiable` is false when the report carried too little to identify anyone; then `ID` is nil and `Confidence` is 0. Otherwise `ID` is the stable visitor identifier, `IsNew` says whether this is the first visit, `Confidence` runs from 0 to 100, `FirstSeenAt` is when the visitor was first seen, and `LastSeenAt` is the visit before this one (nil for a new visitor). `Kind` is `VisitorKindHuman`, `VisitorKindAIBot`, `VisitorKindAutomation` or `VisitorKindSearchCrawler`.

`EventObject.Device.Platform` is the platform the report came from (`RiskPlatformWeb`, `RiskPlatformAndroid` or `RiskPlatformIOS`), while `EventObject.SDK.Platform` names the SDK that sent it, which can be a bridge such as `SDKPlatformReactNativeIOS`.

`EventObject.Network` is nil when the request had no usable address. `IPNetwork` is the network the request came from (an IPv4 /24 or an IPv6 /40, never the address). `ASN`, `Location` and `Anonymity` are nil when the event is unavailable; otherwise `Anonymity` is `AnonymityNetworkTor`, `AnonymityNetworkRelay`, `AnonymityNetworkVPN`, `AnonymityNetworkProxy`, `AnonymityNetworkHosting`, or `AnonymityNetworkNone` for an ordinary address. `Anonymity` classifies the address, while `Signals` says what counted for your project, so the two can differ.

`EventObject.Velocity` counts over three windows, `Minutes5`, `Hours1` and `Hours24`, each up to and including this event. Each window has four counts: `Events` (this visitor's identifications), `IPEvents` (identifications from this address, by anyone), `DistinctNetworks` (the distinct networks the visitor came from, an IPv4 /24 or an IPv6 /40, up to 48, meaning 48 or more, and rarely one low) and `DistinctCountries` (the distinct countries, up to 16, meaning 16 or more). The two distinct counts are exact to the minute, while `Hours1` and `Hours24` of `Events` and `IPEvents` can cover up to five minutes or an hour more. A dual-stack visitor that moves between IPv4 and IPv6, or one behind a relay that rotates exits, counts each network. A count is nil when it does not apply (`Events` for an unidentifiable visitor, `IPEvents` without a network) or was not counted, and a count nil in one window is nil in all three.

## Read an event you just identified

```go
read, err := client.Events.Get(ctx, requestID)
```

If the event is not recorded yet, the error matches `ErrEventPending` and its `*APIError` carries `RetryAfter`. That is not a verdict: try again after that many seconds, or verify asynchronously, for example from a webhook. The SDK never retries on its own. `ErrEventNotFound` means the request id was never issued or the event is past retention.

The archived `Document` arrives moments after the event itself, so check `read.HasDocument` rather than assuming it is there, and call `read.ParseDocument()` to decode it into a typed `*EventDocument` (including `*Attestation` and `*EventRiskReport`). `read.ConsumedAt` is when the event was first consumed, nil while it has not been. When a submission is unidentifiable (`!read.Event.Identifiable()`, such as insufficient entropy, a genuine embedded WebView, or an unmatched high-risk Web payload), `read.Event.Visitor.ID` is nil.

A native `Attestation` also carries `AttestSkipped` (the app's reason for sending no proof) and `Downgrade` (the report named an install an attested device owns).

## Named values

Every closed set the API reports is a named string type with a constant per value, so compare against the constants rather than string literals:

| Type | Fields | Constants |
| --- | --- | --- |
| `Signal` | `EventSignals.Get` and the `EventSignals` keys (groups), `EventFiredSignal.Signal` and `EventRiskTrigger.Signal` (signals) | `SignalVPN`, `SignalBot`, `SignalInstrumentationDetected`, `SignalFingerprintSuppressed`, `SignalAttestationFailed`, `SignalVPNPublic`, `SignalInstrumentation`, ... (every group and signal) |
| `SuspectLevel` | `EventRisk.Level`, `EventRiskReport.Level`, `EventListParams.Level` | `SuspectLevelLow`, `SuspectLevelMedium`, `SuspectLevelHigh` |
| `Confidence` | `EventSignalGroup.Confidence`, `EventFiredSignal.Confidence`, `EventRiskTrigger.Confidence` | `ConfidenceLow`, `ConfidenceMedium`, `ConfidenceHigh` |
| `CheckResult` | `EventSignalGroup.Result` | `CheckResultFound`, `CheckResultNotFound`, `CheckResultNotChecked` |
| `CheckReason` | `EventSignalGroup.Reason`, which the server may add to, so keep a default branch | `CheckReasonNoHistory`, `CheckReasonLearning`, `CheckReasonNotInReport`, `CheckReasonNotSupported` |
| `AttestationState` | `Attestation.State` | `AttestationStateAttested`, `AttestationStateNotAttested`, `AttestationStateFailed` |
| `AttestationStatus` | `Attestation.Status` | `AttestationStatusVerified`, `AttestationStatusIndeterminate`, `AttestationStatusInvalid`, `AttestationStatusAbsent`, `AttestationStatusUnconfigured` |
| `AttestSkippedReason` | `Attestation.AttestSkipped` | `AttestSkippedNotOffered`, `AttestSkippedUnsupported`, `AttestSkippedChallengeUnavailable`, `AttestSkippedKeyError`, `AttestSkippedTimeout`, `AttestSkippedBackoff`, `AttestSkippedInstallUnavailable` |
| `EventState` | `EventObject.State` | `EventStateEnriched`, `EventStateUnavailable`, and `EventStatePending`, which a read answers as `ErrEventPending` |
| `StateReason` | `EventObject.StateReason`, which the server may add to, so keep a default branch | `StateReasonNoIPDatabase`, `StateReasonClientAddressUnusable`, `StateReasonIPDatabaseNotLoaded`, `StateReasonIPDatabaseRecordUnreadable`, `StateReasonNoEnricherConfigured`, `StateReasonUnknown` |
| `AnonymityNetwork` | `EventNetwork.Anonymity` | `AnonymityNetworkTor`, `AnonymityNetworkRelay`, `AnonymityNetworkVPN`, `AnonymityNetworkProxy`, `AnonymityNetworkHosting`, `AnonymityNetworkNone` |
| Untyped constants | `EventDeviceAgent.Name`, which names apps, crawlers, AI agents and tools too, so keep a default branch | `BrowserBrave`, `BrowserChrome`, `BrowserDuckDuckGo`, `BrowserEdge`, `BrowserFirefox`, `BrowserOpera`, `BrowserSafari`, `BrowserSamsungInternet`, `BrowserTor`, `BrowserVivaldi`, `BrowserYandex` |
| `OperatingSystem` | `EventDevice.OS` | `OSAndroid`, `OSChromeOS`, `OSIOS`, `OSLinux`, `OSMacOS`, `OSWindows` |
| `DeviceKind` | `EventDevice.Kind` | `DeviceKindDesktop`, `DeviceKindMobile`, `DeviceKindTablet`, `DeviceKindServer` |
| `SDKPlatform` | `EventSDK.Platform`, `EventDocumentSDK.Platform` | `SDKPlatformWeb`, `SDKPlatformIOS`, `SDKPlatformAndroid`, `SDKPlatformReactNativeIOS`, `SDKPlatformReactNativeAndroid`, `SDKPlatformFlutterIOS`, `SDKPlatformFlutterAndroid`, `SDKPlatformLynxIOS`, `SDKPlatformLynxAndroid` |
| `VisitorKind` | `EventVisitor.Kind`, `EventListParams.Kind` | `VisitorKindHuman`, `VisitorKindAIBot`, `VisitorKindAutomation`, `VisitorKindSearchCrawler` |
| `AIAgentID` | `EventAI.ID`, `AIAgent.ID`, `EventListParams.AIAgent` | `AIAgentIDGPTBot`, `AIAgentIDOAISearchBot`, `AIAgentIDChatGPTUser`, `AIAgentIDChatGPTAgent`, `AIAgentIDClaudeAgent`, `AIAgentIDClaudeUser`, `AIAgentIDClaudeSearchBot`, `AIAgentIDClaudeBot`, `AIAgentIDClaudeWeb`, `AIAgentIDAnthropicAI`, `AIAgentIDGoogleAgent`, `AIAgentIDGoogleNotebookLM`, `AIAgentIDGeminiDeepResearch`, `AIAgentIDGoogleCloudVertexBot`, `AIAgentIDPerplexityUser`, `AIAgentIDPerplexityBot`, `AIAgentIDMetaExternalFetcher`, `AIAgentIDMetaExternalAgent`, `AIAgentIDMetaWebIndexer`, `AIAgentIDAmznUser`, `AIAgentIDAmznSearchBot`, `AIAgentIDAmazonbot`, `AIAgentIDMistralAIUser`, `AIAgentIDDuckAssistBot`, `AIAgentIDBytespider`, `AIAgentIDCCBot`, `AIAgentIDYouBot`, `AIAgentIDDiffbot`, `AIAgentIDCohereAI`, `AIAgentIDTimpibot`, `AIAgentIDOmgili`, `AIAgentIDImagesiftBot`, `AIAgentIDAI2Bot`, `AIAgentIDBrowserbase`, `AIAgentIDAnchorBrowser` |
| `AIProvider` | `EventAI.Provider`, `AIAgent.Provider`, `EventListParams.AIProvider` | `AIProviderOpenAI`, `AIProviderAnthropic`, `AIProviderGoogle`, `AIProviderPerplexity`, `AIProviderMeta`, `AIProviderAmazon`, `AIProviderMistralAI`, `AIProviderDuckDuckGo`, `AIProviderByteDance`, `AIProviderCommonCrawl`, `AIProviderYouCom`, `AIProviderDiffbot`, `AIProviderCohere`, `AIProviderTimpi`, `AIProviderWebzIO`, `AIProviderImageSift`, `AIProviderAllenInstituteForAI`, `AIProviderBrowserbase`, `AIProviderAnchorBrowser` |
| `AIPurpose` | `EventAI.Purpose`, `AIAgent.Purpose`, `EventListParams.AIPurpose` | `AIPurposeTraining`, `AIPurposeSearch`, `AIPurposeUserFetch`, `AIPurposeAgent` |
| `AIRuntime` | `EventAI.Runtime`, `AIAgent.Runtime` | `AIRuntimeProviderCloud`, `AIRuntimeHostedBrowser`, `AIRuntimeUserDevice` |
| `AIVerificationMethod` | `EventAIVerification.Method`, `AIVerification.Method` | `AIVerificationSignature`, `AIVerificationIPList`, `AIVerificationReverseDNS`, `AIVerificationNone` |
| `AIVerificationResult` | `EventAIVerification.Result`, `AIVerification.Result` | `AIVerificationPass`, `AIVerificationFail`, `AIVerificationNotAttempted` |
| `Environment` | `EventObject.Environment` | `EnvironmentProduction`, `EnvironmentStaging`, `EnvironmentDevelopment` |
| `RiskPlatform` | `EventDevice.Platform`, `EventRiskReport.Platform` | `RiskPlatformWeb`, `RiskPlatformIOS`, `RiskPlatformAndroid` |
| `RiskSource` | `EventRiskReport.Source` | `RiskSourceKey`, `RiskSourceOrganization`, `RiskSourceDefault` |
| `RefusalReason` | `Refusal.Reason` | `RefusalExpiredKey`, `RefusalRevokedKey`, `RefusalOriginNotAllowed`, `RefusalSecretKeyInApp`, `RefusalAppNotConfigured`, `RefusalAppNotAllowed`, `RefusalOrganizationSuspended`, `RefusalBillingBlocked`, `RefusalNoCredit`, `RefusalRateLimited` |
| `RateLimitScope` | `APIError.RateLimitScope`, `Refusal.Scope` | `RateLimitScopeKey`, `RateLimitScopeOrganization`, `RateLimitScopeOrganizationNonproduction`, `RateLimitScopeOrganizationReserve`, `RateLimitScopeProjectShare`, `RateLimitScopeAddress`, `RateLimitScopeDaily` |
| `BillingStatus` | `previous_status` and `current_status` in the data of a `billing.status_changed` webhook | `BillingStatusFree`, `BillingStatusActive`, `BillingStatusPastDue`, `BillingStatusBlocked` |
| `VerifyReason` | `VerifyResult.Reason` | `VerifyReasonOK` (`""`), `VerifyNotFound`, `VerifyTooOld`, `VerifyTagMismatch`, `VerifyUnidentifiable`, `VerifyUnscored`, `VerifyAlreadyConsumed` |
| `WebhookEventType` | `WebhookEvent.Type` | `WebhookIdentificationCompleted`, `WebhookIdentificationRefused`, `WebhookVisitorSuspect`, `WebhookBillingStatusChanged`, `WebhookUsageDailySettled`, `WebhookTest` |
| `WebhookEnvironment` | `WebhookEvent.Environment` | `WebhookEnvironmentLive`, `WebhookEnvironmentTest` |

A value the server adds after this release still decodes, as a value no constant names. A nullable field is a pointer to the named type, so compare through it, such as `*event.Network.Anonymity == fingerly.AnonymityNetworkNone`. A `string` variable needs a conversion to compare, such as `fingerly.Signal(name)`.

`EventVisitor.Kind` says what sort of client made the request. When it is `VisitorKindAIBot`, `EventVisitor.AI` (`*EventAI`) names the agent: `ID` and `Provider` (fixed identifiers, such as `AIAgentIDChatGPTUser` and `AIProviderOpenAI`), `Name` and `ProviderName` (display text, such as `ChatGPT-User` and `OpenAI`), `Purpose`, `Runtime`, `Declared`, and `Verification` with `Method` and `Result`. On every other event `AI` is nil. Code compares `ID` and `Provider` against the constants, never `Name` or `ProviderName`, which can change. `ID` and `Provider` are set exactly when `Declared` is true, and nil otherwise. `ID` names a claim, not a verified identity, so a decision to let an agent in also checks that `Verification.Result` is `AIVerificationPass`. `Verification.Result` is `AIVerificationPass` (confirmed to come from the operator it names), `AIVerificationFail` (the name is borrowed: the request did not come from that operator) or `AIVerificationNotAttempted` with method `AIVerificationNone` (it could not be confirmed; the name is only the client's claim). `Verification.Method` names which check confirmed it, such as `AIVerificationSignature` or `AIVerificationIPList`. Only clients that run the browser SDK produce events, so a crawler that does not run JavaScript never appears; [AI crawlers your server served](#ai-crawlers-your-server-served) covers those. `EventListParams` narrows a listing by `Kind`, `AIAgent` (an `AIAgentID`), `AIProvider` (an `AIProvider` identifier, not a name such as `OpenAI`) and `AIPurpose`, next to `Visitor` and `Level`; an identifier the server does not know is answered `422`:

```go
page, err := client.Events.List(ctx, &fingerly.EventListParams{
	Kind:    fingerly.VisitorKindAIBot,
	AIAgent: fingerly.AIAgentIDChatGPTAgent,
})
if err != nil {
	return err
}
for _, event := range page.Rows {
	if ai := event.Visitor.AI; ai != nil && ai.ID != nil && *ai.ID == fingerly.AIAgentIDChatGPTAgent &&
		ai.Verification.Result == fingerly.AIVerificationPass {
		// The agent, verified.
		log.Printf("%s at %s", ai.Name, event.OccurredAt)
	}
}
```

## Verify a backend action

Verify the event with a server-only key, then apply your own policy to the server's verdict. Do not authorize an action using scores or visitor identifiers supplied by the browser. Tags correlate events; they do not replace your application's authentication or replay protection. Never put a personal identifier (user ID, email, install ID, advertising ID) in a tag: the server keeps tag values in long-lived rollups.

`client.Events.Verify` reads the event and runs these checks in order, stopping at the first that fails, whose `VerifyReason` it reports:

1. `VerifyNotFound` (`"not_found"`): the event does not exist. `VerifyResult.Event` and `VerifyResult.Read` are nil only for this reason.
2. `VerifyTooOld` (`"too_old"`): it occurred more than `MaxAgeSeconds` ago (300 by default, `DefaultVerifyMaxAge`), or its `occurred_at` is missing or unreadable.
3. `VerifyTagMismatch` (`"tag_mismatch"`): `Tag` was given and the event's tag is not exactly that, or the event has none. A nil `Tag` skips this check; an empty one is refused.
4. `VerifyUnidentifiable` (`"unidentifiable"`): `Visitor.Identifiable` is false.
5. `VerifyUnscored` (`"unscored"`): `Risk` is nil.
6. `VerifyAlreadyConsumed` (`"already_consumed"`): every check above passed, but the event was already consumed.

Only when every other check passes does `Verify` consume the event, last, so one event backs one decision and a replayed request id fails. Set `SkipConsume: true` to check without consuming. When everything passes, `OK` is true and `Reason` is `VerifyReasonOK` (`""`). A negative `MaxAgeSeconds` or an empty `Tag` returns `ErrInvalidVerifyOptions` before any request.

A failed check is a result, not an error. Every other failure is returned unchanged as the error, including `ErrEventPending`, which is not a verdict. `Verify` never looks at the score's value, the level or the signals: that policy stays with you. `VerifyResult.Event` is the event object it read, and `VerifyResult.Read` the whole answer, with `HasDocument` and the document.

<details>
<summary>Complete verification server</summary>

```go
package main

import (
	"errors"
	"log"
	"net/http"
	"os"
	"strconv"

	"github.com/fingerly-io/fingerly-go"
)

var client = fingerly.New(os.Getenv("FINGERLY_SECRET_KEY"))

// POST /checkout/{request_id}
func checkout(w http.ResponseWriter, r *http.Request) {
	tag := "checkout"
	result, err := client.Events.Verify(r.Context(), r.PathValue("request_id"),
		&fingerly.VerifyOptions{Tag: &tag})
	var apiErr *fingerly.APIError
	switch {
	case errors.Is(err, fingerly.ErrEventPending) && errors.As(err, &apiErr):
		// Not decided yet, not fraud: ask the caller to come back.
		wait := 2
		if apiErr.RetryAfter != nil {
			wait = *apiErr.RetryAfter
		}
		w.Header().Set("Retry-After", strconv.Itoa(wait))
		http.Error(w, "verification pending", http.StatusServiceUnavailable)
		return
	case err != nil:
		http.Error(w, "verification unavailable", http.StatusBadGateway)
		return
	case !result.OK:
		// not_found, too_old, tag_mismatch, unidentifiable, unscored or
		// already_consumed.
		http.Error(w, "verification failed: "+string(result.Reason), http.StatusForbidden)
		return
	}
	// The event is recent, tagged, identified, scored and now consumed. The
	// score policy is yours: result.Event.Risk, Signals and
	// result.Read.ParseDocument().
	event := result.Event
	if event.Risk.Level == fingerly.SuspectLevelHigh {
		http.Error(w, "checkout refused", http.StatusForbidden)
		return
	}
	if g := event.Signals.Get(fingerly.SignalAttestationFailed); g != nil && g.Result == fingerly.CheckResultFound {
		http.Error(w, "attestation failed", http.StatusForbidden)
		return
	}
	if doc, err := result.Read.ParseDocument(); err == nil && doc != nil && doc.Attestation != nil &&
		doc.Attestation.State == fingerly.AttestationStateFailed {
		http.Error(w, "attestation failed", http.StatusForbidden)
		return
	}
	_, _ = w.Write([]byte("ok"))
}

func main() {
	http.HandleFunc("POST /checkout/{request_id}", checkout)
	log.Fatal(http.ListenAndServe(":8080", nil))
}
```

</details>

To consume an event on its own, call `client.Events.Consume`. It is a POST with no body and is never retried. The first call returns a `*ConsumeResult` with `ConsumedAt` and `First`; any later call returns an `*EventAlreadyConsumedError`, which matches `ErrEventAlreadyConsumed` with `errors.Is`, reaches its `*APIError` (status `409`, code `event_already_consumed`) with `errors.As`, and carries `ConsumedAt` from the first call, or `""` when the answer did not say.

```go
_, err := client.Events.Consume(ctx, requestID)
var consumed *fingerly.EventAlreadyConsumedError
if errors.As(err, &consumed) {
	// Already used at consumed.ConsumedAt: refuse the replay.
}
```

## DeviceCheck bits on iOS

When DeviceCheck is turned on for the project's Apple key, Fingerly holds two Apple DeviceCheck tokens of an iOS identification for one hour, a read token and a write token. `client.DeviceCheck` spends each once: `Query` the read token to read the two bits Apple keeps for the device, `Write` the write token to set them. The bits survive a reinstall and mean what you decide.

```go
bits, err := client.DeviceCheck.Query(ctx, requestID)
// bits.Found, bits.Bit0, bits.Bit1, bits.LastUpdate ("YYYY-MM")

_, err = client.DeviceCheck.Write(ctx, requestID, fingerly.DeviceCheckWrite{Bit0: fingerly.Bool(true)})
```

Apple treats a DeviceCheck token as single-use, so one identification supports one read and one write. A once-per-device free trial does both on the identification that asks for the trial:

1. Call `Query`. If the bits say the device already had one, refuse it.
2. Otherwise grant the trial and record the grant in your own data, with the device not yet marked.
3. Call `Write` with the bit and the same request ID, then mark the record. Until the write lands, your own record is what stops a second trial.

Each answer has a sentinel for `errors.Is`; the concrete error is an `*APIError`:

| Sentinel | Status and code | What to do |
| --- | --- | --- |
| `ErrDeviceCheckNotHeld` | `404 device_check_not_held` | No token for that call. Decide without the bits. |
| `ErrDeviceCheckSpent` | `409 device_check_spent` | Already used, or not the request it was first used for. Use another identification. |
| `ErrDeviceCheckBusy` | `409 device_check_busy` | Another call is using it. Retry in a moment. |
| `ErrCredentialUnavailable` | `409 credential_unavailable` | Fix the Apple key, then retry within the hour. |
| `ErrBitsRequired` | `422 bits_required` | Name `Bit0`, `Bit1` or both. Also returned, without a request, by a `Write` naming neither. |
| `ErrAppleRejected` | `422 apple_rejected` | Apple rejected the token; `APIError.AppleStatus` holds Apple's HTTP status. |
| `ErrDeviceCheckUnavailable` | `503 device_check_unavailable` | The token is kept. Retry the same call within the hour. |

A retry must be the same request: while a token is kept after an answer that was not definite, the API accepts only the call and bits it was first used for, and answers a second read, or a write with other bits, with `device_check_spent`. The SDK retries a `503` or a call that got no complete answer up to twice, with the identical request, and nothing else. When you retry later yourself, repeat the same call with the same bits.

## Verify webhooks

Verify the exact raw bytes before decoding them. Signatures cover the timestamp and body. The default replay tolerance is five minutes; persist processed `WebhookEvent.ID` values to deduplicate deliveries. During signing-secret rotation, any matching signature among the first 32 in the comma-separated header is accepted. Malformed or missing input is a false result, never a panic.

`fingerly.ParseWebhook(body)` then decodes the delivery into a `*WebhookEvent`: the envelope (`ID`, `Type`, `Version`, `OrganizationID`, `Environment`, `CreatedAt`) and its data. `Data` always holds the payload as it arrived. For `identification.completed` and `visitor.suspect`, `Event` is the event object, the same one `Events.Get` answers; for `identification.refused`, `Refusal` carries `RequestID`, `SDKKeyID`, `ProjectID` (nil when the request named no key that exists), `Reason`, `Status`, `RetryAfterSeconds`, `Scope` and `Suppressed`. Any other type leaves both nil, so a new type needs no SDK upgrade: decode `Data` into the shape it documents. An event whose level is `high` is sent as both `identification.completed` and `visitor.suspect` with the same data, so subscribe to one of the two.

```go
http.HandleFunc("POST /webhooks/fingerly", func(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	if !fingerly.VerifyWebhook(os.Getenv("FINGERLY_WEBHOOK_SECRET"), body,
		r.Header.Get("X-Fingerly-Timestamp"), r.Header.Get("X-Fingerly-Signature")) {
		http.Error(w, "invalid signature", http.StatusBadRequest)
		return
	}
	delivery, err := fingerly.ParseWebhook(body)
	if err != nil {
		http.Error(w, "unreadable delivery", http.StatusBadRequest)
		return
	}
	switch delivery.Type {
	case fingerly.WebhookVisitorSuspect:
		if g := delivery.Event.Signals.Get(fingerly.SignalTor); g != nil && g.Result == fingerly.CheckResultFound {
			// Review the visitor.
		}
	case fingerly.WebhookIdentificationRefused:
		if delivery.Refusal.Reason == fingerly.RefusalRateLimited {
			// Look at the traffic of delivery.Refusal.SDKKeyID.
		}
	}
	w.WriteHeader(http.StatusNoContent)
})
```

## First-party proxy

Content blockers refuse browser requests to third-party APIs, and a refused identification is a visitor never identified. Mount the proxy on a path of your own site and those requests become first-party. The proxy key is what lets that hop declare the visitor's real address, origin and user agent; a public key alone never can, so nobody can spoof them.

Create a proxy in the dashboard (**Integration > Proxy keys**) and mount the handler at the path it issued, here `/k7x2qm4a`:

```go
package main

import (
	"log"
	"net"
	"net/http"
	"os"

	fingerly "github.com/fingerly-io/fingerly-go"
)

func main() {
	proxy, err := fingerly.NewProxy(fingerly.ProxyOptions{
		ProxyKey: os.Getenv("FINGERLY_PROXY_KEY"),
		Path:     "/k7x2qm4a",
		ClientIP: func(r *http.Request) string {
			// The header your load balancer or CDN sets, else the TCP peer.
			if address := r.Header.Get("X-Real-IP"); address != "" {
				return address
			}
			host, _, _ := net.SplitHostPort(r.RemoteAddr)
			return host
		},
	})
	if err != nil {
		log.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.Handle("/k7x2qm4a", proxy)
	log.Fatal(http.ListenAndServe(":8080", mux))
}
```

Trust that header only when traffic can reach the server through that load balancer or CDN alone; otherwise a visitor can set it. `Proxy` implements `http.Handler`, so every router built on net/http takes it directly, and fiber through its adaptor:

| Router | Mount |
| --- | --- |
| net/http | `mux.Handle("/k7x2qm4a", proxy)` |
| gorilla/mux | `router.Handle("/k7x2qm4a", proxy)` |
| chi | `r.Handle("/k7x2qm4a", proxy)` |
| gin | `router.Any("/k7x2qm4a", gin.WrapH(proxy))` |
| echo | `e.Any("/k7x2qm4a", echo.WrapHandler(proxy))` |
| fiber | `app.All("/k7x2qm4a", adaptor.HTTPHandler(proxy))` |

Then point the client SDK at the same path. Browser and proxied native SDKs post a single `v: 3` identification envelope there, with nothing appended:

```ts
const fingerly = await load({ apiKey: 'fly_pk_…', endpoints: '/k7x2qm4a' })
```

Unlike `New`, `NewProxy` reports configuration errors immediately: a proxy is wired up once at start-up, where an error is natural to handle.

### What the proxy does

With `Path` set it answers only that path, matched exactly: a trailing or doubled slash, a dot segment, an encoded character, a different case or a path under it (including retired `/supplement` paths) all get `404`. `Path` is optional: leave it empty when the route already sends only that path to the handler, and behind `http.StripPrefix`, which changes the path the handler sees. It must be an absolute path such as `/k7x2qm4a`, or `NewProxy` returns an error. Only `POST` (plus `OPTIONS` when `AllowedOrigins` is configured) is accepted, compared case-sensitively; any other method, `post` included, gets `405`. Every answer the proxy writes itself, `404` and `405` included, carries `Cache-Control: no-store`.

Every forwarded request goes with its raw body bytes untouched (never JSON re-encoded) to one URL, `https://api.fingerly.io/api/v1/ingest` (`APIVersion` and `Upstream` change its version and origin). Event reads need a secret key and stay unreachable from a browser by construction.

`Upstream` must be a bare `https://` origin: scheme, host and optional port, with no path, query, fragment, credentials, space or control byte, or `NewProxy` returns an error. A plain `http://` upstream is accepted only for `127.0.0.1`, `localhost` or `[::1]`, and only with `AllowInsecureLoopback: true`, which is meant for a local test harness. Redirects are never followed, with the shared pool or your own `Transport`; an upstream `3xx`, or a status outside `200` to `599`, gets `502`.

| Situation | Answer |
| --- | --- |
| Path other than the configured one | `404` |
| Method other than `POST` (or `OPTIONS` with `AllowedOrigins` configured) | `405` |
| Neither an `Origin` nor a validated `X-Fingerly-SDK-Platform` | `400` (`missing_origin`) |
| Public key from a different environment than the proxy key | `401` |
| Body over 1 MiB | `413` |
| `Timeout` passed | `504` |
| Upstream `3xx` or a status outside `200` to `599` | `502` |
| Any other upstream failure: refused, reset, DNS, a truncated or malformed answer, an answer over 4 MiB | `502` |
| `ClientIP` returns no valid address | `500` with "The client IP callback returned no valid address" |

The caller must present a public key from the same environment as the proxy key, or the request gets `401`. Incoming headers follow the sanitize-and-restore sequence: all incoming `X-Fingerly-*`, `Cookie` and `Authorization` headers are stripped, restoring `X-Fingerly-SDK-Platform` only if it matched an exact lowercase native or bridge platform (`ios`, `android`, `react-native`, `react-native-ios`, `react-native-android`, `flutter`, `flutter-ios`, `flutter-android`, `lynx-ios`, `lynx-android`, `capacitor`, `kotlin-multiplatform`). A request carries one channel upstream: with an `Origin` it goes as a browser request (`X-Fingerly-Origin`) and the platform header is not forwarded; without one, the validated platform is. When both `Origin` and a validated `X-Fingerly-SDK-Platform` are absent, the proxy rejects locally with `400` (`missing_origin`), and it never synthesizes `X-Fingerly-Origin` from `Host`, `Referer` or the request URL. Bodies over 1 MiB get `413`. Alongside verified proxy metadata (`X-Fingerly-Host` included), only `Content-Type`, `X-Api-Key`, `User-Agent`, `Idempotency-Key`, `Sec-Fetch-*`, `Sec-CH-UA-*`, `Signature`, `Signature-Input` and `Signature-Agent` (each dropped when over 4096 bytes) are forwarded. The proxy reports itself upstream as `go/1.0.0`, which the dashboard shows per proxy.

One deadline, `Timeout` (5 seconds by default), covers the whole upstream exchange, body included, so a trickling answer cannot stretch it. When it passes the browser gets `504`; any other upstream failure (refused, reset, DNS, a truncated or malformed answer, an answer over 4 MiB) gets `502`. Both carry a short `text/plain` body and `Cache-Control: no-store`. The answer is read in full before anything is written, so a broken upstream never reaches the browser as a `200`. A visitor who disconnects cancels the upstream call, except under fiber, whose adaptor has no disconnect signal, so the call runs to `Timeout`.

`Timeout` bounds the upstream call, not the visitor's upload: a client that trickles its request body holds a handler until your `http.Server` gives up, so set `ReadHeaderTimeout` and `ReadTimeout` on it. A bare `http.ListenAndServe` has neither.

Each failure is reported once: to `ProxyOptions.OnError` if you set it, otherwise as one line through `slog.Default()`. `failure.Err` names the kind of failure only (a timeout, an unreachable upstream, a TLS failure, an unrelayable status or answer), never the upstream host, port or URL, and never a key.

```go
OnError: func(r *http.Request, failure *fingerly.ProxyError) {
	log.Printf("identification proxy answered %d: %v", failure.Status, failure.Err)
},
```

Responses are marked `no-store`, and the only upstream headers relayed back are `Content-Type`, `X-Request-Id`, `RateLimit-Limit`, `RateLimit-Remaining` and `Retry-After`, so nothing on the response names Fingerly. Use the path the dashboard issued: blockers look for words such as `fingerprint`, `tracking`, `analytics` and `fingerly` in the URL.

> **`ClientIP` is the one thing you must get right.** Resolve it from a header your own infrastructure sets, such as your load balancer's or CDN's, and fall back to `r.RemoteAddr`. Never read the left-most `X-Forwarded-For` value: the visitor writes it. It must return exactly one IPv4 or IPv6 address. Anything else (empty, a list, a port) is a configuration error: the proxy answers `500` with "The client IP callback returned no valid address", calls nothing upstream, and reports it once.

## AI crawlers your server served

Most AI crawlers and fetchers (GPTBot, ClaudeBot and the like) read a page's HTML and never run its JavaScript, so the browser SDK never sees them. `AgentSightings` reports the requests your server served to Fingerly, which says what sent each one, and remembers the answers so your code can ask in memory. Its counts appear in the dashboard next to the agents the browser SDK identified.

Build one per process from a client made with a secret key, wrap your site in its middleware, and shut it down after your server stops:

```go
client := fingerly.New(os.Getenv("FINGERLY_SECRET_KEY"))

sightings, err := fingerly.NewAgentSightings(client, fingerly.AgentSightingsOptions{
	// The same trusted source as ProxyOptions.ClientIP: never the left-most X-Forwarded-For.
	ClientIP: func(r *http.Request) string {
		if address := r.Header.Get("X-Real-IP"); address != "" {
			return address
		}
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		return host
	},
})
if err != nil {
	log.Fatal(err)
}

server := &http.Server{Addr: ":8080", Handler: sightings.Middleware(site)}
go func() {
	if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}()

// On SIGTERM, stop serving, then send what is still waiting, within one deadline.
ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
defer stop()
<-ctx.Done()
shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
defer cancel()
server.Shutdown(shutdown)
sightings.Shutdown(shutdown)
```

`sightings.Shutdown(ctx)` stops the background goroutine and sends what is waiting, and gives up when `ctx` is done, so one deadline bounds the whole shutdown. `sightings.Close()` does the same without a deadline of its own: each batch has 5 seconds, and it stops at the first batch Fingerly does not take. Both are safe to call more than once and from several goroutines, `OnError` included; requests served afterwards are not reported. Never rely on `defer sightings.Close()` in `main` next to `log.Fatal(http.ListenAndServe(...))`: `log.Fatal` exits without running deferred calls, so what was waiting is lost.

`Middleware` takes any `http.Handler`, so it works with every router built on net/http (`r.Use(sightings.Middleware)` in chi, `router.Use(sightings.Middleware)` in gorilla/mux). The writer it hands your handler keeps `http.Flusher`, `http.Hijacker`, `io.ReaderFrom`, `http.Pusher`, `http.CloseNotifier` and `http.ResponseController` working, and a page written without a `Content-Type` is reported by the type net/http sniffs for it. From a stack that does not use net/http handlers, call `sightings.Report(r, contentType)` once the response is written.

Ask what sent a request with `Lookup`. It answers from memory only and never fails: a request it has no answer for is `fingerly.AgentUnknown`, which means "serve as usual". Compare against the named constants:

```go
answer := sightings.Lookup(r)
switch {
case answer == fingerly.AgentUnknown:
	// Not answered yet: serve as usual.
case answer.AI != nil && answer.AI.Verification.Result == fingerly.AIVerificationFail:
	// It names an AI agent, and checking that claim failed.
case answer.AI != nil && answer.AI.Purpose == fingerly.AIPurposeTraining:
	// A training crawler.
case answer.VisitorKind == fingerly.VisitorKindSearchCrawler:
	// A search engine crawler, such as Googlebot.
}
```

The first request from a client is answered `AgentUnknown`; once Fingerly has answered (within about two seconds), the same user agent from the same address is answered from memory for as long as the API allows. A request carrying `Signature` and `Signature-Input` is never remembered, so `Lookup` answers it `AgentUnknown`. A request Fingerly could not use is answered `fingerly.VisitorKindUnknown` with a TTL of 0, so it is never remembered and `Lookup` answers it `AgentUnknown` too; the other requests of the batch are answered as usual.

**What is reported.** By default, every response with a `Content-Type` of `text/html` or `application/xhtml+xml`, plus every request for `/robots.txt`, `/llms.txt` and `/llms-full.txt`, whatever the status. Static assets, API routes and health checks are left out. Change that with `ContentTypes` (replaces the default list), `IncludePaths` (path prefixes reported whatever their content type) and `ExcludePaths` (path prefixes never reported, which win over every other rule). Reporting never depends on the user agent, the address or any request header.

**What is sent.** For each reported request: the `User-Agent` header (a request whose user agent is over 4096 bytes is not reported), the address from `ClientIP` (a request whose address does not resolve is not reported), the `Host`, the method, the `Signature`, `Signature-Input` and `Signature-Agent` headers when present (each left out when over 4096 bytes), and how many times that request was seen since it was last reported. Never the path, the query string, cookies, `Authorization`, any other header, the body or the response. None of these fields is ever logged.

**Memory.** Answers live in a least-recently-used cache of `CacheSize` entries (4096 by default, about 1.5 MB; at most `fingerly.MaxAgentCacheSize`, 65536, about 25 MB). Waiting reports are capped at 1000; past that, a new request is not reported and `sightings.Dropped()` counts it, while requests already waiting keep counting. Repeats of the same request fold into one report with a count.

**Never in the way.** Reports go from one background goroutine, in batches of up to 200, after each response is written, so serving never waits on the network. A batch goes when 200 requests or 64 KiB are waiting, or two seconds after the oldest, with a 5 second deadline. When Fingerly asks the SDK to slow down (`429`), it waits as long as `Retry-After` says (at most a day) and keeps counting; when Fingerly is unavailable, it retries with a backoff from 1 to 60 seconds; a refused key pauses reporting for a minute; a `422` (no request in the batch was usable) drops the batch. Failures are reported at most once a minute to `OnError`, or as one line through `slog.Default()`, and never carry a key, an address, a user agent or any header. `OnError` may be called from several goroutines at once. A panic in `ClientIP` or `OnError` is recovered and reported: the request is served as usual and not reported, and the background goroutine keeps running. Whatever happens, requests keep being served and `Lookup` keeps answering.

In a serverless function, call `sightings.Flush(ctx)` before the invocation ends. `client.Agents.Sightings(ctx, items)` is the call underneath, for a reporter of your own; a `429` from it is an `*APIError` whose `RetryAfter` and `RateLimitScope` (`fingerly.RateLimitScopeDaily` for the daily allowance) say when to report again.

## Development and release preparation

```sh
gofmt -l .
go vet ./...
go test -race -cover ./...
go run tools/synccontract.go     # refresh the vendored contract snapshot
```

The vendored synthetic contract snapshot makes tests independent of sibling repositories. To update it from the integration workspace, set `FINGERLY_CONTRACT_DIR` to its `contract` directory. The snapshot's hashes are checked by `go test`, so there is no separate check step. Never put production secrets in fixtures.

<details>
<summary>Source structure</summary>

`fingerly.go` holds the `Client` and its options. `transport.go` performs authenticated requests and maps failures to `*APIError`. `events.go` owns the event reads and the list filters; `event.go` and `signals.go` own the event object they decode into, `decode.go` the rule that every key is present, and `models.go` the archived document. `verify.go` verifies and consumes an event for a backend decision. `device_check.go` reads and writes an event's DeviceCheck bits. `webhooks.go` verifies signatures and parses deliveries. `proxy.go` is the same-origin handler. `config.go` validates every caller-supplied option: keys, origins, API versions and durations, all before any network access. `errors.go` holds the error type and its sentinels.

</details>

## Requirements

- Go 1.22 or newer (`go 1.22` in `go.mod`; CI runs Go 1.22, 1.24 and 1.25).
- No dependencies outside the standard library.

## Documentation

- [Go SDK guide](https://docs.fingerly.io/docs/sdks/go)
- [Package reference on pkg.go.dev](https://pkg.go.dev/github.com/fingerly-io/fingerly-go)
- [Reading events](https://docs.fingerly.io/docs/reading-events) and [Webhooks](https://docs.fingerly.io/docs/webhooks)
- [Proxy integrations](https://docs.fingerly.io/docs/proxy-integrations)
- [API reference](https://docs.fingerly.io/reference/overview)

## Help

Open an issue on this repository, or write to [support@fingerly.io](mailto:support@fingerly.io). Security issues: [security@fingerly.io](mailto:security@fingerly.io).

## Licence

Apache-2.0. See [LICENSE](https://github.com/fingerly-io/fingerly-go/blob/main/LICENSE).
