package fingerly

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The vendored snapshot makes these tests independent of sibling repositories.
// Refresh it with: go run tools/synccontract.go
const contractDir = "contract"

type contractFixtures struct {
	Responses []struct {
		Name   string          `json:"name"`
		Schema string          `json:"schema"`
		Status int             `json:"status"`
		Body   json.RawMessage `json:"body"`
	} `json:"responses"`
	Webhooks []struct {
		Name      string `json:"name"`
		Secret    string `json:"secret"`
		Payload   string `json:"payload"`
		Timestamp string `json:"timestamp"`
		Signature string `json:"signature"`
		Valid     bool   `json:"valid"`
	} `json:"webhooks"`
}

func loadFixtures(t *testing.T) contractFixtures {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(contractDir, "fixtures.json"))
	if err != nil {
		t.Fatalf("read fixtures: %v", err)
	}
	var fixtures contractFixtures
	if err := json.Unmarshal(raw, &fixtures); err != nil {
		t.Fatalf("decode fixtures: %v", err)
	}
	return fixtures
}

// respondRaw answers with a fixture body exactly as the server recorded it.
func respondRaw(status int, body json.RawMessage) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write(body)
	}
}

func TestContractSnapshotMatchesItsManifest(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(contractDir, "manifest.json"))
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}
	var manifest struct {
		Files map[string]string `json:"files"`
	}
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatalf("decode manifest: %v", err)
	}
	if len(manifest.Files) == 0 {
		t.Fatal("the manifest records no files")
	}
	for name, want := range manifest.Files {
		content, err := os.ReadFile(filepath.Join(contractDir, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if got := hex.EncodeToString(sha256Sum(content)); got != want {
			t.Errorf("%s is stale: hash %s, manifest records %s", name, got, want)
		}
	}
}

// Every response fixture of the contract is read here, by its schema: a
// fixture with a schema this test does not know fails it, so a new shape
// cannot go unread.
func TestReadsEveryResponseFixture(t *testing.T) {
	fixtures := loadFixtures(t).Responses
	if len(fixtures) == 0 {
		t.Fatal("the contract has no response fixtures")
	}
	for _, fixture := range fixtures {
		t.Run(fixture.Name, func(t *testing.T) {
			switch fixture.Schema {
			case "EventReadOut":
				rec := newRecorder(t, respondRaw(fixture.Status, fixture.Body))
				read, err := testClient(rec).Events.Get(context.Background(), "id")
				if err != nil {
					t.Fatalf("Get: %v", err)
				}
				sameJSON(t, read, fixture.Body)
				if !bytes.Equal(read.Raw, fixture.Body) {
					t.Error("Raw is not the body as it arrived")
				}
			case "EventListOut":
				rec := newRecorder(t, respondRaw(fixture.Status, fixture.Body))
				list, err := testClient(rec).Events.List(context.Background(), nil)
				if err != nil {
					t.Fatalf("List: %v", err)
				}
				if list.Rows == nil {
					t.Error("rows decoded as nil")
				}
				sameJSON(t, list, fixture.Body)
			case "EventObject":
				var event EventObject
				if err := json.Unmarshal(fixture.Body, &event); err != nil {
					t.Fatalf("decode: %v", err)
				}
				want := map[string]any{}
				if err := json.Unmarshal(fixture.Body, &want); err != nil {
					t.Fatal(err)
				}
				delete(want, "future_key") // kept in Raw, checked below
				sameJSON(t, event, want)
			case "WebhookEnvelope":
				delivery, err := ParseWebhook(fixture.Body)
				if err != nil {
					t.Fatalf("ParseWebhook: %v", err)
				}
				var envelope struct {
					Data json.RawMessage `json:"data"`
				}
				if err := json.Unmarshal(fixture.Body, &envelope); err != nil {
					t.Fatal(err)
				}
				switch delivery.Type {
				case WebhookIdentificationCompleted, WebhookVisitorSuspect:
					if delivery.Event == nil || delivery.Refusal != nil {
						t.Fatalf("event %v refusal %v", delivery.Event, delivery.Refusal)
					}
					sameJSON(t, delivery.Event, envelope.Data)
				case WebhookIdentificationRefused:
					if delivery.Refusal == nil || delivery.Event != nil {
						t.Fatalf("event %v refusal %v", delivery.Event, delivery.Refusal)
					}
					sameJSON(t, delivery.Refusal, envelope.Data)
				default:
					t.Fatalf("type %q", delivery.Type)
				}
				if !bytes.Equal(delivery.Data, envelope.Data) {
					t.Error("Data is not the payload as it arrived")
				}
			case "IdentifyBackendOut":
				// What a secret key reads from /identify: the event object,
				// or null on a replay of a record that holds none.
				var answer struct {
					RequestID string       `json:"request_id"`
					Event     *EventObject `json:"event"`
				}
				if err := json.Unmarshal(fixture.Body, &answer); err != nil {
					t.Fatalf("decode: %v", err)
				}
				if answer.Event != nil && answer.Event.RequestID != answer.RequestID {
					t.Errorf("event %q in answer %q", answer.Event.RequestID, answer.RequestID)
				}
				if (answer.Event == nil) != strings.HasSuffix(fixture.Name, "_replay") {
					t.Errorf("event is %v", answer.Event)
				}
			case "IdentifyOut", "IdentifyLegacyFlat":
				// The client contract, which the browser and mobile SDKs read;
				// a server SDK never receives it.
				var answer map[string]any
				if err := json.Unmarshal(fixture.Body, &answer); err != nil {
					t.Fatalf("decode: %v", err)
				}
				if _, ok := answer["event"]; ok {
					t.Error("a client answer carries the event object")
				}
			case "AgentSightingsOut":
				readSightingsFixture(t, fixture.Body)
			case "ErrorResponse":
				// TestMapsEveryErrorFixture.
				if fixture.Status < 400 {
					t.Errorf("status %d", fixture.Status)
				}
			default:
				t.Fatalf("schema %q is not read by this SDK", fixture.Schema)
			}
		})
	}
}

// readSightingsFixture answers a sightings report with the fixture.
func readSightingsFixture(t *testing.T, body json.RawMessage) {
	t.Helper()
	rec := newRecorder(t, respondRaw(http.StatusOK, body))
	answer, err := testClient(rec).Agents.Sightings(context.Background(), nil)
	if err != nil {
		t.Fatalf("Sightings: %v", err)
	}
	if answer.RulesVersion == "" || len(answer.Items) == 0 {
		t.Errorf("answer is %+v", answer)
	}
}

// sameJSON fails unless got, encoded again, is the JSON want holds. Two
// strings that are both RFC 3339 times compare as instants, since Go writes a
// whole second without its milliseconds.
func sameJSON(t *testing.T, got any, want any) {
	t.Helper()
	encoded, err := json.Marshal(got)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	var have, expected any
	if err := json.Unmarshal(encoded, &have); err != nil {
		t.Fatalf("decode encoded: %v", err)
	}
	raw, ok := want.(json.RawMessage)
	if !ok {
		if raw, err = json.Marshal(want); err != nil {
			t.Fatalf("encode want: %v", err)
		}
	}
	if err := json.Unmarshal(raw, &expected); err != nil {
		t.Fatalf("decode want: %v", err)
	}
	if path, ok := sameValue("", have, expected); !ok {
		t.Errorf("%s differs:\n got %s\nwant %s", path, encoded, raw)
	}
}

func sameValue(path string, got, want any) (string, bool) {
	switch w := want.(type) {
	case map[string]any:
		g, ok := got.(map[string]any)
		if !ok || len(g) != len(w) {
			return path, false
		}
		for key, value := range w {
			if p, ok := sameValue(path+"."+key, g[key], value); !ok {
				return p, false
			}
		}
		return "", true
	case []any:
		g, ok := got.([]any)
		if !ok || len(g) != len(w) {
			return path, false
		}
		for i := range w {
			if p, ok := sameValue(path+"."+strconv.Itoa(i), g[i], w[i]); !ok {
				return p, false
			}
		}
		return "", true
	case string:
		g, ok := got.(string)
		if !ok {
			return path, false
		}
		if g == w {
			return "", true
		}
		gt, gerr := time.Parse(time.RFC3339Nano, g)
		wt, werr := time.Parse(time.RFC3339Nano, w)
		return path, gerr == nil && werr == nil && gt.Equal(wt)
	default:
		return path, reflect.DeepEqual(got, want)
	}
}

// decodeFixtureEvent decodes a fixture that is an event object.
func decodeFixtureEvent(t *testing.T, name string) EventObject {
	t.Helper()
	var event EventObject
	if err := json.Unmarshal(responseFixture(t, name), &event); err != nil {
		t.Fatalf("decode %s: %v", name, err)
	}
	return event
}

func responseFixture(t *testing.T, name string) json.RawMessage {
	t.Helper()
	for _, fixture := range loadFixtures(t).Responses {
		if fixture.Name == name {
			return fixture.Body
		}
	}
	t.Fatalf("no %s fixture", name)
	return nil
}

// Each golden event decodes its nulls where the contract puts them.
func TestGoldenEventsKeepTheirNulls(t *testing.T) {
	web := decodeFixtureEvent(t, "event_web")
	if !web.Identifiable() || web.Visitor.ID == nil || *web.Visitor.ID != "X9pL2mRc7KvT4bQw8NdF" ||
		web.Device.Platform != RiskPlatformWeb || web.Network == nil || web.Network.Anonymity == nil ||
		*web.Network.Anonymity != AnonymityNetworkNone || web.StateReason != nil {
		t.Errorf("event_web is %+v", web)
	}
	if g := web.Signals.Get(SignalBot); g == nil || g.Result != CheckResultFound || len(g.Fired) != 1 ||
		g.Fired[0].Signal != SignalAutomation || g.Confidence == nil || *g.Confidence != ConfidenceMedium {
		t.Errorf("bot group is %+v", g)
	}
	if g := web.Signals.Get(SignalIPBlocklist); g == nil || g.Fired == nil || len(g.Fired) != 0 {
		t.Errorf("ip_blocklist group is %+v", g)
	}

	unavailable := decodeFixtureEvent(t, "event_unavailable")
	if unavailable.State != EventStateUnavailable || unavailable.StateReason == nil ||
		*unavailable.StateReason != StateReasonIPDatabaseNotLoaded || unavailable.Scored() ||
		unavailable.Signals != nil || unavailable.Network == nil || unavailable.Network.ASN != nil ||
		unavailable.Network.Location != nil || unavailable.Network.Anonymity != nil {
		t.Errorf("event_unavailable is %+v", unavailable)
	}

	unscored := decodeFixtureEvent(t, "event_unscored")
	if unscored.Scored() || unscored.Risk != nil || unscored.Signals != nil {
		t.Errorf("event_unscored is %+v", unscored)
	}

	unidentifiable := decodeFixtureEvent(t, "event_unidentifiable")
	visitor := unidentifiable.Visitor
	if unidentifiable.Identifiable() || visitor.ID != nil || visitor.Confidence != 0 ||
		visitor.FirstSeenAt != nil || visitor.LastSeenAt != nil || unidentifiable.Velocity == nil ||
		unidentifiable.Velocity.Hours24.Events != nil || unidentifiable.Velocity.Hours24.IPEvents == nil ||
		*unidentifiable.Velocity.Hours24.IPEvents != 310 {
		t.Errorf("event_unidentifiable is %+v", unidentifiable)
	}
	wantAI := EventAI{
		ID: ptr(AIAgentIDChatGPTUser), Name: "ChatGPT-User", Provider: ptr(AIProviderOpenAI),
		ProviderName: "OpenAI", Purpose: AIPurposeUserFetch, Runtime: AIRuntimeProviderCloud, Declared: true,
		Verification: EventAIVerification{Method: AIVerificationIPList, Result: AIVerificationPass},
	}
	if visitor.Kind != VisitorKindAIBot || !reflect.DeepEqual(visitor.AI, &wantAI) {
		t.Errorf("ai is %+v, want %+v", visitor.AI, wantAI)
	}

	if event := decodeFixtureEvent(t, "event_no_address"); event.Network != nil {
		t.Errorf("event_no_address network is %+v", event.Network)
	}
	if event := decodeFixtureEvent(t, "event_no_page"); event.Page != nil {
		t.Errorf("event_no_page page is %+v", event.Page)
	}
	if event := decodeFixtureEvent(t, "event_not_counted"); event.Velocity != nil {
		t.Errorf("event_not_counted velocity is %+v", event.Velocity)
	}
	if event := decodeFixtureEvent(t, "event_before_threshold"); event.Risk == nil || event.Risk.Threshold != nil {
		t.Errorf("event_before_threshold risk is %+v", event.Risk)
	}

	ios := decodeFixtureEvent(t, "event_ios")
	if ios.Device.Platform != RiskPlatformIOS || ios.Device.OS == nil || *ios.Device.OS != OSIOS ||
		ios.Device.Agent == nil || ios.Device.Agent.Version != nil || !ios.Visitor.IsNew ||
		ios.Visitor.LastSeenAt != nil || ios.Visitor.FirstSeenAt == nil || ios.Risk.Score != 0 {
		t.Errorf("event_ios is %+v", ios)
	}

	// Before checks were kept every group is null, though the event is
	// scored; outside its platform, some are.
	nulls := func(event EventObject) int {
		n := 0
		event.Signals.Each(func(_ Signal, entry *EventSignalGroup) {
			if entry == nil {
				n++
			}
		})
		return n
	}
	if event := decodeFixtureEvent(t, "event_before_checks"); !event.Scored() || nulls(event) != 36 {
		t.Errorf("event_before_checks has %d null groups", nulls(event))
	}
	if event := decodeFixtureEvent(t, "event_outside_platform"); nulls(event) == 0 || nulls(event) == 36 {
		t.Errorf("event_outside_platform has %d null groups", nulls(event))
	}

	// A stored event with the old instrumentation names reads with the new.
	android := decodeFixtureEvent(t, "event_stored_old_names")
	group := android.Signals.InstrumentationDetected
	if group == nil || group != android.Signals.Get(SignalInstrumentationDetected) ||
		group.Result != CheckResultFound || group.Fired[0].Signal != SignalInstrumentation {
		t.Errorf("instrumentation group is %+v", group)
	}
	if android.Device.Platform != RiskPlatformAndroid || android.SDK.Platform != SDKPlatformReactNativeAndroid {
		t.Errorf("device %+v sdk %+v", android.Device, android.SDK)
	}
}

// The forward_compat fixture carries a key, a group and an enum value this
// release has no name for: the key stays in Raw, the group in Other, and the
// value as it arrived.
func TestReadsWhatANewerServerAdds(t *testing.T) {
	event := decodeFixtureEvent(t, "forward_compat")
	if event.Visitor.Kind != "future_kind" {
		t.Errorf("kind is %q", event.Visitor.Kind)
	}
	if !bytes.Contains(event.Raw, []byte(`"future_key"`)) {
		t.Error("Raw lost the unknown key")
	}
	future := event.Signals.Other["future_group"]
	if future == nil || future != event.Signals.Get("future_group") || future.Result != CheckResultFound ||
		len(future.Fired) != 1 || future.Fired[0].Signal != "future_signal" {
		t.Errorf("future group is %+v", future)
	}
	var names []Signal
	event.Signals.Each(func(group Signal, _ *EventSignalGroup) { names = append(names, group) })
	if len(names) != 37 || names[0] != SignalTor || names[36] != "future_group" {
		t.Errorf("Each visited %v", names)
	}
}

// The group fields are the contract's groups, in its order: a group the
// server adds fails here until its field is added.
func TestSignalFieldsMatchTheContractGroups(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(contractDir, "fixtures.json"))
	if err != nil {
		t.Fatalf("read fixtures: %v", err)
	}
	var fixtures struct {
		Groups []string `json:"groups"`
	}
	if err := json.Unmarshal(raw, &fixtures); err != nil {
		t.Fatalf("decode fixtures: %v", err)
	}
	var fields []string
	for _, field := range groupFields() {
		fields = append(fields, field.key)
	}
	if strings.Join(fields, ",") != strings.Join(fixtures.Groups, ",") {
		t.Errorf("EventSignals fields %v\nwant the contract groups %v", fields, fixtures.Groups)
	}
	var unscored *EventSignals
	if unscored.Get(SignalVPN) != nil {
		t.Error("Get on nil answered a group")
	}
	unscored.Each(func(Signal, *EventSignalGroup) { t.Error("Each on nil called fn") })
}

func ptr[T any](value T) *T { return &value }

func TestMapsEveryErrorFixture(t *testing.T) {
	for _, fixture := range loadFixtures(t).Responses {
		if fixture.Schema != "ErrorResponse" {
			continue
		}
		t.Run(fixture.Name, func(t *testing.T) {
			rec := newRecorder(t, respondRaw(fixture.Status, fixture.Body))
			_, err := testClient(rec).Events.Get(context.Background(), "id")

			var apiErr *APIError
			if !errors.As(err, &apiErr) {
				t.Fatalf("error is %T, want *APIError", err)
			}
			var want struct {
				Error struct {
					Code string `json:"code"`
				} `json:"error"`
				RequestID string `json:"request_id"`
			}
			if err := json.Unmarshal(fixture.Body, &want); err != nil {
				t.Fatalf("decode fixture: %v", err)
			}
			if apiErr.Status != fixture.Status || apiErr.Code != want.Error.Code {
				t.Errorf("status %d code %q, want %d and %q",
					apiErr.Status, apiErr.Code, fixture.Status, want.Error.Code)
			}
			if apiErr.RequestID != want.RequestID {
				t.Errorf("request id is %q, want %q", apiErr.RequestID, want.RequestID)
			}
		})
	}
}

func TestVerifiesEveryWebhookFixture(t *testing.T) {
	fixtures := loadFixtures(t)
	for _, fixture := range fixtures.Webhooks {
		t.Run(fixture.Name, func(t *testing.T) {
			seconds := parseUnix(t, fixture.Timestamp)
			got := VerifyWebhook(
				fixture.Secret, []byte(fixture.Payload), fixture.Timestamp, fixture.Signature,
				WithWebhookTime(time.Unix(seconds, 0)),
			)
			if got != fixture.Valid {
				t.Errorf("verified %v, want %v", got, fixture.Valid)
			}
		})
	}

	// The same fixture, past the replay window, must be refused.
	stale := fixtures.Webhooks[0]
	seconds := parseUnix(t, stale.Timestamp)
	if VerifyWebhook(stale.Secret, []byte(stale.Payload), stale.Timestamp, stale.Signature,
		WithWebhookTime(time.Unix(seconds+301, 0))) {
		t.Error("a stale delivery was accepted")
	}
}

func TestV3OpenAPIAndModels(t *testing.T) {
	rawSpec, err := os.ReadFile(filepath.Join(contractDir, "openapi.json"))
	if err != nil {
		t.Fatalf("read openapi: %v", err)
	}
	var spec struct {
		Paths      map[string]any `json:"paths"`
		Components struct {
			Schemas map[string]any `json:"schemas"`
		} `json:"components"`
	}
	if err := json.Unmarshal(rawSpec, &spec); err != nil {
		t.Fatalf("decode openapi: %v", err)
	}
	if _, exists := spec.Paths["/api/v1/events/{request_id}/supplement"]; exists {
		t.Error("retired supplement path still present in openapi.json")
	}
	if _, exists := spec.Components.Schemas["SupplementOut"]; exists {
		t.Error("retired SupplementOut schema still present in openapi.json")
	}
	if _, exists := spec.Components.Schemas["AttestEnvelope"]; !exists {
		t.Error("v3 AttestEnvelope schema missing from openapi.json")
	}

	body := eventBody(nil)
	body["has_document"] = true
	body["document"] = map[string]any{
		"schema":      1,
		"request_id":  testRequestID,
		"occurred_at": "2026-09-17T12:00:00Z",
		"sdk":         map[string]any{"platform": "ios", "version": "0.3.0"},
		"ip_network":  "203.0.113.0/24",
		"attestation": map[string]any{
			"state":              AttestationStateAttested,
			"platform":           "ios",
			"status":             AttestationStatusVerified,
			"revocation_checked": false,
			"package_bound":      true,
			"signer_bound":       true,
			"device_check":       "held",
		},
	}
	rec := newRecorder(t, respondJSON(http.StatusOK, body))
	read, err := testClient(rec).Events.Get(context.Background(), testRequestID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	doc, err := read.ParseDocument()
	if err != nil || doc == nil {
		t.Fatalf("ParseDocument: doc=%v err=%v", doc, err)
	}
	if doc.Attestation == nil || doc.Attestation.Status != AttestationStatusVerified || doc.Attestation.DeviceCheck != "held" {
		t.Errorf("unexpected attestation: %+v", doc.Attestation)
	}
}

func TestV3AntiSpoofingSignalsAndAttestationDiagnostics(t *testing.T) {
	for constant, wire := range map[Signal]string{
		SignalAttestationDowngrade: "attestation_downgrade",
		SignalProbeErrors:          "probe_errors",
		SignalFetchMetadataMissing: "fetch_metadata_missing",
		SignalWebTicketMissing:     "web_ticket_missing",
		SignalWebTicketInvalid:     "web_ticket_invalid",
	} {
		if string(constant) != wire {
			t.Errorf("signal constant = %q, want %q", constant, wire)
		}
	}

	body := eventBody(nil)
	body["has_document"] = true
	body["document"] = map[string]any{
		"schema":      1,
		"request_id":  testRequestID,
		"occurred_at": "2026-09-17T12:00:00Z",
		"sdk":         map[string]any{"platform": "ios", "version": "0.3.0"},
		"attestation": map[string]any{
			"state":          AttestationStateNotAttested,
			"platform":       "ios",
			"status":         AttestationStatusAbsent,
			"attest_skipped": "timeout",
			"downgrade":      true,
		},
	}
	rec := newRecorder(t, respondJSON(http.StatusOK, body))
	read, err := testClient(rec).Events.Get(context.Background(), testRequestID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	doc, err := read.ParseDocument()
	if err != nil || doc == nil || doc.Attestation == nil {
		t.Fatalf("ParseDocument: doc=%v err=%v", doc, err)
	}
	if doc.Attestation.AttestSkipped != "timeout" || !doc.Attestation.Downgrade {
		t.Errorf("attest_skipped=%q downgrade=%v, want timeout and true",
			doc.Attestation.AttestSkipped, doc.Attestation.Downgrade)
	}
}

// parseUnix reads a fixture's signing timestamp, so each one is verified at
// the instant it was signed.
func parseUnix(t *testing.T, timestamp string) int64 {
	t.Helper()
	seconds, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil {
		t.Fatalf("parse timestamp %q: %v", timestamp, err)
	}
	return seconds
}

func sha256Sum(content []byte) []byte {
	sum := sha256.Sum256(content)
	return sum[:]
}
