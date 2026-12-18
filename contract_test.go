package fingerly

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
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

func TestReadsEveryEventFixture(t *testing.T) {
	for _, fixture := range loadFixtures(t).Responses {
		if fixture.Schema != "SDKEventOut" {
			continue
		}
		t.Run(fixture.Name, func(t *testing.T) {
			rec := newRecorder(t, respondRaw(fixture.Status, fixture.Body))
			event, err := testClient(rec).Events.Get(context.Background(), "id")
			if err != nil {
				t.Fatalf("Get: %v", err)
			}

			var want map[string]any
			if err := json.Unmarshal(fixture.Body, &want); err != nil {
				t.Fatalf("decode fixture: %v", err)
			}
			if event.RequestID != want["request_id"] {
				t.Errorf("request id is %q", event.RequestID)
			}
			if event.VisitorID != want["visitor_id"] {
				t.Errorf("visitor id is %q", event.VisitorID)
			}
			if wantProject, _ := want["project_id"].(string); event.ProjectID != wantProject {
				t.Errorf("project id is %q, want %q", event.ProjectID, wantProject)
			}
			// A fixture without a score must not decode as zero.
			score, scored := event.Score()
			if raw, present := want["suspect_score"]; !present || raw == nil {
				if scored {
					t.Errorf("an unscored fixture decoded as %d", score)
				}
			} else if !scored || float64(score) != raw.(float64) {
				t.Errorf("score is %d, want %v", score, raw)
			}
			if event.OccurredAt.IsZero() {
				t.Error("occurred_at did not decode")
			}
		})
	}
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

func TestReadsTheAIAgentFixture(t *testing.T) {
	rec := newRecorder(t, respondRaw(http.StatusOK, responseFixture(t, "ai_agent")))
	event, err := testClient(rec).Events.Get(context.Background(), "id")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if event.VisitorKind != VisitorKindAIBot {
		t.Errorf("visitor kind is %q", event.VisitorKind)
	}
	want := AIAgent{
		ID:           AIAgentIDChatGPTUser,
		Name:         "ChatGPT-User",
		Provider:     AIProviderOpenAI,
		ProviderName: "OpenAI",
		Purpose:      AIPurposeUserFetch,
		Runtime:      AIRuntimeProviderCloud,
		Declared:     true,
		Verification: AIVerification{
			Method: AIVerificationNone,
			Result: AIVerificationNotAttempted,
		},
	}
	if event.AI == nil || *event.AI != want {
		t.Errorf("ai is %+v, want %+v", event.AI, want)
	}
}

func TestAnEventThatIsNotAnAIAgentHasNoAI(t *testing.T) {
	rec := newRecorder(t, respondRaw(http.StatusOK, responseFixture(t, "event")))
	event, err := testClient(rec).Events.Get(context.Background(), "id")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if event.AI != nil {
		t.Errorf("ai is %+v, want nil", event.AI)
	}
}

// An agent that did not name itself comes without id and provider; it still
// carries its display text.
func TestAnUndeclaredAIAgentHasNoIdentifiers(t *testing.T) {
	var body map[string]any
	if err := json.Unmarshal(responseFixture(t, "ai_agent"), &body); err != nil {
		t.Fatalf("decode fixture: %v", err)
	}
	body["ai"] = map[string]any{
		"name": "AI agent", "provider_name": "Unknown", "declared": false,
		"purpose": "agent", "runtime": "user_device",
		"verification": map[string]any{"method": "none", "result": "not_attempted"},
	}
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	rec := newRecorder(t, respondRaw(http.StatusOK, raw))
	event, err := testClient(rec).Events.Get(context.Background(), "id")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	want := AIAgent{
		Name:         "AI agent",
		ProviderName: "Unknown",
		Purpose:      AIPurposeAgent,
		Runtime:      AIRuntimeUserDevice,
		Verification: AIVerification{Method: AIVerificationNone, Result: AIVerificationNotAttempted},
	}
	if event.AI == nil || *event.AI != want {
		t.Fatalf("ai is %+v, want %+v", event.AI, want)
	}

	// Encoding it again leaves the absent identifiers out.
	encoded, err := json.Marshal(event.AI)
	if err != nil {
		t.Fatalf("encode ai: %v", err)
	}
	var fields map[string]any
	if err := json.Unmarshal(encoded, &fields); err != nil {
		t.Fatalf("decode ai: %v", err)
	}
	for _, name := range []string{"id", "provider"} {
		if _, present := fields[name]; present {
			t.Errorf("%s is present in %s", name, encoded)
		}
	}
	if fields["provider_name"] != "Unknown" {
		t.Errorf("provider_name is missing from %s", encoded)
	}
}

func TestAIAgentKeepsValuesANewerServerAdds(t *testing.T) {
	var body map[string]any
	if err := json.Unmarshal(responseFixture(t, "ai_agent"), &body); err != nil {
		t.Fatalf("decode fixture: %v", err)
	}
	body["visitor_kind"] = "kind_from_the_future"
	body["ai"] = map[string]any{
		"id": "future-agent", "name": "Future-Agent", "provider": "future", "provider_name": "Future",
		"declared": true, "purpose": "purpose_from_the_future", "runtime": "runtime_from_the_future",
		"verification": map[string]any{"method": "method_from_the_future", "result": "result_from_the_future"},
	}
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	rec := newRecorder(t, respondRaw(http.StatusOK, raw))
	event, err := testClient(rec).Events.Get(context.Background(), "id")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if event.VisitorKind != "kind_from_the_future" || event.AI == nil ||
		event.AI.ID != "future-agent" || event.AI.Provider != "future" ||
		event.AI.Purpose != "purpose_from_the_future" || event.AI.Runtime != "runtime_from_the_future" ||
		event.AI.Verification.Method != "method_from_the_future" ||
		event.AI.Verification.Result != "result_from_the_future" {
		t.Errorf("unknown values were not kept: %+v %+v", event.VisitorKind, event.AI)
	}
}

func TestReadsEveryPageFixture(t *testing.T) {
	for _, fixture := range loadFixtures(t).Responses {
		if fixture.Schema != "SDKEventsOut" {
			continue
		}
		t.Run(fixture.Name, func(t *testing.T) {
			rec := newRecorder(t, respondRaw(fixture.Status, fixture.Body))
			page, err := testClient(rec).Events.List(context.Background(), nil)
			if err != nil {
				t.Fatalf("List: %v", err)
			}

			var want struct {
				Rows     []map[string]any `json:"rows"`
				Page     int              `json:"page"`
				PageSize int              `json:"page_size"`
			}
			if err := json.Unmarshal(fixture.Body, &want); err != nil {
				t.Fatalf("decode fixture: %v", err)
			}
			if page.Page != want.Page || page.PageSize != want.PageSize {
				t.Errorf("page %d size %d, want %d and %d",
					page.Page, page.PageSize, want.Page, want.PageSize)
			}
			if len(page.Rows) != len(want.Rows) {
				t.Fatalf("decoded %d rows, want %d", len(page.Rows), len(want.Rows))
			}
			for i, row := range page.Rows {
				if row.RequestID != want.Rows[i]["request_id"] {
					t.Errorf("row %d request id is %q", i, row.RequestID)
				}
				if wantProject, _ := want.Rows[i]["project_id"].(string); row.ProjectID != wantProject {
					t.Errorf("row %d project id is %q, want %q", i, row.ProjectID, wantProject)
				}
			}
		})
	}
}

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

	v3Signals := []Signal{
		SignalAttestationFailed,
		SignalAttestationDowngrade,
		SignalDeviceInconsistent,
		SignalReportIncomplete,
		SignalProbeErrors,
		SignalFetchMetadataMissing,
		SignalWebTicketMissing,
		SignalWebTicketInvalid,
		SignalTampering,
		SignalCustomRootCA,
		SignalSecondaryUserProfile,
	}
	triggers := make([]map[string]any, 0, len(v3Signals))
	for _, sig := range v3Signals {
		triggers = append(triggers, map[string]any{
			"signal": sig, "weight": 4, "confidence": "high",
		})
	}
	rec := newRecorder(t, respondJSON(http.StatusOK, eventBody(map[string]any{
		"visitor_id":    "",
		"state":         "unavailable",
		"reason":        "ip_lookup_failed",
		"suspect_score": nil,
		"triggers":      triggers,
		"has_document":  true,
		"document": map[string]any{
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
		},
	})))

	event, err := testClient(rec).Events.Get(context.Background(), testRequestID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if event.VisitorID != "" || event.Identifiable() {
		t.Errorf("unidentifiable event decoded VisitorID=%q Identifiable=%v", event.VisitorID, event.Identifiable())
	}
	if event.Reason != "ip_lookup_failed" {
		t.Errorf("Reason = %q, want ip_lookup_failed", event.Reason)
	}
	if len(event.Triggers) != len(v3Signals) {
		t.Fatalf("decoded %d triggers, want %d", len(event.Triggers), len(v3Signals))
	}
	for i, want := range v3Signals {
		if event.Triggers[i].Signal != want {
			t.Errorf("trigger %d signal = %q, want %q", i, event.Triggers[i].Signal, want)
		}
	}
	doc, err := event.ParseDocument()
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

	rec := newRecorder(t, respondJSON(http.StatusOK, eventBody(map[string]any{
		"visitor_id":   "",
		"has_document": true,
		"document": map[string]any{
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
		},
	})))

	event, err := testClient(rec).Events.Get(context.Background(), testRequestID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	doc, err := event.ParseDocument()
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
