package fingerly

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

const webhookTimestamp = "1789646400"

var webhookPayload = []byte(`{"id":"evt_1","type":"identification.completed"}`)

// signWith produces a signature exactly as the Fingerly webhook worker does.
func signWith(secret string, payload []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(webhookTimestamp + "."))
	mac.Write(payload)
	return signaturePrefix + hex.EncodeToString(mac.Sum(nil))
}

// at returns an instant offset from the fixture timestamp.
func at(offset time.Duration) time.Time {
	return time.Unix(1789646400, 0).Add(offset)
}

func TestVerifyWebhookAcceptsAGenuineDelivery(t *testing.T) {
	if !VerifyWebhook("secret", webhookPayload, webhookTimestamp,
		signWith("secret", webhookPayload), WithWebhookTime(at(0))) {
		t.Error("a genuine delivery was refused")
	}
}

func TestVerifyWebhookRefusesTampering(t *testing.T) {
	signature := signWith("secret", webhookPayload)
	for name, call := range map[string]bool{
		"body":      VerifyWebhook("secret", []byte(`{"id":"evt_2"}`), webhookTimestamp, signature, WithWebhookTime(at(0))),
		"secret":    VerifyWebhook("other", webhookPayload, webhookTimestamp, signature, WithWebhookTime(at(0))),
		"timestamp": VerifyWebhook("secret", webhookPayload, "1789646401", signature, WithWebhookTime(at(0))),
	} {
		if call {
			t.Errorf("tampered %s was accepted", name)
		}
	}
}

func TestVerifyWebhookAcceptsAnySignatureDuringRotation(t *testing.T) {
	header := strings.Join([]string{
		signWith("new", webhookPayload), signWith("old", webhookPayload),
	}, ",")
	for _, secret := range []string{"new", "old"} {
		if !VerifyWebhook(secret, webhookPayload, webhookTimestamp, header, WithWebhookTime(at(0))) {
			t.Errorf("secret %q was refused during rotation", secret)
		}
	}
	if VerifyWebhook("other", webhookPayload, webhookTimestamp, header, WithWebhookTime(at(0))) {
		t.Error("an unrelated secret was accepted during rotation")
	}
}

func TestVerifyWebhookEnforcesTheReplayWindow(t *testing.T) {
	signature := signWith("secret", webhookPayload)
	for _, offset := range []time.Duration{0, 299 * time.Second, -299 * time.Second} {
		if !VerifyWebhook("secret", webhookPayload, webhookTimestamp, signature, WithWebhookTime(at(offset))) {
			t.Errorf("offset %v was refused", offset)
		}
	}
	for _, offset := range []time.Duration{301 * time.Second, -301 * time.Second} {
		if VerifyWebhook("secret", webhookPayload, webhookTimestamp, signature, WithWebhookTime(at(offset))) {
			t.Errorf("offset %v was accepted", offset)
		}
	}
}

func TestVerifyWebhookHonoursACustomTolerance(t *testing.T) {
	signature := signWith("secret", webhookPayload)
	if !VerifyWebhook("secret", webhookPayload, webhookTimestamp, signature,
		WithWebhookTolerance(10*time.Minute), WithWebhookTime(at(400*time.Second))) {
		t.Error("a widened tolerance was not applied")
	}
	if VerifyWebhook("secret", webhookPayload, webhookTimestamp, signature,
		WithWebhookTolerance(-time.Second), WithWebhookTime(at(0))) {
		t.Error("a negative tolerance was accepted")
	}
}

func TestVerifyWebhookRefusesMalformedInput(t *testing.T) {
	signature := signWith("secret", webhookPayload)
	for name, timestamp := range map[string]string{
		"empty": "", "blank": " ", "fractional": "1789646400.5", "negative": "-1",
		"hex": "0x10", "word": "Infinity", "newline": "1789646400\n",
	} {
		if VerifyWebhook("secret", webhookPayload, timestamp, signature, WithWebhookTime(at(0))) {
			t.Errorf("timestamp %s was accepted", name)
		}
	}
	for name, candidate := range map[string]string{
		"empty": "", "prefix only": signaturePrefix, "short": signaturePrefix + strings.Repeat("0", 63),
		"uppercase": signaturePrefix + strings.Repeat("F", 64), "wrong algorithm": "md5=" + strings.Repeat("0", 64),
		"bare digest": strings.Repeat("0", 64),
	} {
		if VerifyWebhook("secret", webhookPayload, webhookTimestamp, candidate, WithWebhookTime(at(0))) {
			t.Errorf("signature %s was accepted", name)
		}
	}
	if VerifyWebhook("", webhookPayload, webhookTimestamp, signature, WithWebhookTime(at(0))) {
		t.Error("an empty secret was accepted")
	}
	if !VerifyWebhook("secret", nil, webhookTimestamp,
		signWith("secret", nil), WithWebhookTime(at(0))) {
		t.Error("an empty body is still signable and must verify")
	}
}

func TestParseWebhookDecodesTheEnvelopeAndItsData(t *testing.T) {
	envelope := func(eventType string, data any) []byte {
		body, err := json.Marshal(map[string]any{
			"id":              "01a0a851-0c4e-7f23-b8d1-6e2f94c0a7b5",
			"type":            eventType,
			"version":         1,
			"organization_id": "01a0a7f2-3c18-7b40-8d2e-5f6a9b1c0d37",
			"environment":     "live",
			"created_at":      "2026-09-16T09:41:12Z",
			"data":            data,
		})
		if err != nil {
			t.Fatal(err)
		}
		return body
	}

	delivery, err := ParseWebhook(envelope("visitor.suspect", eventObject(nil)))
	if err != nil {
		t.Fatalf("ParseWebhook: %v", err)
	}
	if delivery.ID != "01a0a851-0c4e-7f23-b8d1-6e2f94c0a7b5" || delivery.Type != WebhookVisitorSuspect ||
		delivery.Version != 1 || delivery.Environment != WebhookEnvironmentLive ||
		delivery.OrganizationID != "01a0a7f2-3c18-7b40-8d2e-5f6a9b1c0d37" {
		t.Errorf("envelope is %+v", delivery)
	}
	if !delivery.CreatedAt.Equal(time.Date(2026, 9, 16, 9, 41, 12, 0, time.UTC)) {
		t.Errorf("created at %v", delivery.CreatedAt)
	}
	if delivery.Event == nil || delivery.Refusal != nil || !delivery.Event.Identifiable() || len(delivery.Event.Raw) == 0 {
		t.Fatalf("event %+v refusal %+v", delivery.Event, delivery.Refusal)
	}

	refused, err := ParseWebhook(envelope("identification.refused", map[string]any{
		"request_id": "r", "sdk_key_id": "k", "project_id": nil, "reason": "origin_not_allowed",
		"status": 403, "retry_after_seconds": nil, "scope": nil, "suppressed": 0,
	}))
	if err != nil {
		t.Fatalf("ParseWebhook: %v", err)
	}
	if refused.Event != nil || refused.Refusal == nil || refused.Refusal.Reason != RefusalOriginNotAllowed ||
		refused.Refusal.ProjectID != nil || refused.Refusal.Scope != nil || refused.Refusal.Status != 403 {
		t.Errorf("refusal is %+v", refused.Refusal)
	}

	// A type this release does not know keeps Data raw, so it needs no
	// upgrade.
	other, err := ParseWebhook(envelope("usage.daily_settled", map[string]any{"day": "2026-09-15"}))
	if err != nil {
		t.Fatalf("ParseWebhook: %v", err)
	}
	if other.Event != nil || other.Refusal != nil || string(other.Data) != `{"day":"2026-09-15"}` {
		t.Errorf("delivery is %+v", other)
	}
	future, err := ParseWebhook(envelope("type.from_the_future", []any{1}))
	if err != nil || future.Type != "type.from_the_future" || string(future.Data) != "[1]" {
		t.Errorf("future delivery %+v, %v", future, err)
	}
}

func TestParseWebhookRefusesWhatIsNotADelivery(t *testing.T) {
	event := eventObject(nil)
	delete(event, "visitor")
	for name, body := range map[string]string{
		"not json":            "{",
		"null":                "null",
		"no data":             `{"id":"1","type":"webhook.test","version":1,"organization_id":"o","environment":"test","created_at":"2026-09-16T09:41:12Z"}`,
		"a refusal short":     `{"id":"1","type":"identification.refused","version":1,"organization_id":"o","environment":"test","created_at":"2026-09-16T09:41:12Z","data":{"request_id":"r"}}`,
		"an event short":      `{"id":"1","type":"identification.completed","version":1,"organization_id":"o","environment":"test","created_at":"2026-09-16T09:41:12Z","data":` + mustJSON(t, event) + `}`,
		"an event that is no": `{"id":"1","type":"visitor.suspect","version":1,"organization_id":"o","environment":"test","created_at":"2026-09-16T09:41:12Z","data":null}`,
	} {
		if delivery, err := ParseWebhook([]byte(body)); err == nil || !strings.HasPrefix(err.Error(), "fingerly: decode webhook: ") {
			t.Errorf("%s: %+v, %v", name, delivery, err)
		}
	}
}

func mustJSON(t *testing.T, value any) string {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestVerifyWebhookChecksAtMost32Signatures(t *testing.T) {
	good := signWith("secret", webhookPayload)
	decoy := signWith("decoy", webhookPayload)
	within := strings.Repeat(decoy+",", maxSignatures-1) + good
	past := strings.Repeat(decoy+",", maxSignatures) + good
	if !VerifyWebhook("secret", webhookPayload, webhookTimestamp, within, WithWebhookTime(at(0))) {
		t.Error("a match in the 32nd candidate was refused")
	}
	if VerifyWebhook("secret", webhookPayload, webhookTimestamp, past, WithWebhookTime(at(0))) {
		t.Error("a match in the 33rd candidate was accepted")
	}
}
