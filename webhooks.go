package fingerly

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// DefaultWebhookTolerance is how far a delivery's timestamp may be from now
// before it is refused as a replay.
const DefaultWebhookTolerance = 5 * time.Minute

const signaturePrefix = "sha256="

// maxSignatures caps how many comma-separated candidates are checked. A
// rotation sends two; a header with thousands is someone making the receiver
// spend an HMAC compare on each.
const maxSignatures = 32

// signaturePattern matches a lowercase hex digest, exactly as Fingerly sends
// it. Anchored with \A and \z because Go's $ also matches before a newline.
var signaturePattern = regexp.MustCompile(`\Asha256=[a-f0-9]{64}\z`)

// timestampPattern matches whole unsigned seconds, and nothing else.
var timestampPattern = regexp.MustCompile(`\A[0-9]+\z`)

// WebhookEvent is a webhook delivery: the envelope every delivery shares, and
// its data.
//
// Data is always the payload exactly as it arrived. For the types this
// release knows, it is also decoded: Event for WebhookIdentificationCompleted
// and WebhookVisitorSuspect, Refusal for WebhookIdentificationRefused. Any
// other type leaves both nil, so a new type needs no SDK upgrade: unmarshal
// Data into the shape it documents.
type WebhookEvent struct {
	// ID identifies this delivery, the same on every retry of it. Persist it
	// to deduplicate: a webhook may arrive more than once.
	ID string `json:"id"`
	// Type is the event name, such as WebhookIdentificationCompleted.
	Type WebhookEventType `json:"type"`
	// Version is the envelope version, 1.
	Version int `json:"version"`
	// OrganizationID is the organization the event belongs to.
	OrganizationID string `json:"organization_id"`
	// Environment is WebhookEnvironmentLive for production keys and
	// WebhookEnvironmentTest for every other environment.
	Environment WebhookEnvironment `json:"environment"`
	// CreatedAt is when Fingerly recorded the event.
	CreatedAt time.Time `json:"created_at"`
	// Data is the event-specific payload, as it arrived.
	Data json.RawMessage `json:"data"`

	// Event is the event object an identification.completed or a
	// visitor.suspect delivery carries, as EventsService.Get answers it. Nil
	// for any other type.
	Event *EventObject `json:"-"`
	// Refusal is what an identification.refused delivery carries. Nil for any
	// other type.
	Refusal *Refusal `json:"-"`
}

// UnmarshalJSON decodes a delivery, failing when an envelope key is missing,
// and decodes Data into Event or Refusal for the types this release knows.
func (w *WebhookEvent) UnmarshalJSON(data []byte) error {
	type fields WebhookEvent
	var decoded fields
	if err := decodeObject(data, &decoded, "webhook"); err != nil {
		return err
	}
	*w = WebhookEvent(decoded)
	w.Data = keep(w.Data)
	switch w.Type {
	case WebhookIdentificationCompleted, WebhookVisitorSuspect:
		var event EventObject
		if err := json.Unmarshal(w.Data, &event); err != nil {
			return fmt.Errorf("webhook data: %w", err)
		}
		w.Event = &event
	case WebhookIdentificationRefused:
		var refusal Refusal
		if err := json.Unmarshal(w.Data, &refusal); err != nil {
			return fmt.Errorf("webhook data: %w", err)
		}
		w.Refusal = &refusal
	}
	return nil
}

// ParseWebhook decodes a delivery's body. Call it only after VerifyWebhook
// accepted the same bytes:
//
//	if !fingerly.VerifyWebhook(secret, body, timestamp, signature) {
//		http.Error(w, "invalid signature", http.StatusUnauthorized)
//		return
//	}
//	delivery, err := fingerly.ParseWebhook(body)
//	if err != nil { /* answer 400 */ }
//	switch delivery.Type {
//	case fingerly.WebhookVisitorSuspect:
//		score, _ := delivery.Event.Score()
//		// ...
//	}
//
// A body that is not a delivery, or whose data does not decode as its type
// documents, is an error.
func ParseWebhook(payload []byte) (*WebhookEvent, error) {
	var delivery WebhookEvent
	if err := json.Unmarshal(payload, &delivery); err != nil {
		return nil, fmt.Errorf("fingerly: decode webhook: %w", err)
	}
	return &delivery, nil
}

// WebhookOption configures VerifyWebhook.
type WebhookOption func(*webhookConfig)

type webhookConfig struct {
	tolerance time.Duration
	now       time.Time
}

// WithWebhookTolerance sets the replay window. The default is five minutes.
func WithWebhookTolerance(tolerance time.Duration) WebhookOption {
	return func(c *webhookConfig) { c.tolerance = tolerance }
}

// WithWebhookTime fixes the current time. Override it only in tests.
func WithWebhookTime(now time.Time) WebhookOption {
	return func(c *webhookConfig) { c.now = now }
}

// VerifyWebhook reports whether a delivery came from Fingerly and is recent.
//
// Pass the exact bytes received, before any JSON decoding: re-encoding them
// changes the digest. During a signing-secret rotation Fingerly sends several
// comma-separated signatures, and any one of the first 32 matching is
// accepted.
//
//	body, _ := io.ReadAll(r.Body)
//	ok := fingerly.VerifyWebhook(secret, body,
//		r.Header.Get("X-Fingerly-Timestamp"),
//		r.Header.Get("X-Fingerly-Signature"))
//
// Verification proves authenticity and freshness. It does not deduplicate, so
// persist processed WebhookEvent.ID values as well. ParseWebhook decodes the
// verified bytes.
//
// Malformed or missing input is a false result, never a panic.
func VerifyWebhook(secret string, payload []byte, timestamp, signature string, opts ...WebhookOption) bool {
	config := webhookConfig{tolerance: DefaultWebhookTolerance}
	for _, apply := range opts {
		apply(&config)
	}
	if secret == "" || timestamp == "" || signature == "" {
		return false
	}
	// Check freshness before spending an HMAC on an obvious replay.
	if !isFresh(timestamp, config.now, config.tolerance) {
		return false
	}

	expected := signPayload(secret, timestamp, payload)
	for i, candidate := range strings.SplitN(signature, ",", maxSignatures+1) {
		if i == maxSignatures {
			break
		}
		if matchesSignature(candidate, expected) {
			return true
		}
	}
	return false
}

// isFresh reports whether the signed timestamp is within tolerance of now.
func isFresh(timestamp string, now time.Time, tolerance time.Duration) bool {
	if !timestampPattern.MatchString(timestamp) || tolerance < 0 {
		return false
	}
	seconds, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil {
		return false
	}
	if now.IsZero() {
		now = time.Now()
	}
	drift := now.Sub(time.Unix(seconds, 0))
	return math.Abs(drift.Seconds()) <= tolerance.Seconds()
}

// signPayload computes the expected digest.
//
// Fingerly signs the timestamp, a literal dot, then the raw body bytes. The
// result is the hex digest as ASCII, ready for a constant-time compare.
func signPayload(secret, timestamp string, payload []byte) []byte {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(timestamp + "."))
	mac.Write(payload)
	digest := make([]byte, hex.EncodedLen(sha256.Size))
	hex.Encode(digest, mac.Sum(nil))
	return digest
}

// matchesSignature compares one candidate signature in constant time.
func matchesSignature(candidate string, expected []byte) bool {
	value := strings.TrimSpace(candidate)
	if !signaturePattern.MatchString(value) {
		return false
	}
	return hmac.Equal([]byte(value[len(signaturePrefix):]), expected)
}
