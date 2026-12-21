package fingerly

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestGetDecodesAnEventAndKeepsTheRawBody(t *testing.T) {
	body := eventBody(map[string]any{
		"tag":          "checkout:8412",
		"risk":         map[string]any{"score": 37, "level": "high", "threshold": 30},
		"future_field": "kept",
	})
	body["future_beside"] = "kept too"
	rec := newRecorder(t, respondJSON(http.StatusOK, body))

	read, err := testClient(rec).Events.Get(context.Background(), testRequestID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	event := read.Event
	if event.Tag == nil || *event.Tag != "checkout:8412" || event.Risk == nil || event.Risk.Level != SuspectLevelHigh {
		t.Errorf("tag %v risk %+v", event.Tag, event.Risk)
	}
	if score, ok := event.Score(); !ok || score != 37 {
		t.Errorf("Score() = %d, %v", score, ok)
	}
	if event.Risk.Threshold == nil || *event.Risk.Threshold != 30 {
		t.Errorf("threshold is %v", event.Risk.Threshold)
	}
	want := time.Date(2026, 9, 16, 9, 41, 12, 482_000_000, time.UTC)
	if !event.OccurredAt.Equal(want) {
		t.Errorf("occurred at %v, want %v", event.OccurredAt, want)
	}
	// A key added after this SDK shipped is still reachable through Raw.
	if !bytes.Contains(event.Raw, []byte("future_field")) || bytes.Contains(event.Raw, []byte("future_beside")) {
		t.Errorf("event Raw is %s", event.Raw)
	}
	if !bytes.Contains(read.Raw, []byte("future_beside")) {
		t.Error("read Raw does not carry the undeclared key")
	}
	if read.HasDocument || read.ConsumedAt != nil || read.Document != nil {
		t.Errorf("has_document %v consumed_at %v document %s", read.HasDocument, read.ConsumedAt, read.Document)
	}
	if doc, err := read.ParseDocument(); doc != nil || err != nil {
		t.Errorf("ParseDocument() = %v, %v", doc, err)
	}
}

// Every key of the event object is required: a missing one fails the read,
// at any depth, while null is accepted only where the contract allows it.
func TestGetRefusesAnEventWithAMissingKey(t *testing.T) {
	for _, path := range []string{
		"project_id", "origin", "state_reason", "page", "visitor.id", "visitor.ai",
		"risk", "risk.threshold", "signals", "signals.vpn", "signals.bot.fired",
		"signals.bot.fired.0.confidence", "device.agent.version", "sdk.key_id",
		"network.anonymity", "network.asn.name", "velocity.hours_24.distinct_countries",
	} {
		t.Run(path, func(t *testing.T) {
			body := eventBody(nil)
			object := body["event"]
			keys := strings.Split(path, ".")
			for _, key := range keys[:len(keys)-1] {
				switch container := object.(type) {
				case map[string]any:
					object = container[key]
				case []any:
					object = container[0]
				}
			}
			delete(object.(map[string]any), keys[len(keys)-1])
			rec := newRecorder(t, respondJSON(http.StatusOK, body))
			_, err := testClient(rec).Events.Get(context.Background(), testRequestID)
			if err == nil || !strings.Contains(err.Error(), strconv.Quote(keys[len(keys)-1])) {
				t.Errorf("error is %v", err)
			}
		})
	}
	for _, key := range []string{"has_document", "consumed_at", "document", "event"} {
		body := eventBody(nil)
		delete(body, key)
		rec := newRecorder(t, respondJSON(http.StatusOK, body))
		if _, err := testClient(rec).Events.Get(context.Background(), testRequestID); err == nil {
			t.Errorf("a read without %s decoded", key)
		}
	}
	for _, path := range []string{"request_id", "visitor", "visitor.identifiable", "device", "risk.score", "occurred_at"} {
		rec := newRecorder(t, respondJSON(http.StatusOK, eventBody(map[string]any{path: nil})))
		if _, err := testClient(rec).Events.Get(context.Background(), testRequestID); err == nil {
			t.Errorf("a null %s decoded", path)
		}
	}
}

func TestListDecodesEveryRow(t *testing.T) {
	const project = "0199a963-e400-7000-8000-0000000000a1"
	rec := newRecorder(t, respondJSON(http.StatusOK, listBody(
		eventObject(map[string]any{"project_id": project}),
		eventObject(map[string]any{"risk": nil, "signals": nil}),
	)))
	page, err := testClient(rec).Events.List(context.Background(), nil)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(page.Rows) != 2 || page.Page != 1 || page.PageSize != 50 {
		t.Fatalf("decoded %d rows, page %d size %d", len(page.Rows), page.Page, page.PageSize)
	}
	if page.Rows[0].ProjectID != project || !page.Rows[0].Scored() || page.Rows[1].Scored() {
		t.Errorf("rows are %+v", page.Rows)
	}
	if len(page.Raw) == 0 || len(page.Rows[1].Raw) == 0 {
		t.Error("Raw is empty")
	}

	rec = newRecorder(t, respondJSON(http.StatusOK, map[string]any{"rows": []any{}, "page": 1}))
	if _, err := testClient(rec).Events.List(context.Background(), nil); err == nil || !strings.Contains(err.Error(), "page_size") {
		t.Errorf("a listing without page_size: %v", err)
	}
}

func TestUnscoredEventIsDistinctFromZero(t *testing.T) {
	rec := newRecorder(t, respondJSON(http.StatusOK, eventBody(map[string]any{
		"risk": nil, "signals": nil,
	})))
	read, err := testClient(rec).Events.Get(context.Background(), testRequestID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if read.Event.Scored() {
		t.Error("an unscored event reports itself as scored")
	}
	if score, ok := read.Event.Score(); ok || score != 0 {
		t.Errorf("Score() = %d, %v; want 0, false", score, ok)
	}
	if read.Event.Signals.Get(SignalVPN) != nil {
		t.Error("Get on nil signals answered a group")
	}

	rec = newRecorder(t, respondJSON(http.StatusOK, eventBody(map[string]any{
		"risk": map[string]any{"score": 0, "level": "low", "threshold": nil},
	})))
	read, err = testClient(rec).Events.Get(context.Background(), testRequestID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if !read.Event.Scored() || read.Event.Risk.Threshold != nil {
		t.Errorf("a zero score must still count as scored: %+v", read.Event.Risk)
	}
}

func TestListEncodesEveryFilter(t *testing.T) {
	rec := newRecorder(t, respondJSON(http.StatusOK, map[string]any{
		"rows": []any{}, "page": 2, "page_size": 20,
	}))
	from := time.Date(2026, 9, 1, 8, 30, 0, 0, time.UTC)

	page, err := testClient(rec).Events.List(context.Background(), &EventListParams{
		From: from, To: from.Add(24 * time.Hour),
		Page: 2, Limit: 20, Visitor: "visitor-test", Level: "high",
		Kind: VisitorKindAIBot, AIProvider: AIProviderOpenAI, AIAgent: AIAgentIDChatGPTUser,
		AIPurpose: AIPurposeUserFetch,
	})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if page.Page != 2 || page.PageSize != 20 {
		t.Errorf("page %d size %d", page.Page, page.PageSize)
	}

	query := rec.requests[0].URL.Query()
	for name, want := range map[string]string{
		"from": "2026-09-01T08:30:00Z", "to": "2026-09-02T08:30:00Z",
		"page": "2", "limit": "20", "visitor": "visitor-test", "level": "high",
		"kind": "ai_bot", "ai_provider": "openai", "ai_agent": "chatgpt-user", "ai_purpose": "user_fetch",
	} {
		if got := query.Get(name); got != want {
			t.Errorf("%s is %q, want %q", name, got, want)
		}
	}
}

func TestListOmitsUnsetFilters(t *testing.T) {
	rec := newRecorder(t, respondJSON(http.StatusOK, map[string]any{
		"rows": []any{}, "page": 1, "page_size": 10,
	}))
	client := testClient(rec)
	for _, params := range []*EventListParams{nil, {}} {
		if _, err := client.Events.List(context.Background(), params); err != nil {
			t.Fatalf("List: %v", err)
		}
	}
	for i, request := range rec.requests {
		if request.URL.RawQuery != "" {
			t.Errorf("request %d carried a query: %q", i, request.URL.RawQuery)
		}
	}
}

func TestListSendsWindowBoundsInUTC(t *testing.T) {
	rec := newRecorder(t, respondJSON(http.StatusOK, map[string]any{
		"rows": []any{}, "page": 1, "page_size": 10,
	}))
	berlin := time.FixedZone("CEST", 2*60*60)
	from := time.Date(2026, 9, 1, 10, 30, 0, 0, berlin)

	if _, err := testClient(rec).Events.List(context.Background(), &EventListParams{From: from}); err != nil {
		t.Fatalf("List: %v", err)
	}
	if got := rec.requests[0].URL.Query().Get("from"); got != "2026-09-01T08:30:00Z" {
		t.Errorf("from is %q, want the same instant in UTC", got)
	}
}

func TestListKeepsTheWindowBoundsExact(t *testing.T) {
	rec := newRecorder(t, respondJSON(http.StatusOK, map[string]any{
		"rows": []any{}, "page": 1, "page_size": 10,
	}))
	// to is exclusive: cut to the second, the events of its last second
	// would be left out.
	to := time.Date(2026, 9, 1, 8, 30, 0, 750_000_000, time.UTC)
	params := &EventListParams{From: to.Add(-time.Hour), To: to}
	if _, err := testClient(rec).Events.List(context.Background(), params); err != nil {
		t.Fatalf("List: %v", err)
	}
	query := rec.requests[0].URL.Query()
	if got := query.Get("to"); got != "2026-09-01T08:30:00.75Z" {
		t.Errorf("to is %q", got)
	}
	if got := query.Get("from"); got != "2026-09-01T07:30:00.75Z" {
		t.Errorf("from is %q", got)
	}
}

// A missing event is a request id that was never issued or is past
// retention. It is reported at once, in one request, rather than waited
// through.
// A dot segment survives percent-escaping and is resolved by servers and
// proxies, so "" and "." would read the list and ".." a route above /events,
// secret key attached. Each is refused before anything is sent.
func TestGetRefusesIDsThatAreNotOneEvent(t *testing.T) {
	for _, id := range []string{"", ".", ".."} {
		rec := newRecorder(t, respondJSON(http.StatusOK, eventBody(nil)))
		event, err := testClient(rec).Events.Get(context.Background(), id)
		if !errors.Is(err, ErrInvalidRequestID) {
			t.Errorf("id %q: error is %v, want ErrInvalidRequestID", id, err)
		}
		if event != nil {
			t.Errorf("id %q: returned an event", id)
		}
		if len(rec.requests) != 0 {
			t.Errorf("id %q: made %d requests, want 0", id, len(rec.requests))
		}
	}
}

// An id that only contains dots among other characters is an ordinary id.
func TestGetSendsAnIDContainingADot(t *testing.T) {
	rec := newRecorder(t, respondJSON(http.StatusOK, eventBody(nil)))
	if _, err := testClient(rec).Events.Get(context.Background(), "a.b"); err != nil {
		t.Fatalf("Get: %v", err)
	}
	if len(rec.requests) != 1 {
		t.Fatalf("made %d requests, want 1", len(rec.requests))
	}
	if got := rec.requests[0].URL.EscapedPath(); got != "/api/v1/events/a.b" {
		t.Errorf("path is %q", got)
	}
}

func TestGetReportsAMissingEventWithoutRetrying(t *testing.T) {
	var calls int
	rec := newRecorder(t, func(w http.ResponseWriter, r *http.Request) {
		calls++
		respondJSON(http.StatusNotFound, errorBody("event_not_found", 404))(w, r)
	})

	_, err := testClient(rec).Events.Get(context.Background(), testRequestID)
	if !errors.Is(err, ErrEventNotFound) {
		t.Fatalf("error is %v, want ErrEventNotFound", err)
	}
	if calls != 1 {
		t.Errorf("made %d requests, want 1", calls)
	}
}

func TestGetPropagatesEveryOtherFailure(t *testing.T) {
	for _, status := range []int{400, 401, 403, 429, 500} {
		var calls int
		rec := newRecorder(t, func(w http.ResponseWriter, r *http.Request) {
			calls++
			respondJSON(status, errorBody("other", status))(w, r)
		})
		_, err := testClient(rec).Events.Get(context.Background(), testRequestID)
		var apiErr *APIError
		if !errors.As(err, &apiErr) || apiErr.Status != status {
			t.Errorf("status %d: error is %v", status, err)
		}
		if calls != 1 {
			t.Errorf("status %d: made %d requests, want 1", status, calls)
		}
	}
}

// A cancelled context stops the read, rather than the read outliving the
// caller that asked for it.
func TestGetStopsWhenTheCallerCancels(t *testing.T) {
	rec := newRecorder(t, func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	})
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(20 * time.Millisecond)
		cancel()
	}()

	start := time.Now()
	if _, err := testClient(rec).Events.Get(ctx, testRequestID); err == nil {
		t.Fatal("expected an error")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Errorf("the read ran for %v after being cancelled", elapsed)
	}
}

// A pending event (accepted, not recorded yet) is reported at once too, with
// the Retry-After seconds, and never matches ErrEventNotFound.
func TestGetReportsAPendingEventWithoutRetrying(t *testing.T) {
	var calls int
	rec := newRecorder(t, func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Retry-After", "2")
		respondJSON(http.StatusNotFound, errorBody("event_pending", 404))(w, r)
	})

	_, err := testClient(rec).Events.Get(context.Background(), testRequestID)
	if !errors.Is(err, ErrEventPending) {
		t.Fatalf("error is %v, want ErrEventPending", err)
	}
	if errors.Is(err, ErrEventNotFound) {
		t.Error("a pending event matched ErrEventNotFound")
	}
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("error is %T, want *APIError", err)
	}
	if apiErr.Status != http.StatusNotFound || apiErr.Code != "event_pending" {
		t.Errorf("status %d code %q", apiErr.Status, apiErr.Code)
	}
	if apiErr.RetryAfter == nil || *apiErr.RetryAfter != 2 {
		t.Errorf("RetryAfter is %v, want 2", apiErr.RetryAfter)
	}
	if calls != 1 {
		t.Errorf("made %d requests, want 1", calls)
	}
}
