package fingerly

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"time"
)

// EventsService reads events stored for the organization and environment of
// the client's secret key. Reach it as client.Events.
type EventsService struct {
	client *Client
}

// Get fetches one event by request id: the event object, and whether its
// archived document can be read yet.
//
// An error matching ErrEventPending means the request id was accepted but the
// event is not recorded yet; APIError.RetryAfter says when to try again. One
// matching ErrEventNotFound means it was never issued or is past retention.
// Neither is retried.
//
// An empty request id, "." or ".." returns ErrInvalidRequestID without
// sending anything.
func (s *EventsService) Get(ctx context.Context, requestID string) (*EventRead, error) {
	if !validRequestID(requestID) {
		return nil, ErrInvalidRequestID
	}
	body, err := s.client.get(ctx, eventPath(requestID))
	if err != nil {
		return nil, err
	}
	var read EventRead
	if err := json.Unmarshal(body, &read); err != nil {
		return nil, fmt.Errorf("fingerly: decode event: %w", err)
	}
	return &read, nil
}

// validRequestID reports whether a request id can name one event in a path.
// URL parsers resolve a dot segment even when it is percent-encoded, so
// escaping cannot keep these in the path: "" and "." would name the list
// route, and ".." a route above it, with the secret key attached.
func validRequestID(requestID string) bool {
	switch requestID {
	case "", ".", "..":
		return false
	}
	return true
}

// List returns events within the retention window, newest first.
//
// A nil params, or a zero field within it, leaves that filter unset so the
// server applies its own default.
func (s *EventsService) List(ctx context.Context, params *EventListParams) (*EventList, error) {
	body, err := s.client.get(ctx, "/events"+params.query())
	if err != nil {
		return nil, err
	}
	var list EventList
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, fmt.Errorf("fingerly: decode events: %w", err)
	}
	return &list, nil
}

// query renders the filters as a URL query, omitting every unset one.
func (p *EventListParams) query() string {
	if p == nil {
		return ""
	}
	values := url.Values{}
	if !p.From.IsZero() {
		values.Set("from", p.From.UTC().Format(time.RFC3339Nano))
	}
	if !p.To.IsZero() {
		values.Set("to", p.To.UTC().Format(time.RFC3339Nano))
	}
	if p.Page > 0 {
		values.Set("page", strconv.Itoa(p.Page))
	}
	if p.Limit > 0 {
		values.Set("limit", strconv.Itoa(p.Limit))
	}
	if p.Visitor != "" {
		values.Set("visitor", p.Visitor)
	}
	if p.Level != "" {
		values.Set("level", string(p.Level))
	}
	if p.Kind != "" {
		values.Set("kind", string(p.Kind))
	}
	if p.AIProvider != "" {
		values.Set("ai_provider", string(p.AIProvider))
	}
	if p.AIAgent != "" {
		values.Set("ai_agent", string(p.AIAgent))
	}
	if p.AIPurpose != "" {
		values.Set("ai_purpose", string(p.AIPurpose))
	}
	if len(values) == 0 {
		return ""
	}
	return "?" + values.Encode()
}
