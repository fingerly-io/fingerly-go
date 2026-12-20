package fingerly

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"
)

func TestReadsTheEventChecksFixture(t *testing.T) {
	rec := newRecorder(t, respondRaw(http.StatusOK, responseFixture(t, "event_checks")))
	event, err := testClient(rec).Events.Get(context.Background(), "id")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}

	wantTriggers := []EventTrigger{
		{Signal: SignalVPNPublic, Group: SignalVPN, Weight: 20, Confidence: ConfidenceHigh},
		{Signal: SignalVPNMobile, Group: SignalVPN, Weight: 10, Confidence: ConfidenceMedium},
	}
	if !reflect.DeepEqual(event.Triggers, wantTriggers) {
		t.Errorf("triggers = %+v, want %+v", event.Triggers, wantTriggers)
	}

	if event.Checks == nil {
		t.Fatal("checks did not decode")
	}
	c := event.Checks
	for name, tc := range map[string]struct {
		got, want Check
	}{
		"tor":               {c.Tor, Check{Result: CheckResultNotFound}},
		"residential_proxy": {c.ResidentialProxy, Check{Result: CheckResultNotFound, Partial: true}},
		"vpn":               {c.VPN, Check{Result: CheckResultFound, Confidence: ConfidenceHigh}},
		"device_farm":       {c.DeviceFarm, Check{Result: CheckResultNotChecked, Reason: CheckReasonNoHistory}},
		"browser_tampering": {c.BrowserTampering, Check{Result: CheckResultNotChecked, Reason: CheckReasonNotInReport}},
		"developer_tools":   {c.DeveloperTools, Check{Result: CheckResultNotChecked, Reason: CheckReasonNotSupported}},
		"high_activity":     {c.HighActivity, Check{Result: CheckResultNotChecked, Reason: CheckReasonLearning}},
		"bot (absent)":      {c.Bot, Check{}},
	} {
		if tc.got != tc.want {
			t.Errorf("%s = %+v, want %+v", name, tc.got, tc.want)
		}
	}
	if c.Other != nil {
		t.Errorf("known groups landed in Other: %+v", c.Other)
	}
	if got := c.Get(SignalVPN); got.Result != CheckResultFound {
		t.Errorf("Get(vpn) = %+v", got)
	}
	if got := c.Get(SignalBot); got != (Check{}) {
		t.Errorf("Get(bot) = %+v, want a zero check", got)
	}

	if event.Visitor == nil {
		t.Fatal("visitor did not decode")
	}
	first := time.Date(2026, 9, 15, 8, 30, 0, 123_000_000, time.UTC)
	last := time.Date(2026, 9, 17, 11, 0, 0, 0, time.UTC)
	if !event.Visitor.FirstSeenAt.Equal(first) || !event.Visitor.LastSeenAt.Equal(last) {
		t.Errorf("visitor = %+v", event.Visitor)
	}

	if event.Velocity == nil || event.Velocity.Events == nil || event.Velocity.IPEvents == nil {
		t.Fatalf("velocity = %+v", event.Velocity)
	}
	if got, want := *event.Velocity.Events, (VelocityWindow{Minutes5: 1, Hours1: 3, Hours24: 12}); got != want {
		t.Errorf("velocity.events = %+v, want %+v", got, want)
	}
	if got, want := *event.Velocity.IPEvents, (VelocityWindow{Minutes5: 2, Hours1: 7, Hours24: 40}); got != want {
		t.Errorf("velocity.ip_events = %+v, want %+v", got, want)
	}
	if event.Velocity.DistinctNetworks == nil || event.Velocity.DistinctCountries == nil {
		t.Fatalf("velocity = %+v", event.Velocity)
	}
	if got, want := *event.Velocity.DistinctNetworks, (VelocityWindow{Minutes5: 1, Hours1: 2, Hours24: 3}); got != want {
		t.Errorf("velocity.distinct_networks = %+v, want %+v", got, want)
	}
	if got, want := *event.Velocity.DistinctCountries, (VelocityWindow{Minutes5: 1, Hours1: 1, Hours24: 2}); got != want {
		t.Errorf("velocity.distinct_countries = %+v, want %+v", got, want)
	}
}

// Velocity from a server that sends only the identification counts decodes
// with both distinct windows nil, and encodes without them.
func TestVelocityWithoutDistinctWindows(t *testing.T) {
	window := map[string]any{"minutes_5": 1, "hours_1": 2, "hours_24": 3}
	event := decodeEvent(t, eventBody(map[string]any{
		"velocity": map[string]any{"events": window, "ip_events": window},
	}))
	if event.Velocity == nil || event.Velocity.Events == nil || event.Velocity.IPEvents == nil {
		t.Fatalf("velocity = %+v", event.Velocity)
	}
	if event.Velocity.DistinctNetworks != nil || event.Velocity.DistinctCountries != nil {
		t.Errorf("distinct_networks=%+v distinct_countries=%+v, want both nil",
			event.Velocity.DistinctNetworks, event.Velocity.DistinctCountries)
	}
	encoded, err := json.Marshal(event.Velocity)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "distinct_") {
		t.Errorf("velocity encode = %s, want no distinct windows", encoded)
	}
}

// Every Checks field is one group of the server's catalogue, and every group
// of the catalogue has a field: a group the server adds fails here until its
// field is added.
func TestChecksFieldsMatchTheContractGroups(t *testing.T) {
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
	if len(fixtures.Groups) == 0 {
		t.Fatal("the fixtures list no groups")
	}

	var fields []string
	typ := reflect.TypeOf(Checks{})
	for i := 0; i < typ.NumField(); i++ {
		tag := typ.Field(i).Tag.Get("json")
		if tag == "-" {
			continue
		}
		key, _, _ := strings.Cut(tag, ",")
		fields = append(fields, key)
	}
	want := append([]string(nil), fixtures.Groups...)
	sort.Strings(fields)
	sort.Strings(want)
	if !reflect.DeepEqual(fields, want) {
		t.Errorf("Checks fields %v\nwant the contract groups %v", fields, want)
	}
	if len(checkFields()) != len(fixtures.Groups) {
		t.Errorf("checkFields has %d groups, want %d", len(checkFields()), len(fixtures.Groups))
	}
}

// A group and a reason this release has no name for still decode, and the
// group survives a round trip.
func TestChecksKeepWhatANewerServerAdds(t *testing.T) {
	body := `{
		"vpn": {"result": "found", "confidence": "low"},
		"tor": {"result": "not_checked", "reason": "reason_from_the_future"},
		"group_from_the_future": {"result": "not_found", "partial": true}
	}`
	var checks Checks
	if err := json.Unmarshal([]byte(body), &checks); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if checks.Tor.Reason != "reason_from_the_future" || checks.Tor.Result != CheckResultNotChecked {
		t.Errorf("tor = %+v", checks.Tor)
	}
	future := Check{Result: CheckResultNotFound, Partial: true}
	if got := checks.Other["group_from_the_future"]; got != future {
		t.Errorf("Other = %+v", checks.Other)
	}
	if got := checks.Get("group_from_the_future"); got != future {
		t.Errorf("Get(group_from_the_future) = %+v", got)
	}

	encoded, err := json.Marshal(checks)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	var again, want map[string]any
	if err := json.Unmarshal(encoded, &again); err != nil {
		t.Fatalf("decode encoded: %v", err)
	}
	if err := json.Unmarshal([]byte(body), &want); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if !reflect.DeepEqual(again, want) {
		t.Errorf("round trip = %s, want %s", encoded, body)
	}

	// An event pointer re-encodes its checks through the same path.
	event := Event{Checks: &checks}
	if encoded, err := json.Marshal(event); err != nil || !strings.Contains(string(encoded), `"group_from_the_future"`) {
		t.Errorf("event encode = %s, %v", encoded, err)
	}
}

// An event from a server without checks, visitor times or velocity decodes
// with all three nil, and Get answers on a nil Checks.
func TestAnEventWithoutChecksHasNone(t *testing.T) {
	event := decodeEvent(t, eventBody(map[string]any{
		"triggers": []any{map[string]any{"signal": "tor", "weight": 40, "confidence": "high"}},
	}))
	if event.Checks != nil || event.Visitor != nil || event.Velocity != nil {
		t.Errorf("checks=%+v visitor=%+v velocity=%+v", event.Checks, event.Visitor, event.Velocity)
	}
	if got := event.Checks.Get(SignalVPN); got != (Check{}) {
		t.Errorf("Get on nil = %+v", got)
	}
	if len(event.Triggers) != 1 || event.Triggers[0].Signal != SignalTor || event.Triggers[0].Group != "" {
		t.Errorf("triggers = %+v, want one tor trigger with no group", event.Triggers)
	}
}

func TestCheckConstantWireValues(t *testing.T) {
	for got, want := range map[string]string{
		string(CheckResultFound):        "found",
		string(CheckResultNotFound):     "not_found",
		string(CheckResultNotChecked):   "not_checked",
		string(CheckReasonNoHistory):    "no_history",
		string(CheckReasonLearning):     "learning",
		string(CheckReasonNotInReport):  "not_in_report",
		string(CheckReasonNotSupported): "not_supported",
	} {
		if got != want {
			t.Errorf("constant %q, want %q", got, want)
		}
	}
}

func decodeEvent(t *testing.T, body any) Event {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	var event Event
	if err := json.Unmarshal(raw, &event); err != nil {
		t.Fatalf("decode: %v", err)
	}
	return event
}

// The API document's closed sets for checks and trigger groups are the ones
// this release names: CheckOut.result is the CheckResult constants, and
// EventTriggerOut.group is the Checks fields.
func TestCheckEnumsMatchTheAPIDocument(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(contractDir, "openapi.json"))
	if err != nil {
		t.Fatalf("read openapi: %v", err)
	}
	type enum struct {
		Enum []string `json:"enum"`
	}
	var spec struct {
		Components struct {
			Schemas struct {
				CheckOut struct {
					Properties struct {
						Result enum `json:"result"`
					} `json:"properties"`
				} `json:"CheckOut"`
				EventTriggerOut struct {
					Properties struct {
						Group enum `json:"group"`
					} `json:"properties"`
				} `json:"EventTriggerOut"`
			} `json:"schemas"`
		} `json:"components"`
	}
	if err := json.Unmarshal(raw, &spec); err != nil {
		t.Fatalf("decode openapi: %v", err)
	}
	schemas := spec.Components.Schemas

	results := append([]string(nil), schemas.CheckOut.Properties.Result.Enum...)
	wantResults := []string{string(CheckResultFound), string(CheckResultNotChecked), string(CheckResultNotFound)}
	sort.Strings(results)
	if !reflect.DeepEqual(results, wantResults) {
		t.Errorf("CheckOut.result enum %v, want %v", results, wantResults)
	}

	groups := append([]string(nil), schemas.EventTriggerOut.Properties.Group.Enum...)
	var fields []string
	for key := range checkFields() {
		fields = append(fields, key)
	}
	sort.Strings(groups)
	sort.Strings(fields)
	if !reflect.DeepEqual(groups, fields) {
		t.Errorf("EventTriggerOut.group enum %v\nwant the Checks fields %v", groups, fields)
	}
}
