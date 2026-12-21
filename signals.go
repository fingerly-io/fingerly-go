package fingerly

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"sync"
)

// EventSignals answers every signal group on a scored event.
//
// Each group the SDK knows has a field, named as its Signal constant without
// the prefix: EventSignals.VPN is the SignalVPN group. A field is nil when
// the event did not record the group: a group added after the event, or an
// event recorded before groups were kept for every platform. A group the
// server adds after this release lands in Other, so it is not lost before an
// upgrade. Get reads either by group:
//
//	if g := event.Signals.Get(fingerly.SignalVPN); g != nil && g.Result == fingerly.CheckResultFound {
//		// A VPN counted.
//	}
type EventSignals struct {
	Tor                     *EventSignalGroup `json:"tor"`
	IOSSimulator            *EventSignalGroup `json:"ios_simulator"`
	MITMAttack              *EventSignalGroup `json:"mitm_attack"`
	InstrumentationDetected *EventSignalGroup `json:"instrumentation_detected"`
	VirtualMachine          *EventSignalGroup `json:"virtual_machine"`
	RemoteControl           *EventSignalGroup `json:"remote_control"`
	DatacenterProxy         *EventSignalGroup `json:"datacenter_proxy"`
	IPBlocklist             *EventSignalGroup `json:"ip_blocklist"`
	RootedDevice            *EventSignalGroup `json:"rooted_device"`
	BootloaderUnlocked      *EventSignalGroup `json:"bootloader_unlocked"`
	JailbrokenDevice        *EventSignalGroup `json:"jailbroken_device"`
	AndroidEmulator         *EventSignalGroup `json:"android_emulator"`
	ClonedApp               *EventSignalGroup `json:"cloned_app"`
	BrowserTampering        *EventSignalGroup `json:"browser_tampering"`
	FingerprintSuppressed   *EventSignalGroup `json:"fingerprint_suppressed"`
	IdentityObfuscated      *EventSignalGroup `json:"identity_obfuscated"`
	DeveloperTools          *EventSignalGroup `json:"developer_tools"`
	DeviceFarm              *EventSignalGroup `json:"device_farm"`
	Bot                     *EventSignalGroup `json:"bot"`
	IPReputation            *EventSignalGroup `json:"ip_reputation"`
	ResidentialProxy        *EventSignalGroup `json:"residential_proxy"`
	PrivacySettings         *EventSignalGroup `json:"privacy_settings"`
	EmbeddedWebView         *EventSignalGroup `json:"embedded_web_view"`
	HighActivity            *EventSignalGroup `json:"high_activity"`
	LocationSpoofing        *EventSignalGroup `json:"location_spoofing"`
	VPN                     *EventSignalGroup `json:"vpn"`
	IncognitoMode           *EventSignalGroup `json:"incognito_mode"`
	ActiveCall              *EventSignalGroup `json:"active_call"`
	AttestationMissing      *EventSignalGroup `json:"attestation_missing"`
	AttestationFailed       *EventSignalGroup `json:"attestation_failed"`
	DeviceInconsistent      *EventSignalGroup `json:"device_inconsistent"`
	ReportIncomplete        *EventSignalGroup `json:"report_incomplete"`
	CustomRootCA            *EventSignalGroup `json:"custom_root_ca"`
	SecondaryUserProfile    *EventSignalGroup `json:"secondary_user_profile"`
	PrivateProfile          *EventSignalGroup `json:"private_profile"`
	NetworkAnomaly          *EventSignalGroup `json:"network_anomaly"`

	// Other holds the groups this release has no field for, keyed as they
	// arrived. Nil when there are none.
	Other map[Signal]*EventSignalGroup `json:"-"`
}

// groupField is one EventSignals field: its group key and field index.
type groupField struct {
	key   string
	index int
}

// groupFields lists the EventSignals fields in catalogue order, and
// groupIndex finds one by key.
var (
	groupFields = sync.OnceValue(func() []groupField {
		t := reflect.TypeOf(EventSignals{})
		var fields []groupField
		for i := 0; i < t.NumField(); i++ {
			key, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
			if key == "-" {
				continue
			}
			fields = append(fields, groupField{key: key, index: i})
		}
		return fields
	})
	groupIndex = sync.OnceValue(func() map[string]int {
		index := map[string]int{}
		for _, field := range groupFields() {
			index[field.key] = field.index
		}
		return index
	})
)

// Get returns one group's entry, from its field or from Other. It answers nil
// for a group the event did not record or does not carry, and is safe on a
// nil EventSignals, which an unscored event has.
func (s *EventSignals) Get(group Signal) *EventSignalGroup {
	if s == nil {
		return nil
	}
	if i, ok := groupIndex()[string(group)]; ok {
		return reflect.ValueOf(s).Elem().Field(i).Interface().(*EventSignalGroup)
	}
	return s.Other[group]
}

// Each calls fn for every group: the known groups in catalogue order, then
// the groups in Other by name. A group the event did not record is passed as
// nil. It does nothing on a nil EventSignals.
func (s *EventSignals) Each(fn func(group Signal, entry *EventSignalGroup)) {
	if s == nil {
		return
	}
	v := reflect.ValueOf(s).Elem()
	for _, field := range groupFields() {
		fn(Signal(field.key), v.Field(field.index).Interface().(*EventSignalGroup))
	}
	others := make([]string, 0, len(s.Other))
	for group := range s.Other {
		others = append(others, string(group))
	}
	sort.Strings(others)
	for _, group := range others {
		fn(Signal(group), s.Other[Signal(group)])
	}
}

// UnmarshalJSON fills the field of each known group, failing when one is
// missing, and keeps any other group in Other.
func (s *EventSignals) UnmarshalJSON(data []byte) error {
	var entries map[string]json.RawMessage
	if err := json.Unmarshal(data, &entries); err != nil {
		return fmt.Errorf("signals: %w", err)
	}
	if entries == nil {
		return fmt.Errorf("signals is null")
	}
	decoded := EventSignals{}
	v := reflect.ValueOf(&decoded).Elem()
	index := groupIndex()
	for _, field := range groupFields() {
		if _, present := entries[field.key]; !present {
			return fmt.Errorf("signals has no %q key", field.key)
		}
	}
	for key, raw := range entries {
		var entry *EventSignalGroup
		if err := json.Unmarshal(raw, &entry); err != nil {
			return fmt.Errorf("signals.%s: %w", key, err)
		}
		if i, ok := index[key]; ok {
			v.Field(i).Set(reflect.ValueOf(entry))
			continue
		}
		if decoded.Other == nil {
			decoded.Other = make(map[Signal]*EventSignalGroup)
		}
		decoded.Other[Signal(key)] = entry
	}
	*s = decoded
	return nil
}

// MarshalJSON writes every known group in catalogue order, null where the
// event did not record it, then the groups in Other by name.
func (s EventSignals) MarshalJSON() ([]byte, error) {
	var out bytes.Buffer
	out.WriteByte('{')
	first := true
	var err error
	s.Each(func(group Signal, entry *EventSignalGroup) {
		if err != nil {
			return
		}
		var key, value []byte
		if key, err = json.Marshal(string(group)); err != nil {
			return
		}
		if value, err = json.Marshal(entry); err != nil {
			return
		}
		if !first {
			out.WriteByte(',')
		}
		first = false
		out.Write(key)
		out.WriteByte(':')
		out.Write(value)
	})
	if err != nil {
		return nil, err
	}
	out.WriteByte('}')
	return out.Bytes(), nil
}
