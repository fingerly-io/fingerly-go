package fingerly

import (
	"encoding/json"
	"reflect"
	"strings"
	"sync"
	"time"
)

// Check is one group's answer on an event.
type Check struct {
	// Result is CheckResultFound, CheckResultNotFound or
	// CheckResultNotChecked. Empty when the event carries no entry for the
	// group, which happens when the group does not apply on its platform.
	Result CheckResult `json:"result"`
	// Reason says why the group was not checked, such as
	// CheckReasonNoHistory. Set only when Result is CheckResultNotChecked. A
	// reason the server adds later is kept as it arrived.
	Reason CheckReason `json:"reason,omitempty"`
	// Confidence is ConfidenceLow, ConfidenceMedium or ConfidenceHigh, the
	// strongest among the group's triggers. Set only when Result is
	// CheckResultFound.
	Confidence Confidence `json:"confidence,omitempty"`
	// Partial is true when Result is CheckResultNotFound and some of the
	// group's checks could not run on this event.
	Partial bool `json:"partial,omitempty"`
}

// Checks holds one Check per group that applies on the event's platform.
//
// Each group the SDK knows has a field, named as its Signal constant without
// the prefix: Checks.VPN is the SignalVPN group. A group with no entry on the
// event has a zero Check, whose Result is empty. A group the server adds after
// this release lands in Other, so it is not lost before an upgrade. Get reads
// either by group:
//
//	if event.Checks.Get(fingerly.SignalVPN).Result == fingerly.CheckResultFound {
//		// A VPN was found.
//	}
//
// CheckResultNotFound means checked and not found, not proven absent: tell it
// from CheckResultNotChecked, and read Partial.
type Checks struct {
	Tor                   Check `json:"tor"`
	IOSSimulator          Check `json:"ios_simulator"`
	MITMAttack            Check `json:"mitm_attack"`
	FridaDetected         Check `json:"frida_detected"`
	VirtualMachine        Check `json:"virtual_machine"`
	RemoteControl         Check `json:"remote_control"`
	DatacenterProxy       Check `json:"datacenter_proxy"`
	IPBlocklist           Check `json:"ip_blocklist"`
	RootedDevice          Check `json:"rooted_device"`
	BootloaderUnlocked    Check `json:"bootloader_unlocked"`
	JailbrokenDevice      Check `json:"jailbroken_device"`
	AndroidEmulator       Check `json:"android_emulator"`
	ClonedApp             Check `json:"cloned_app"`
	BrowserTampering      Check `json:"browser_tampering"`
	FingerprintSuppressed Check `json:"fingerprint_suppressed"`
	IdentityObfuscated    Check `json:"identity_obfuscated"`
	DeveloperTools        Check `json:"developer_tools"`
	DeviceFarm            Check `json:"device_farm"`
	Bot                   Check `json:"bot"`
	IPReputation          Check `json:"ip_reputation"`
	ResidentialProxy      Check `json:"residential_proxy"`
	PrivacySettings       Check `json:"privacy_settings"`
	EmbeddedWebView       Check `json:"embedded_web_view"`
	HighActivity          Check `json:"high_activity"`
	LocationSpoofing      Check `json:"location_spoofing"`
	VPN                   Check `json:"vpn"`
	IncognitoMode         Check `json:"incognito_mode"`
	ActiveCall            Check `json:"active_call"`
	AttestationMissing    Check `json:"attestation_missing"`
	AttestationFailed     Check `json:"attestation_failed"`
	DeviceInconsistent    Check `json:"device_inconsistent"`
	ReportIncomplete      Check `json:"report_incomplete"`
	CustomRootCA          Check `json:"custom_root_ca"`
	SecondaryUserProfile  Check `json:"secondary_user_profile"`
	PrivateProfile        Check `json:"private_profile"`
	NetworkAnomaly        Check `json:"network_anomaly"`

	// Other holds the groups this release has no field for, keyed as they
	// arrived. Nil when there are none.
	Other map[Signal]Check `json:"-"`
}

// checkFields maps each group key to the index of its Checks field.
var checkFields = sync.OnceValue(func() map[string]int {
	t := reflect.TypeOf(Checks{})
	fields := make(map[string]int, t.NumField())
	for i := 0; i < t.NumField(); i++ {
		if t.Field(i).Type != reflect.TypeOf(Check{}) {
			continue
		}
		key, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
		fields[key] = i
	}
	return fields
})

// Get returns the check for one group, from its field or from Other. It is
// safe on a nil Checks, which an unscored event has, and answers a zero
// Check, whose Result is empty, for a group the event has no entry for.
func (c *Checks) Get(group Signal) Check {
	if c == nil {
		return Check{}
	}
	if i, ok := checkFields()[string(group)]; ok {
		return reflect.ValueOf(c).Elem().Field(i).Interface().(Check)
	}
	return c.Other[group]
}

// UnmarshalJSON fills the field of each known group and keeps any other group
// in Other.
func (c *Checks) UnmarshalJSON(data []byte) error {
	var entries map[string]*Check
	if err := json.Unmarshal(data, &entries); err != nil {
		return err
	}
	*c = Checks{}
	fields := checkFields()
	v := reflect.ValueOf(c).Elem()
	for key, check := range entries {
		if check == nil {
			continue
		}
		if i, ok := fields[key]; ok {
			v.Field(i).Set(reflect.ValueOf(*check))
			continue
		}
		if c.Other == nil {
			c.Other = make(map[Signal]Check)
		}
		c.Other[Signal(key)] = *check
	}
	return nil
}

// MarshalJSON writes every group that has a check, Other included, and leaves
// out the groups with none, as the API does.
func (c Checks) MarshalJSON() ([]byte, error) {
	entries := make(map[string]Check, len(c.Other))
	for key, check := range c.Other {
		entries[string(key)] = check
	}
	v := reflect.ValueOf(c)
	for key, i := range checkFields() {
		if check := v.Field(i).Interface().(Check); check != (Check{}) {
			entries[key] = check
		}
	}
	return json.Marshal(entries)
}

// VisitorTimes is when an event's visitor was first and last seen, as of that
// event.
type VisitorTimes struct {
	// FirstSeenAt is when the visitor ID was created in this project.
	FirstSeenAt time.Time `json:"first_seen_at"`
	// LastSeenAt is the last time the visitor was identified before this
	// event: exact within the last 25 hours, otherwise to within a day.
	// Visitors are per project, so a visit in another environment counts. Zero
	// for a new visitor.
	LastSeenAt time.Time `json:"last_seen_at,omitempty"`
}

// VelocityWindow counts over three windows that end with, and include, the
// event.
type VelocityWindow struct {
	Minutes5 int `json:"minutes_5"`
	Hours1   int `json:"hours_1"`
	Hours24  int `json:"hours_24"`
}

// Velocity is how often an event's visitor and address were identified, and
// from how many networks and countries the visitor came, in the 5 minutes,
// hour and day up to and including the event. The counts are shown as they
// are and computed apart from scoring, so a high_activity check can be found
// next to small counts.
type Velocity struct {
	// Events counts this visitor's identifications (an install's, in an
	// app) in this project, environment and platform. Minutes5 is exact;
	// Hours1 and Hours24 cover at least their window and at most five
	// minutes or an hour more. Nil when the counts could not be read.
	Events *VelocityWindow `json:"events,omitempty"`
	// IPEvents counts the identifications from this event's address, by any
	// visitor, in this project, environment and platform. Minutes5 covers
	// the last five to ten minutes; Hours1 and Hours24 cover at least their
	// window and at most five minutes or an hour more. Nil when the counts
	// could not be read.
	IPEvents *VelocityWindow `json:"ip_events,omitempty"`
	// DistinctNetworks counts the distinct networks (an IPv4 /24 or an IPv6
	// /40) this visitor (an install, in an app) came from in this project,
	// environment and platform, including this event's. Each window is exact
	// to the minute. At most 48, meaning 48 or more, and it can rarely be
	// one low. A dual-stack visitor or one behind a relay that rotates exits
	// counts each network. Nil when it could not be counted.
	DistinctNetworks *VelocityWindow `json:"distinct_networks,omitempty"`
	// DistinctCountries counts the distinct countries this visitor came from
	// in this project, environment and platform, including this event's.
	// Each window is exact to the minute. At most 16, meaning 16 or more.
	// Nil when it could not be counted.
	DistinctCountries *VelocityWindow `json:"distinct_countries,omitempty"`
}
