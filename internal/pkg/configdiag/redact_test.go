package configdiag

import (
	"encoding/json"
	"errors"
	"math"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

type maliciousJSON struct{ calls *atomic.Int32 }

func (m maliciousJSON) MarshalJSON() ([]byte, error) {
	m.calls.Add(1)
	return nil, errors.New("PRIVATE-formatter-payload")
}

type maliciousText struct{ calls *atomic.Int32 }

func (m maliciousText) MarshalText() ([]byte, error) {
	m.calls.Add(1)
	return []byte("PRIVATE-formatter-payload"), nil
}

type maliciousStringer struct{ calls *atomic.Int32 }

func (m maliciousStringer) String() string { m.calls.Add(1); return "PRIVATE-formatter-payload" }

func TestSnapshotRedactsCredentialSubtreesAndPreservesBenignKeys(t *testing.T) {
	var calls atomic.Int32
	settings := map[string]any{
		"hunter":      map[string]any{"API_KEY": "PRIVATE-hunter", "tls": map[string]any{"key_file": "/keys/client.pem"}},
		"tui.api-key": "PRIVATE-legacy",
		"security": map[string]any{"API_KEYS": map[string]any{"enabled": true, "keys": []any{
			map[string]any{"key": "PRIVATE-server", "role": "hunter", "description": "edge"},
			map[string]any{"KEY": []any{maliciousJSON{&calls}, "PRIVATE-malformed"}, "role": "subscriber"},
		}}},
		"nested":        map[string]any{"Password": nil, "pass-phrase": maliciousText{&calls}, "secret": map[any]any{1: "PRIVATE-unsupported"}, "token": []byte("PRIVATE-bytes"), "privateKey": maliciousStringer{&calls}},
		"voip":          map[string]any{"keywords": []string{"selected"}, "key": "routing-key"},
		"filter_policy": map[string]any{"signing_key": "/keys/signer.pem", "storage_keys": map[string]string{"key_id": "active-v1", "key_file": "/keys/store.raw"}},
		"packet_count":  42, "explicit_false": false, "explicit_zero": 0,
	}
	encoded, err := Marshal(settings)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "PRIVATE-") {
		t.Fatalf("credential escaped redaction: %s", encoded)
	}
	if calls.Load() != 0 {
		t.Fatal("redaction invoked a formatter")
	}
	for _, expected := range []string{"[REDACTED]", "/keys/client.pem", "routing-key", "selected", "active-v1", "/keys/signer.pem", "/keys/store.raw"} {
		if !strings.Contains(string(encoded), expected) {
			t.Errorf("diagnostic omitted benign value %q", expected)
		}
	}
	if settings["hunter"].(map[string]any)["API_KEY"] != "PRIVATE-hunter" {
		t.Fatal("snapshot mutated source credential")
	}
	if settings["nested"].(map[string]any)["Password"] != nil {
		t.Fatal("snapshot mutated source explicit null")
	}
}

func TestSnapshotClonesNestedMutableBackingAndPreservesJSONShape(t *testing.T) {
	bytes := []byte{1, 2, 3}
	stringsList := []string{"one", "two"}
	child := map[string]string{"name": "original"}
	settings := map[string]any{"bytes": bytes, "list": stringsList, "maps": []map[string]string{child}, "array": [2]int{1, 2}, "nil_slice": []string(nil), "nil_map": map[string]string(nil)}
	before, err := json.Marshal(settings)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := Snapshot(settings)
	if err != nil {
		t.Fatal(err)
	}
	after, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatalf("plain diagnostic JSON changed: %s versus %s", before, after)
	}
	bytes[0] = 9
	stringsList[0] = "changed"
	child["name"] = "changed"
	unchanged, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if string(unchanged) != string(before) {
		t.Fatalf("snapshot retained source backing: %s", unchanged)
	}
	snapshot["bytes"].([]byte)[1] = 8
	if bytes[1] != 2 {
		t.Fatal("snapshot mutation reached source byte slice")
	}
}

func TestMarshalUsesSelectedViperEnvironmentAndExplicitCLIValues(t *testing.T) {
	v := viper.New()
	v.SetConfigType("yaml")
	if err := v.ReadConfig(strings.NewReader("hunter:\n  api_key: PRIVATE-file\n  batch_size: 7\nsecurity:\n  api_keys:\n    keys:\n      - key: PRIVATE-server\n        role: hunter\n")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LIPPYCAT_HUNTER_API_KEY", "PRIVATE-environment")
	if err := v.BindEnv("hunter.api_key", "LIPPYCAT_HUNTER_API_KEY"); err != nil {
		t.Fatal(err)
	}
	flags := pflag.NewFlagSet("config", pflag.ContinueOnError)
	flags.String("api-key", "", "")
	if err := v.BindPFlag("hunter.api_key", flags.Lookup("api-key")); err != nil {
		t.Fatal(err)
	}
	for _, cli := range []bool{false, true} {
		if cli {
			if err := flags.Set("api-key", "PRIVATE-cli"); err != nil {
				t.Fatal(err)
			}
		}
		settings := v.AllSettings()
		encoded, err := Marshal(settings)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(encoded), "PRIVATE-") {
			t.Fatalf("selected credential escaped: %s", encoded)
		}
		if !strings.Contains(string(encoded), `"batch_size":7`) {
			t.Fatalf("ordinary setting was lost: %s", encoded)
		}
		want := "PRIVATE-environment"
		if cli {
			want = "PRIVATE-cli"
		}
		if v.GetString("hunter.api_key") != want {
			t.Fatal("diagnostic changed effective source setting")
		}
	}
}

func TestSnapshotRejectsUnsupportedValuesWithoutCallingFormatters(t *testing.T) {
	var calls atomic.Int32
	cycle := map[string]any{}
	cycle["again"] = cycle
	sliceCycle := make([]any, 1)
	sliceCycle[0] = sliceCycle
	value := 1
	for _, input := range []any{cycle, sliceCycle, maliciousJSON{&calls}, maliciousText{&calls}, maliciousStringer{&calls}, func() {}, make(chan int), complex(1, 2), &value, map[int]string{1: "PRIVATE-value"}, math.NaN(), math.Inf(1), json.Number("PRIVATE-invalid-number")} {
		encoded, err := Marshal(map[string]any{"ordinary": input})
		if !errors.Is(err, ErrInvalidSnapshot) || encoded != nil {
			t.Fatalf("unsupported diagnostic should return generic error for %T", input)
		}
		if err.Error() != ErrInvalidSnapshot.Error() {
			t.Fatal("serialization error exposed input context")
		}
	}
	if calls.Load() != 0 {
		t.Fatal("diagnostic invoked unsupported user code")
	}
}

func TestSecretSubtreesAreRedactedBeforeUnsupportedValueInspection(t *testing.T) {
	cycle := map[string]any{}
	cycle["again"] = cycle
	for _, name := range []string{"api_key", "API-KEY", "password", "passphrase", "secret", "token", "private_key", "privateKey"} {
		for _, secret := range []any{nil, cycle, func() {}, make(chan int), math.NaN(), []any{1, "PRIVATE-value"}} {
			out, err := Snapshot(map[string]any{name: secret})
			if err != nil {
				t.Fatalf("secret type inspection must be bypassed: %v", err)
			}
			if !reflect.DeepEqual(out, map[string]any{name: Redacted}) {
				t.Fatalf("credential subtree was not replaced: %s", name)
			}
		}
	}
}

func TestSnapshotSharedAcyclicObjectsAreDetachedIndependently(t *testing.T) {
	shared := map[string]any{"value": "same"}
	input := map[string]any{"first": shared, "second": shared}
	out, err := Snapshot(input)
	if err != nil {
		t.Fatal(err)
	}
	out["first"].(map[string]any)["value"] = "changed"
	if out["second"].(map[string]any)["value"] != "same" || shared["value"] != "same" {
		t.Fatal("detached siblings retained aliases")
	}
}

func TestMalformedAPIKeyContainersNeverExposeCredentialValues(t *testing.T) {
	var calls atomic.Int32
	for _, malformed := range []any{"PRIVATE-scalar", map[string]any{"PRIVATE-map-key": "PRIVATE-value"}, maliciousJSON{&calls}, nil, []byte("PRIVATE-bytes"), []string{"PRIVATE-list"}, []any(nil), map[string]any(nil)} {
		encoded, err := Marshal(map[string]any{"security": map[string]any{"api_keys": map[string]any{"enabled": true, "keys": malformed}}})
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(encoded), "PRIVATE-") || !strings.Contains(string(encoded), `"keys":"[REDACTED]"`) {
			t.Fatalf("malformed API-key container escaped: %s", encoded)
		}
	}
	encoded, err := Marshal(map[string]any{"security.api_keys.keys": []any{"PRIVATE-record", maliciousText{&calls}, nil, map[int]string{1: "PRIVATE-nonstring-key"}}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "PRIVATE-") {
		t.Fatalf("malformed API-key record escaped: %s", encoded)
	}
	if calls.Load() != 0 {
		t.Fatal("malformed credentials invoked encoder")
	}
}
