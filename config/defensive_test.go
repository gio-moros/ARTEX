package config

import "testing"

func TestDefensiveOnlyDefaultsOn(t *testing.T) {
	t.Setenv("ARTEX_DEFENSIVE_ONLY", "")
	if !DefensiveOnly() {
		t.Fatal("defensive-only must default to ON when the variable is unset")
	}
}

func TestDefensiveOnlyOffValues(t *testing.T) {
	for _, v := range []string{"0", "false", "off", "no", "FALSE", " Off ", "No"} {
		t.Setenv("ARTEX_DEFENSIVE_ONLY", v)
		if DefensiveOnly() {
			t.Fatalf("value %q should turn defensive-only OFF", v)
		}
	}
}

func TestDefensiveOnlyUnrecognizedValuesFailSafe(t *testing.T) {
	// Anything that is not an explicit off value keeps the attack tools disabled,
	// so a typo ("flase", "0 ", "disable") does not silently arm them.
	for _, v := range []string{"1", "true", "on", "yes", "flase", "disable", "enabled"} {
		t.Setenv("ARTEX_DEFENSIVE_ONLY", v)
		if !DefensiveOnly() {
			t.Fatalf("value %q should keep defensive-only ON (fail safe)", v)
		}
	}
}
