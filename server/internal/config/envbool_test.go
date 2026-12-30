package config

import "testing"

func TestBool(t *testing.T) {
	for _, tc := range []struct {
		v       string
		def     bool
		want    bool
		wantErr bool
	}{
		{"", true, true, false},
		{"  ", false, false, false},
		{"true", false, true, false},
		{"True", false, true, false},
		{"1", false, true, false},
		{"YES", false, true, false},
		{"on", false, true, false},
		{"false", true, false, false},
		{"0", true, false, false},
		{"No", true, false, false},
		{"off", true, false, false},
		{"ture", false, false, true},
		{"enabled", true, false, true},
		{"2", false, false, true},
	} {
		t.Setenv("EDR_TEST_BOOL", tc.v)
		got, err := Bool("EDR_TEST_BOOL", tc.def)
		if (err != nil) != tc.wantErr || (!tc.wantErr && got != tc.want) {
			t.Errorf("%q (default %v): got %v, %v; want %v, error %v", tc.v, tc.def, got, err, tc.want, tc.wantErr)
		}
	}
}
