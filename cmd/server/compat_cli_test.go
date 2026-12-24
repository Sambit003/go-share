package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestCompatCLIFlagParsingAndUsage(t *testing.T) {
	cases := []struct {
		raw     string
		wantLS  bool
		wantErr bool
	}{
		{"", false, false},
		{"localsend", true, false},
		{" LocalSend ", true, false},
		{"localsend,localsend", true, false},
		{",localsend,", true, false},
		{"airdrop", false, true},
		{"localsend,unknown", false, true},
	}
	for _, tc := range cases {
		got, err := parseCompatFlag(tc.raw)
		if (err != nil) != tc.wantErr {
			t.Fatalf("parseCompatFlag(%q): err=%v wantErr=%v", tc.raw, err, tc.wantErr)
		}
		if got != tc.wantLS {
			t.Fatalf("parseCompatFlag(%q): got %v want %v", tc.raw, got, tc.wantLS)
		}
	}

	// Unsupported --compat fails fast in runServe without touching disk.
	var out, errOut bytes.Buffer
	if err := runServe([]string{"--compat=unknown"}, &out, &errOut); err == nil {
		t.Fatal("expected runServe --compat=unknown to fail fast")
	}

	// Usage text documents --compat localsend.
	out.Reset()
	errOut.Reset()
	if err := runCLI([]string{"help"}, strings.NewReader(""), &out, &errOut); err != nil {
		t.Fatalf("help failed: %v", err)
	}
	if !strings.Contains(out.String(), "--compat localsend") {
		t.Fatalf("expected usage text to document --compat localsend")
	}
}
