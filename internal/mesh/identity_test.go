package mesh

import "testing"

func TestNodeNameFromHostStripsLocalSuffix(t *testing.T) {
	cases := []struct {
		host string
		want string
	}{
		{"MacBook-Pro.local", "MacBook-Pro"},
		{"MacBook-Pro.LOCAL", "MacBook-Pro"},
		{"MacBook-Pro.local.", "MacBook-Pro"},
		{"  Sambits-Mac.local  ", "Sambits-Mac"},
		{"localhost.local", "Go-Share"},
		{"localhost", "Go-Share"},
		{"LOCALHOST.LOCAL", "Go-Share"},
		{".local", "Go-Share"},
		{"", "Go-Share"},
		{"   ", "Go-Share"},
		{"studio-nas", "studio-nas"},
		{"files.example.com", "files.example.com"},
	}

	for _, tc := range cases {
		if got := nodeNameFromHost(tc.host); got != tc.want {
			t.Errorf("nodeNameFromHost(%q) = %q, want %q", tc.host, got, tc.want)
		}
	}
}

func TestDefaultNodeNameNonEmptyAndNoLocalSuffix(t *testing.T) {
	got := DefaultNodeName()
	if got == "" {
		t.Fatal("DefaultNodeName() returned empty string")
	}
	if len(got) >= len(".local") && got[len(got)-len(".local"):] == ".local" {
		t.Fatalf("DefaultNodeName() must not keep trailing .local suffix: %q", got)
	}
}
