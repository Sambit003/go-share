package httpapi

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestPreferredShareBaseURLForMobileQR(t *testing.T) {
	reachable := []string{
		"http://goshare-sambit-avb-s14o.local:8080",
		"http://192.168.0.129:8080",
		"http://127.0.0.1:8080",
	}

	cases := []struct {
		name      string
		host      string
		reachable []string
		want      string
	}{
		{"localhost resolves to LAN IP", "localhost:8080", reachable, "http://192.168.0.129:8080"},
		{"127.0.0.1 resolves to LAN IP", "127.0.0.1:8080", reachable, "http://192.168.0.129:8080"},
		{"mDNS .local resolves to LAN IP", "goshare-sambit-avb-s14o.local:8080", reachable, "http://192.168.0.129:8080"},
		{"LAN IP is preserved", "192.168.0.129:8080", reachable, "http://192.168.0.129:8080"},
		{"custom DNS host is preserved", "files.home.arpa:8080", reachable, "http://files.home.arpa:8080"},
		{"PUBLIC_BASE_URL takes precedence over LAN IP for localhost", "localhost:8080", []string{"https://share.example.com", "http://192.168.0.129:8080"}, "https://share.example.com"},
		{"loopback fallback when no LAN URL exists", "127.0.0.1:9999", []string{"http://127.0.0.1:9999"}, "http://127.0.0.1:9999"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "http://"+tc.host+"/api/v1/s/tok/qr", nil)
			req.Host = tc.host
			got := preferredShareBaseURL(req, tc.reachable)
			if got != tc.want {
				t.Fatalf("preferredShareBaseURL(host=%q) = %q, want %q", tc.host, got, tc.want)
			}
		})
	}
}
