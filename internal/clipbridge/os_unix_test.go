//go:build !windows

package clipbridge

import "testing"

func TestSelectLinuxClipboardBackend(t *testing.T) {
	tests := []struct {
		name           string
		waylandDisplay string
		x11Display     string
		hasWlPaste     bool
		hasXclip       bool
		hasXsel        bool
		wlDataControl  bool
		want           linuxClipBackend
	}{
		{
			name:           "GNOME Wayland without data-control prefers xclip over wl-paste popup hack",
			waylandDisplay: "wayland-0",
			x11Display:     ":0",
			hasWlPaste:     true,
			hasXclip:       true,
			hasXsel:        true,
			wlDataControl:  false,
			want:           linuxClipXclip,
		},
		{
			name:           "GNOME Wayland without data-control falls back to xsel when xclip absent",
			waylandDisplay: "wayland-0",
			x11Display:     ":0",
			hasWlPaste:     true,
			hasXclip:       false,
			hasXsel:        true,
			wlDataControl:  false,
			want:           linuxClipXsel,
		},
		{
			name:           "wlroots or KDE Wayland with data-control uses wl-clipboard",
			waylandDisplay: "wayland-0",
			x11Display:     ":0",
			hasWlPaste:     true,
			hasXclip:       true,
			hasXsel:        true,
			wlDataControl:  true,
			want:           linuxClipWayland,
		},
		{
			name:           "pure X11 ignores wl-paste even if installed",
			waylandDisplay: "",
			x11Display:     ":0",
			hasWlPaste:     true,
			hasXclip:       true,
			hasXsel:        true,
			wlDataControl:  true,
			want:           linuxClipXclip,
		},
		{
			name:           "pure Wayland without XWayland DISPLAY falls back to wl-clipboard",
			waylandDisplay: "wayland-0",
			x11Display:     "",
			hasWlPaste:     true,
			hasXclip:       true,
			hasXsel:        true,
			wlDataControl:  false,
			want:           linuxClipWayland,
		},
		{
			name:           "no tools installed returns none",
			waylandDisplay: "wayland-0",
			x11Display:     ":0",
			want:           linuxClipNone,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := selectLinuxClipboardBackend(
				tc.waylandDisplay,
				tc.x11Display,
				tc.hasWlPaste,
				tc.hasXclip,
				tc.hasXsel,
				tc.wlDataControl,
			)
			if got != tc.want {
				t.Fatalf("selectLinuxClipboardBackend() = %v, want %v", got, tc.want)
			}
		})
	}
}
