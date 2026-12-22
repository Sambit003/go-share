package httpapi_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"testing"
)

func TestClipboardV2HistoryImagesPinAndDelete(t *testing.T) {
	env := newTestEnv(t, 100, 100)
	client := env.server.Client()

	tok := registerAndGetAccessToken(t, env, "clip@lan.local", "clipboard-password-1")

	// 1. Set a secret + a link -> history ring keeps both
	for _, txt := range []string{"AKIAIOSFODNN7EXAMPLE", "https://192.168.0.129:8443"} {
		body, _ := json.Marshal(map[string]any{"text": txt, "ttl_seconds": 300})
		req, _ := http.NewRequest(http.MethodPost, env.server.URL+"/api/v1/clipboard", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("POST clipboard: %v", err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("POST clipboard status = %d, want 201", resp.StatusCode)
		}
	}

	// 2. Upload a valid PNG image to RAM clipboard; reject SVG
	svgReq, _ := http.NewRequest(http.MethodPost, env.server.URL+"/api/v1/clipboard/image", bytes.NewReader([]byte("<svg></svg>")))
	svgReq.Header.Set("Content-Type", "image/svg+xml")
	svgReq.Header.Set("Authorization", "Bearer "+tok)
	svgResp, err := client.Do(svgReq)
	if err != nil {
		t.Fatalf("POST svg: %v", err)
	}
	svgResp.Body.Close()
	if svgResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for SVG clipboard image, got %d", svgResp.StatusCode)
	}

	pngBytes := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 0, 0, 0, 13, 'I', 'H', 'D', 'R'}
	imgReq, _ := http.NewRequest(http.MethodPost, env.server.URL+"/api/v1/clipboard/image?ttl_seconds=300", bytes.NewReader(pngBytes))
	imgReq.Header.Set("Content-Type", "image/png")
	imgReq.Header.Set("Authorization", "Bearer "+tok)
	imgResp, err := client.Do(imgReq)
	if err != nil {
		t.Fatalf("POST png: %v", err)
	}
	defer imgResp.Body.Close()
	if imgResp.StatusCode != http.StatusCreated {
		t.Fatalf("POST png status = %d, want 201", imgResp.StatusCode)
	}
	var imgSnip struct {
		ID       string `json:"id"`
		Kind     string `json:"kind"`
		MimeType string `json:"mime_type"`
	}
	if err := json.NewDecoder(imgResp.Body).Decode(&imgSnip); err != nil {
		t.Fatalf("decode imgSnip: %v", err)
	}
	if imgSnip.ID == "" || imgSnip.Kind != "image" || imgSnip.MimeType != "image/png" {
		t.Fatalf("unexpected image snippet: %+v", imgSnip)
	}

	// 3. Fetch history -> 3 items newest first
	histReq, _ := http.NewRequest(http.MethodGet, env.server.URL+"/api/v1/clipboard/history", nil)
	histReq.Header.Set("Authorization", "Bearer "+tok)
	histResp, err := client.Do(histReq)
	if err != nil {
		t.Fatalf("GET history: %v", err)
	}
	defer histResp.Body.Close()
	var histOut struct {
		Items []struct {
			ID        string `json:"id"`
			Kind      string `json:"kind"`
			Category  string `json:"category"`
			Sensitive bool   `json:"sensitive"`
			Pinned    bool   `json:"pinned"`
		} `json:"items"`
	}
	if err := json.NewDecoder(histResp.Body).Decode(&histOut); err != nil {
		t.Fatalf("decode history: %v", err)
	}
	if len(histOut.Items) != 3 {
		t.Fatalf("expected 3 history items, got %d", len(histOut.Items))
	}
	if histOut.Items[0].Kind != "image" || histOut.Items[1].Category != "link" || !histOut.Items[2].Sensitive {
		t.Fatalf("unexpected history ordering/classification: %+v", histOut.Items)
	}

	// 4. Stream raw image content back
	cReq, _ := http.NewRequest(http.MethodGet, env.server.URL+"/api/v1/clipboard/items/"+imgSnip.ID+"/content", nil)
	cReq.Header.Set("Authorization", "Bearer "+tok)
	cResp, err := client.Do(cReq)
	if err != nil {
		t.Fatalf("GET content: %v", err)
	}
	gotBytes, _ := io.ReadAll(cResp.Body)
	cResp.Body.Close()
	if cResp.StatusCode != http.StatusOK || !bytes.Equal(gotBytes, pngBytes) {
		t.Fatalf("content mismatch: status=%d len=%d", cResp.StatusCode, len(gotBytes))
	}

	// 5. Pin item
	pinReq, _ := http.NewRequest(http.MethodPost, env.server.URL+"/api/v1/clipboard/items/"+imgSnip.ID+"/pin", bytes.NewReader([]byte(`{"pinned":true}`)))
	pinReq.Header.Set("Content-Type", "application/json")
	pinReq.Header.Set("Authorization", "Bearer "+tok)
	pinResp, err := client.Do(pinReq)
	if err != nil {
		t.Fatalf("POST pin: %v", err)
	}
	pinResp.Body.Close()
	if pinResp.StatusCode != http.StatusOK {
		t.Fatalf("pin status = %d, want 200", pinResp.StatusCode)
	}

	// 6. Delete single item, then wipe all
	delItemReq, _ := http.NewRequest(http.MethodDelete, env.server.URL+"/api/v1/clipboard/items/"+imgSnip.ID, nil)
	delItemReq.Header.Set("Authorization", "Bearer "+tok)
	delItemResp, err := client.Do(delItemReq)
	if err != nil {
		t.Fatalf("DELETE item: %v", err)
	}
	delItemResp.Body.Close()
	if delItemResp.StatusCode != http.StatusNoContent {
		t.Fatalf("delete item status = %d, want 204", delItemResp.StatusCode)
	}

	wipeReq, _ := http.NewRequest(http.MethodDelete, env.server.URL+"/api/v1/clipboard", nil)
	wipeReq.Header.Set("Authorization", "Bearer "+tok)
	wipeResp, err := client.Do(wipeReq)
	if err != nil {
		t.Fatalf("DELETE all: %v", err)
	}
	wipeResp.Body.Close()
	if wipeResp.StatusCode != http.StatusNoContent {
		t.Fatalf("wipe status = %d, want 204", wipeResp.StatusCode)
	}
}

func TestClipboardShortcutTokenScopeAndRevocation(t *testing.T) {
	env := newTestEnv(t, 100, 100)
	client := env.server.Client()

	tok := registerAndGetAccessToken(t, env, "ios@lan.local", "shortcut-password-1")

	// 1. Mint scoped clipboard shortcut token
	createReq, _ := http.NewRequest(http.MethodPost, env.server.URL+"/api/v1/clipboard/shortcut-tokens", bytes.NewReader([]byte(`{"label":"iPhone Back-Tap","ttl_days":30}`)))
	createReq.Header.Set("Content-Type", "application/json")
	createReq.Header.Set("Authorization", "Bearer "+tok)
	createReq.Header.Set("X-GoShare-Sudo", env.sudo(t, tok, "shortcut-password-1")["X-GoShare-Sudo"])
	createResp, err := client.Do(createReq)
	if err != nil {
		t.Fatalf("create shortcut token: %v", err)
	}
	defer createResp.Body.Close()
	if createResp.StatusCode != http.StatusCreated {
		t.Fatalf("create shortcut status = %d, want 201", createResp.StatusCode)
	}
	var created struct {
		Item struct {
			ID     string `json:"id"`
			Label  string `json:"label"`
			Prefix string `json:"prefix"`
		} `json:"item"`
		Token string `json:"token"`
	}
	if err := json.NewDecoder(createResp.Body).Decode(&created); err != nil {
		t.Fatalf("decode shortcut token: %v", err)
	}
	if created.Token == "" || created.Item.ID == "" {
		t.Fatalf("unexpected shortcut token response: %+v", created)
	}

	// 2. Scoped token CAN push & read clipboard via X-Clipboard-Token
	pushReq, _ := http.NewRequest(http.MethodPost, env.server.URL+"/api/v1/clipboard", bytes.NewReader([]byte(`{"text":"pushed-from-iphone-shortcut"}`)))
	pushReq.Header.Set("Content-Type", "application/json")
	pushReq.Header.Set("X-Clipboard-Token", created.Token)
	pushResp, err := client.Do(pushReq)
	if err != nil {
		t.Fatalf("push via shortcut token: %v", err)
	}
	pushResp.Body.Close()
	if pushResp.StatusCode != http.StatusCreated {
		t.Fatalf("shortcut push status = %d, want 201", pushResp.StatusCode)
	}

	// 3. Scoped token MUST be rejected on vault files, mesh peers, and shortcut management endpoints
	for _, forbiddenPath := range []string{"/api/v1/files", "/api/v1/mesh/peers", "/api/v1/clipboard/shortcut-tokens"} {
		fReq, _ := http.NewRequest(http.MethodGet, env.server.URL+forbiddenPath, nil)
		fReq.Header.Set("Authorization", "Bearer "+created.Token)
		fResp, err := client.Do(fReq)
		if err != nil {
			t.Fatalf("GET %s: %v", forbiddenPath, err)
		}
		fResp.Body.Close()
		if fResp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected 401 when using shortcut token on %s, got %d", forbiddenPath, fResp.StatusCode)
		}
	}

	// 4. Revoke shortcut token -> immediately rejected on /api/v1/clipboard
	revReq, _ := http.NewRequest(http.MethodDelete, env.server.URL+"/api/v1/clipboard/shortcut-tokens/"+created.Item.ID, nil)
	revReq.Header.Set("Authorization", "Bearer "+tok)
	revResp, err := client.Do(revReq)
	if err != nil {
		t.Fatalf("revoke shortcut token: %v", err)
	}
	revResp.Body.Close()
	if revResp.StatusCode != http.StatusNoContent {
		t.Fatalf("revoke status = %d, want 204", revResp.StatusCode)
	}

	afterReq, _ := http.NewRequest(http.MethodGet, env.server.URL+"/api/v1/clipboard", nil)
	afterReq.Header.Set("X-Clipboard-Token", created.Token)
	afterResp, err := client.Do(afterReq)
	if err != nil {
		t.Fatalf("after revoke GET: %v", err)
	}
	afterResp.Body.Close()
	if afterResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 after revoking shortcut token, got %d", afterResp.StatusCode)
	}
}
