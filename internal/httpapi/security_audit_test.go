package httpapi_test

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"strings"
	"testing"

	"go-share/internal/crypto"
	"go-share/internal/domain"
	"go-share/internal/httpapi"
	"go-share/internal/service"
)

func TestTrashedFileBlocksPublicLinkStreamTokenCollaboratorAndMetadataEdit(t *testing.T) {
	env := newTestEnv(t, 1000, 1000)
	_, aliceToken, _ := env.registerUser(t, "alice-sec@example.com", "Alice", "StrongPass#12345")
	_, bobToken, _ := env.registerUser(t, "bob-sec@example.com", "Bob", "StrongPass#12345")

	upResp, uploaded := env.uploadFile(t, aliceToken, "confidential.txt", []byte("top-secret-payload"), nil, nil)
	upResp.Body.Close()
	if uploaded == nil {
		t.Fatal("expected uploaded file")
	}

	// 1. Create public share link, direct media stream token, and collaborator editor share.
	linkResp := env.doJSON(t, http.MethodPost, "/api/v1/files/"+uploaded.ID+"/links", aliceToken, map[string]any{}, nil)
	var createdLink struct {
		Token string `json:"token"`
	}
	if linkResp.StatusCode != http.StatusCreated {
		t.Fatalf("create link status=%d", linkResp.StatusCode)
	}
	_ = json.NewDecoder(linkResp.Body).Decode(&createdLink)
	linkResp.Body.Close()

	streamResp := env.doJSON(t, http.MethodPost, "/api/v1/files/"+uploaded.ID+"/stream-token", aliceToken, map[string]any{}, nil)
	var streamOut struct {
		StreamPath string `json:"stream_path"`
	}
	if streamResp.StatusCode != http.StatusCreated {
		t.Fatalf("create stream token status=%d", streamResp.StatusCode)
	}
	_ = json.NewDecoder(streamResp.Body).Decode(&streamOut)
	streamResp.Body.Close()

	shareResp := env.doJSON(t, http.MethodPost, "/api/v1/files/"+uploaded.ID+"/shares", aliceToken, map[string]any{
		"email": "bob-sec@example.com",
		"role":  "editor",
	}, nil)
	shareResp.Body.Close()
	if shareResp.StatusCode != http.StatusCreated {
		t.Fatalf("share with bob status=%d", shareResp.StatusCode)
	}

	// Verify active access works before trashing.
	preInspect := env.doJSON(t, http.MethodGet, "/api/v1/s/"+createdLink.Token, "", nil, nil)
	preInspect.Body.Close()
	if preInspect.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on active share link, got %d", preInspect.StatusCode)
	}

	// 2. Move file to Trash.
	trashResp := env.doJSON(t, http.MethodPost, "/api/v1/files/"+uploaded.ID+"/trash", aliceToken, nil, nil)
	trashResp.Body.Close()
	if trashResp.StatusCode != http.StatusOK {
		t.Fatalf("move to trash status=%d", trashResp.StatusCode)
	}

	// 3. Every external and collaborator vector must now return 404 / empty.
	for _, check := range []struct {
		name   string
		method string
		path   string
		token  string
		body   any
	}{
		{"public link inspect", http.MethodGet, "/api/v1/s/" + createdLink.Token, "", nil},
		{"public link download", http.MethodGet, "/api/v1/s/" + createdLink.Token + "/download", "", nil},
		{"public link manifest", http.MethodGet, "/api/v1/s/" + createdLink.Token + "/manifest", "", nil},
		{"direct stream token", http.MethodGet, streamOut.StreamPath, "", nil},
		{"collaborator metadata patch", http.MethodPatch, "/api/v1/files/" + uploaded.ID, bobToken, map[string]any{"name": "hijacked.txt"}},
		{"create new link on trashed file", http.MethodPost, "/api/v1/files/" + uploaded.ID + "/links", aliceToken, map[string]any{}},
		{"share trashed file", http.MethodPost, "/api/v1/files/" + uploaded.ID + "/shares", aliceToken, map[string]any{"email": "bob-sec@example.com"}},
	} {
		resp := env.doJSON(t, check.method, check.path, check.token, check.body, nil)
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("%s on trashed file: got HTTP %d, want 404", check.name, resp.StatusCode)
		}
	}

	sharedListResp := env.doJSON(t, http.MethodGet, "/api/v1/shared-with-me", bobToken, nil, nil)
	var sharedPage domain.Page[domain.SharedFileView]
	_ = json.NewDecoder(sharedListResp.Body).Decode(&sharedPage)
	sharedListResp.Body.Close()
	if sharedPage.Total != 0 || len(sharedPage.Items) != 0 {
		t.Fatalf("expected trashed file hidden from shared-with-me, got total=%d items=%d", sharedPage.Total, len(sharedPage.Items))
	}

	// 4. Restoring from Trash re-enables active links, stream tokens, and collaborator view.
	restoreResp := env.doJSON(t, http.MethodPost, "/api/v1/files/"+uploaded.ID+"/restore", aliceToken, nil, nil)
	restoreResp.Body.Close()
	if restoreResp.StatusCode != http.StatusOK {
		t.Fatalf("restore status=%d", restoreResp.StatusCode)
	}

	postDL := env.doJSON(t, http.MethodGet, "/api/v1/s/"+createdLink.Token+"/download", "", nil, nil)
	postDL.Body.Close()
	if postDL.StatusCode != http.StatusOK {
		t.Fatalf("expected restored share link download 200, got %d", postDL.StatusCode)
	}
	postStream := env.doJSON(t, http.MethodGet, streamOut.StreamPath, "", nil, nil)
	postStream.Body.Close()
	if postStream.StatusCode != http.StatusOK {
		t.Fatalf("expected restored stream token 200, got %d", postStream.StatusCode)
	}
}

func TestThumbnailRejectsDecompressionBombPNGHeader(t *testing.T) {
	env := newTestEnv(t, 1000, 1000)
	_, token, _ := env.registerUser(t, "bomb-test@example.com", "Tester", "StrongPass#12345")

	// Craft a 57-byte PNG header claiming 30000 x 30000 RGBA dimensions (~3.6 GB uncompressed).
	var pngBomb bytes.Buffer
	pngBomb.Write([]byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'})

	writeChunk := func(chunkType string, data []byte) {
		var lenBuf [4]byte
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(data)))
		pngBomb.Write(lenBuf[:])
		pngBomb.WriteString(chunkType)
		pngBomb.Write(data)
		h := crc32.NewIEEE()
		h.Write([]byte(chunkType))
		h.Write(data)
		var crcBuf [4]byte
		binary.BigEndian.PutUint32(crcBuf[:], h.Sum32())
		pngBomb.Write(crcBuf[:])
	}

	var ihdr [13]byte
	binary.BigEndian.PutUint32(ihdr[0:4], 30000) // Width
	binary.BigEndian.PutUint32(ihdr[4:8], 30000) // Height
	ihdr[8] = 8                                  // Bit depth
	ihdr[9] = 6                                  // Color type RGBA
	writeChunk("IHDR", ihdr[:])
	writeChunk("IEND", nil)

	upResp, uploaded := env.uploadFile(t, token, "pixel-flood.png", pngBomb.Bytes(), nil, nil)
	upResp.Body.Close()
	if uploaded == nil {
		t.Fatal("expected uploaded PNG")
	}

	thumbResp := env.doJSON(t, http.MethodGet, "/api/v1/files/"+uploaded.ID+"/thumbnail?w=360", token, nil, nil)
	thumbResp.Body.Close()
	if thumbResp.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 204 No Content for 30000x30000 PNG decompression bomb, got %d", thumbResp.StatusCode)
	}
}

func TestRequestIDSanitizedAndSecurityHeadersHardened(t *testing.T) {
	env := newTestEnv(t, 1000, 1000)

	// Live HTTP stack check: spaces in X-Request-ID are rejected, valid IDs are preserved,
	// and COOP + Permissions-Policy headers are set.
	badResp := env.doJSON(t, http.MethodGet, "/healthz", "", nil, map[string]string{
		"X-Request-ID": "bad id with spaces",
	})
	badResp.Body.Close()
	if badResp.StatusCode != http.StatusOK {
		t.Fatalf("healthz status = %d", badResp.StatusCode)
	}
	gotID := badResp.Header.Get("X-Request-ID")
	if gotID == "bad id with spaces" || !domain.IsValidUUID(gotID) {
		t.Fatalf("expected server-generated UUID for invalid X-Request-ID, got %q", gotID)
	}
	if got := badResp.Header.Get("Cross-Origin-Opener-Policy"); got != "same-origin" {
		t.Fatalf("Cross-Origin-Opener-Policy = %q, want %q", got, "same-origin")
	}
	if got := badResp.Header.Get("Permissions-Policy"); got != "camera=(self), microphone=(), geolocation=()" {
		t.Fatalf("Permissions-Policy = %q, want %q", got, "camera=(self), microphone=(), geolocation=()")
	}

	validID := "req-123_abc.def:9"
	goodResp := env.doJSON(t, http.MethodGet, "/healthz", "", nil, map[string]string{
		"X-Request-ID": validID,
	})
	goodResp.Body.Close()
	if got := goodResp.Header.Get("X-Request-ID"); got != validID {
		t.Fatalf("expected valid X-Request-ID %q to be preserved, got %q", validID, got)
	}

	// Direct middleware check for raw ANSI escape sequences and newlines that net/http's client refuses to send.
	handler := httpapi.RequestIDMiddleware(httpapi.SecurityHeadersMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})))
	for _, rawID := range []string{"\x1b[31minjected", "line1\nline2", "has space"} {
		req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
		req.Header.Set("X-Request-ID", rawID)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		resID := rec.Header().Get("X-Request-ID")
		if resID == rawID || !domain.IsValidUUID(resID) {
			t.Fatalf("X-Request-ID %q was not replaced by a clean UUID, got %q", rawID, resID)
		}
		if got := rec.Header().Get("Cross-Origin-Opener-Policy"); got != "same-origin" {
			t.Fatalf("Cross-Origin-Opener-Policy = %q, want %q", got, "same-origin")
		}
		if got := rec.Header().Get("Permissions-Policy"); got != "camera=(self), microphone=(), geolocation=()" {
			t.Fatalf("Permissions-Policy = %q, want %q", got, "camera=(self), microphone=(), geolocation=()")
		}
	}
}

func TestUploadSessionQuotaBoundPerUser(t *testing.T) {
	env := newTestEnv(t, 1000, 1000)
	_, token, _ := env.registerUser(t, "quota-upload@example.com", "QuotaUser", "StrongPass#12345")

	for i := 0; i < service.MaxUploadSessionsPerUser; i++ {
		resp := env.doJSON(t, http.MethodPost, "/api/v1/uploads", token, service.CreateUploadRequest{
			FileName:  fmt.Sprintf("empty-%02d.bin", i),
			TotalSize: 0,
		}, nil)
		resp.Body.Close()
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("session %d: status = %d, want 201", i+1, resp.StatusCode)
		}
	}

	overflowResp := env.doJSON(t, http.MethodPost, "/api/v1/uploads", token, service.CreateUploadRequest{
		FileName:  "overflow.bin",
		TotalSize: 0,
	}, nil)
	var errBody httpapi.ErrorBody
	_ = json.NewDecoder(overflowResp.Body).Decode(&errBody)
	overflowResp.Body.Close()

	if overflowResp.StatusCode != http.StatusInsufficientStorage {
		t.Fatalf("65th upload session status = %d, want 507", overflowResp.StatusCode)
	}
	if errBody.Code != "quota_exceeded" {
		t.Fatalf("65th upload session error code = %q, want %q", errBody.Code, "quota_exceeded")
	}
}

func TestTrashedPQCFileBlocksEnvelopeEndpointsAndKeySizeLimit(t *testing.T) {
	env := newTestEnv(t, 1000, 1000)
	aliceID, aliceToken, _ := env.registerUser(t, "alice-pqc-sec@example.com", "Alice", "StrongPass#12345")
	bobID, bobToken, _ := env.registerUser(t, "bob-pqc-sec@example.com", "Bob", "StrongPass#12345")

	aliceKP, err := crypto.GenerateRecipientKeyPair(crypto.KEM_MLKEM1024)
	if err != nil {
		t.Fatalf("GenerateRecipientKeyPair(alice): %v", err)
	}
	bobKP, err := crypto.GenerateRecipientKeyPair(crypto.KEM_MLKEM1024)
	if err != nil {
		t.Fatalf("GenerateRecipientKeyPair(bob): %v", err)
	}

	// Oversized encrypted_private_key (> 16 KiB) must be rejected with 400 Bad Request.
	oversizedResp := env.doJSON(t, http.MethodPost, "/api/v1/auth/keys", aliceToken, service.RegisterPQCKeyInput{
		Algorithm:           string(crypto.KEM_MLKEM1024),
		PublicKey:           aliceKP.EncapsulationKey,
		EncryptedPrivateKey: make([]byte, (16<<10)+1),
	}, nil)
	oversizedResp.Body.Close()
	if oversizedResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("oversized encrypted_private_key status = %d, want 400", oversizedResp.StatusCode)
	}

	regAlice := env.doJSON(t, http.MethodPost, "/api/v1/auth/keys", aliceToken, service.RegisterPQCKeyInput{
		Algorithm:           string(crypto.KEM_MLKEM1024),
		PublicKey:           aliceKP.EncapsulationKey,
		EncryptedPrivateKey: []byte("alice-encrypted-sk"),
	}, nil)
	regAlice.Body.Close()
	if regAlice.StatusCode != http.StatusCreated {
		t.Fatalf("register Alice key status = %d, want 201", regAlice.StatusCode)
	}

	regBob := env.doJSON(t, http.MethodPost, "/api/v1/auth/keys", bobToken, service.RegisterPQCKeyInput{
		Algorithm:           string(crypto.KEM_MLKEM1024),
		PublicKey:           bobKP.EncapsulationKey,
		EncryptedPrivateKey: []byte("bob-encrypted-sk"),
	}, nil)
	var bobKey domain.UserPQCKey
	_ = json.NewDecoder(regBob.Body).Decode(&bobKey)
	regBob.Body.Close()
	if regBob.StatusCode != http.StatusCreated {
		t.Fatalf("register Bob key status = %d, want 201", regBob.StatusCode)
	}

	upResp, uploaded := env.uploadFile(t, aliceToken, "pqc-secret.bin", []byte("quantum-secret-payload"), map[string]string{
		"encryption_mode": "pqc",
	}, nil)
	upResp.Body.Close()
	if upResp.StatusCode != http.StatusCreated || uploaded == nil {
		t.Fatalf("pqc upload failed: status=%d", upResp.StatusCode)
	}

	envResp := env.doJSON(t, http.MethodGet, "/api/v1/files/"+uploaded.ID+"/envelope", aliceToken, nil, nil)
	var aliceEnv domain.FileKeyEnvelope
	_ = json.NewDecoder(envResp.Body).Decode(&aliceEnv)
	envResp.Body.Close()
	if envResp.StatusCode != http.StatusOK {
		t.Fatalf("get Alice envelope status = %d, want 200", envResp.StatusCode)
	}

	aliceAAD := crypto.BuildRecipientEnvelopeAAD(uploaded.ID, aliceID, crypto.KEMAlgorithm(aliceEnv.Algorithm))
	dek, err := crypto.DecapsulateDEK(aliceKP.DecapsulationKey, &crypto.WrappedRecipientDEK{
		Algorithm:  crypto.KEMAlgorithm(aliceEnv.Algorithm),
		Encap:      aliceEnv.Encap,
		Ciphertext: aliceEnv.WrappedDEK,
	}, aliceAAD)
	if err != nil {
		t.Fatalf("DecapsulateDEK(alice): %v", err)
	}

	bobAAD := crypto.BuildRecipientEnvelopeAAD(uploaded.ID, bobID, crypto.KEMAlgorithm(bobKey.Algorithm))
	bobWrapped, err := crypto.EncapsulateDEK(crypto.KEMAlgorithm(bobKey.Algorithm), bobKey.PublicKey, dek, bobAAD)
	if err != nil {
		t.Fatalf("EncapsulateDEK(bob): %v", err)
	}

	bobEnvelopeIn := service.RecipientEnvelopeInput{
		KeyID:      bobKey.ID,
		Algorithm:  string(bobWrapped.Algorithm),
		Encap:      bobWrapped.Encap,
		WrappedDEK: bobWrapped.Ciphertext,
	}
	shareResp := env.doJSON(t, http.MethodPost, "/api/v1/files/"+uploaded.ID+"/shares", aliceToken, service.ShareWithUserInput{
		Email:           "bob-pqc-sec@example.com",
		Role:            domain.ShareRoleViewer,
		WrappedEnvelope: &bobEnvelopeIn,
	}, nil)
	shareResp.Body.Close()
	if shareResp.StatusCode != http.StatusCreated {
		t.Fatalf("share with Bob status = %d, want 201", shareResp.StatusCode)
	}

	preBobEnv := env.doJSON(t, http.MethodGet, "/api/v1/files/"+uploaded.ID+"/envelope", bobToken, nil, nil)
	preBobEnv.Body.Close()
	if preBobEnv.StatusCode != http.StatusOK {
		t.Fatalf("pre-trash Bob envelope status = %d, want 200", preBobEnv.StatusCode)
	}

	trashResp := env.doJSON(t, http.MethodPost, "/api/v1/files/"+uploaded.ID+"/trash", aliceToken, nil, nil)
	trashResp.Body.Close()
	if trashResp.StatusCode != http.StatusOK {
		t.Fatalf("trash file status = %d, want 200", trashResp.StatusCode)
	}

	postBobEnv := env.doJSON(t, http.MethodGet, "/api/v1/files/"+uploaded.ID+"/envelope", bobToken, nil, nil)
	postBobEnv.Body.Close()
	if postBobEnv.StatusCode != http.StatusNotFound {
		t.Fatalf("trashed file Bob GET envelope status = %d, want 404", postBobEnv.StatusCode)
	}

	postPutEnv := env.doJSON(t, http.MethodPut, "/api/v1/files/"+uploaded.ID+"/envelopes/"+bobID, aliceToken, bobEnvelopeIn, nil)
	postPutEnv.Body.Close()
	if postPutEnv.StatusCode != http.StatusNotFound {
		t.Fatalf("trashed file owner PUT envelope status = %d, want 404", postPutEnv.StatusCode)
	}
}

func TestDropSessionQuotaBoundPerUser(t *testing.T) {
	env := newTestEnv(t, 1000, 1000)
	_, token, _ := env.registerUser(t, "quota-drop@example.com", "DropQuotaUser", "StrongPass#12345")

	for i := 0; i < service.MaxDropSessionsPerUser; i++ {
		resp := env.doJSON(t, http.MethodPost, "/api/v1/drop-sessions", token, service.CreateDropSessionInput{
			Description: fmt.Sprintf("drop-%02d", i),
		}, nil)
		resp.Body.Close()
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("drop session %d: status = %d, want 201", i+1, resp.StatusCode)
		}
	}

	overflowResp := env.doJSON(t, http.MethodPost, "/api/v1/drop-sessions", token, service.CreateDropSessionInput{
		Description: "drop-overflow",
	}, nil)
	var errBody httpapi.ErrorBody
	_ = json.NewDecoder(overflowResp.Body).Decode(&errBody)
	overflowResp.Body.Close()

	if overflowResp.StatusCode != http.StatusInsufficientStorage {
		t.Fatalf("11th drop session status = %d, want 507", overflowResp.StatusCode)
	}
	if errBody.Code != "quota_exceeded" {
		t.Fatalf("11th drop session error code = %q, want %q", errBody.Code, "quota_exceeded")
	}
}

func uploadFileWithContentType(t *testing.T, env *testEnv, bearer, fileName, contentType string, content []byte) *domain.File {
	t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	h := make(textproto.MIMEHeader)
	h.Set("Content-Disposition", fmt.Sprintf(`form-data; name="file"; filename="%s"`, fileName))
	h.Set("Content-Type", contentType)
	part, err := mw.CreatePart(h)
	if err != nil {
		t.Fatalf("CreatePart: %v", err)
	}
	if _, err := part.Write(content); err != nil {
		t.Fatalf("part.Write: %v", err)
	}
	if err := mw.Close(); err != nil {
		t.Fatalf("mw.Close: %v", err)
	}

	req, err := http.NewRequest(http.MethodPost, env.server.URL+"/api/v1/files", &body)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("Authorization", "Bearer "+bearer)
	resp, err := env.server.Client().Do(req)
	if err != nil {
		t.Fatalf("upload Do: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("upload %s (%s) status = %d, want 201", fileName, contentType, resp.StatusCode)
	}
	var f domain.File
	if err := json.NewDecoder(resp.Body).Decode(&f); err != nil {
		t.Fatalf("decode uploaded file: %v", err)
	}
	return &f
}

func TestStreamMediaInlineAndSharePreviewBlockSpoofedPDFAndEmitCSP(t *testing.T) {
	const wantCSP = "script-src 'none'; object-src 'self'; base-uri 'none'"

	env := newTestEnv(t, 1000, 1000)
	_, token, _ := env.registerUser(t, "inline-sec@example.com", "InlineSec", "StrongPass#12345")

	spoofedCases := []struct {
		name        string
		fileName    string
		contentType string
		payload     []byte
	}{
		{
			name:        "pdf extension with text/xml",
			fileName:    "spoof-xml.pdf",
			contentType: "text/xml",
			payload:     []byte(`<x:script xmlns:x="http://www.w3.org/1999/xhtml">alert(1)</x:script>`),
		},
		{
			name:        "pdf extension with application/xml",
			fileName:    "spoof-appxml.pdf",
			contentType: "application/xml",
			payload:     []byte(`<x:script xmlns:x="http://www.w3.org/1999/xhtml">alert(1)</x:script>`),
		},
		{
			name:        "pdf extension with text/html",
			fileName:    "spoof-html.pdf",
			contentType: "text/html",
			payload:     []byte(`<!doctype html><script>alert(1)</script>`),
		},
		{
			name:        "pdf extension with image/svg+xml",
			fileName:    "spoof-svg.pdf",
			contentType: "image/svg+xml",
			payload:     []byte(`<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"/>`),
		},
		{
			name:        "pdf extension with application/xhtml+xml",
			fileName:    "spoof-xhtml.pdf",
			contentType: "application/xhtml+xml",
			payload:     []byte(`<html xmlns="http://www.w3.org/1999/xhtml"><script>alert(1)</script></html>`),
		},
	}

	for _, tc := range spoofedCases {
		t.Run(tc.name, func(t *testing.T) {
			uploaded := uploadFileWithContentType(t, env, token, tc.fileName, tc.contentType, tc.payload)

			// 1. Public share link ?preview=1 MUST NOT serve inline.
			linkResp := env.doJSON(t, http.MethodPost, "/api/v1/files/"+uploaded.ID+"/links", token, map[string]any{}, nil)
			var link struct {
				Token string `json:"token"`
			}
			_ = json.NewDecoder(linkResp.Body).Decode(&link)
			linkResp.Body.Close()
			if linkResp.StatusCode != http.StatusCreated {
				t.Fatalf("create link status = %d", linkResp.StatusCode)
			}

			previewResp := env.doJSON(t, http.MethodPost, "/api/v1/s/"+link.Token+"/download?preview=1", "", map[string]any{}, nil)
			previewResp.Body.Close()
			if previewResp.StatusCode != http.StatusOK {
				t.Fatalf("share preview status = %d, want 200", previewResp.StatusCode)
			}
			if disp := previewResp.Header.Get("Content-Disposition"); !strings.HasPrefix(disp, "attachment") {
				t.Fatalf("share preview Content-Disposition = %q, want attachment (never inline for %s)", disp, tc.contentType)
			}

			// 2. Direct stream token (streamMediaInline) MUST fall back to attachment + application/octet-stream AND set strict CSP.
			streamTokResp := env.doJSON(t, http.MethodPost, "/api/v1/files/"+uploaded.ID+"/stream-token", token, map[string]any{}, nil)
			var streamOut struct {
				StreamPath string `json:"stream_path"`
			}
			_ = json.NewDecoder(streamTokResp.Body).Decode(&streamOut)
			streamTokResp.Body.Close()
			if streamTokResp.StatusCode != http.StatusCreated {
				t.Fatalf("create stream token status = %d", streamTokResp.StatusCode)
			}

			streamResp := env.doJSON(t, http.MethodGet, streamOut.StreamPath, "", nil, nil)
			streamResp.Body.Close()
			if streamResp.StatusCode != http.StatusOK {
				t.Fatalf("stream status = %d, want 200", streamResp.StatusCode)
			}
			if disp := streamResp.Header.Get("Content-Disposition"); !strings.HasPrefix(disp, "attachment") {
				t.Fatalf("streamMediaInline Content-Disposition = %q, want attachment for %s", disp, tc.contentType)
			}
			if ct := streamResp.Header.Get("Content-Type"); ct != "application/octet-stream" {
				t.Fatalf("streamMediaInline Content-Type = %q, want application/octet-stream for %s", ct, tc.contentType)
			}
			if csp := streamResp.Header.Get("Content-Security-Policy"); csp != wantCSP {
				t.Fatalf("streamMediaInline Content-Security-Policy = %q, want %q", csp, wantCSP)
			}
			if nosniff := streamResp.Header.Get("X-Content-Type-Options"); nosniff != "nosniff" {
				t.Fatalf("X-Content-Type-Options = %q, want nosniff", nosniff)
			}
		})
	}

	// 3. Legitimate passive allowlisted files (application/pdf & text/markdown) DO stream inline with strict CSP.
	validPDF := uploadFileWithContentType(t, env, token, "valid.pdf", "application/pdf", []byte("%PDF-1.7\n1 0 obj\n<<>>\nendobj\n"))
	linkResp := env.doJSON(t, http.MethodPost, "/api/v1/files/"+validPDF.ID+"/links", token, map[string]any{}, nil)
	var validLink struct {
		Token string `json:"token"`
	}
	_ = json.NewDecoder(linkResp.Body).Decode(&validLink)
	linkResp.Body.Close()
	if linkResp.StatusCode != http.StatusCreated {
		t.Fatalf("create valid pdf link status = %d", linkResp.StatusCode)
	}

	pdfPrev := env.doJSON(t, http.MethodPost, "/api/v1/s/"+validLink.Token+"/download?preview=1", "", map[string]any{}, nil)
	pdfPrev.Body.Close()
	if pdfPrev.StatusCode != http.StatusOK {
		t.Fatalf("valid pdf share preview status = %d", pdfPrev.StatusCode)
	}
	if disp := pdfPrev.Header.Get("Content-Disposition"); !strings.HasPrefix(disp, "inline") {
		t.Fatalf("valid pdf Content-Disposition = %q, want inline", disp)
	}
	if ct := pdfPrev.Header.Get("Content-Type"); ct != "application/pdf" {
		t.Fatalf("valid pdf Content-Type = %q, want application/pdf", ct)
	}
	if csp := pdfPrev.Header.Get("Content-Security-Policy"); csp != wantCSP {
		t.Fatalf("valid pdf Content-Security-Policy = %q, want %q", csp, wantCSP)
	}

	validMD := uploadFileWithContentType(t, env, token, "notes.md", "text/markdown", []byte("# Hello"))
	mdTokResp := env.doJSON(t, http.MethodPost, "/api/v1/files/"+validMD.ID+"/stream-token", token, map[string]any{}, nil)
	var mdStream struct {
		StreamPath string `json:"stream_path"`
	}
	_ = json.NewDecoder(mdTokResp.Body).Decode(&mdStream)
	mdTokResp.Body.Close()
	if mdTokResp.StatusCode != http.StatusCreated {
		t.Fatalf("create md stream token status = %d", mdTokResp.StatusCode)
	}
	mdResp := env.doJSON(t, http.MethodGet, mdStream.StreamPath, "", nil, nil)
	mdResp.Body.Close()
	if mdResp.StatusCode != http.StatusOK {
		t.Fatalf("md stream status = %d", mdResp.StatusCode)
	}
	if disp := mdResp.Header.Get("Content-Disposition"); !strings.HasPrefix(disp, "inline") {
		t.Fatalf("md stream Content-Disposition = %q, want inline", disp)
	}
	if ct := mdResp.Header.Get("Content-Type"); ct != "text/plain; charset=utf-8" {
		t.Fatalf("md stream Content-Type = %q, want text/plain; charset=utf-8", ct)
	}
	if csp := mdResp.Header.Get("Content-Security-Policy"); csp != wantCSP {
		t.Fatalf("md stream Content-Security-Policy = %q, want %q", csp, wantCSP)
	}
}
