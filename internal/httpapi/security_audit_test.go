package httpapi_test

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"net/http"
	"net/http/httptest"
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
