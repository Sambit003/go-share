package httpapi_test

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"hash/crc32"
	"net/http"
	"testing"

	"go-share/internal/domain"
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
