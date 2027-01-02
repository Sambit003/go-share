package httpapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go-share/internal/audit"
	"go-share/internal/auth"
	"go-share/internal/crypto"
	"go-share/internal/domain"
	"go-share/internal/events"
	"go-share/internal/httpapi"
	"go-share/internal/mesh"
	"go-share/internal/repository/memory"
	"go-share/internal/service"
)

func TestMeshPeerRenameEndpoint(t *testing.T) {
	ctx := context.Background()
	mem := memory.NewStore()
	hasher := crypto.NewPasswordHasher(1000)
	tokens, err := auth.NewTokenManager(bytes.Repeat([]byte("r"), 32), "go-share-rename-test", 15*time.Minute, 24*time.Hour)
	if err != nil {
		t.Fatalf("NewTokenManager: %v", err)
	}
	authSvc := service.NewAuthService(mem.Users(), hasher, tokens)
	authSvc.SetRegistrationMode(service.RegistrationModeOpen)

	adminPair, err := authSvc.Register(ctx, service.RegisterInput{
		Email:    "admin@lan.local",
		Name:     "Admin",
		Password: "StrongPassword123!",
	})
	if err != nil {
		t.Fatalf("register admin: %v", err)
	}
	memberPair, err := authSvc.Register(ctx, service.RegisterInput{
		Email:    "member@lan.local",
		Name:     "Member",
		Password: "StrongPassword123!",
	})
	if err != nil {
		t.Fatalf("register member: %v", err)
	}

	selfSigner, err := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("GenerateMLDSASigner self: %v", err)
	}
	peerSigner, err := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("GenerateMLDSASigner peer: %v", err)
	}

	selfInfo := mesh.BuildLocalNodeInfo(selfSigner, "Desktop-Host", "goshare-desktop", []string{"https://192.168.1.10:8443"}, true)
	peerReg := mesh.NewPeerRegistry(selfInfo, nil)
	nickPath := filepath.Join(t.TempDir(), "peer-names.json")
	if err := peerReg.SetNicknameStorePath(nickPath); err != nil {
		t.Fatalf("SetNicknameStorePath: %v", err)
	}

	pairedPeer := domain.TrustedPeer{
		NodeID:           peerSigner.KeyID(),
		Name:             "Studio-MacBook",
		Hostname:         "goshare-studio-macbook.local",
		OS:               "darwin",
		Arch:             "arm64",
		BaseURLs:         []string{"https://192.168.1.25:8443"},
		SigningAlgorithm: string(crypto.SignMLDSA87),
		SigningPublicKey: peerSigner.PublicKeyBytes(),
		PairedAt:         time.Now().UTC(),
	}
	if err := mem.TrustedPeers().Upsert(ctx, &pairedPeer); err != nil {
		t.Fatalf("Upsert trusted peer: %v", err)
	}
	pairing, err := mesh.NewPairingService(ctx, peerReg, mem.TrustedPeers(), selfSigner, nil)
	if err != nil {
		t.Fatalf("NewPairingService: %v", err)
	}

	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	auditLog, err := audit.Open(auditPath, selfSigner, selfInfo.NodeID)
	if err != nil {
		t.Fatalf("audit.Open: %v", err)
	}
	t.Cleanup(func() { _ = auditLog.Close() })

	broker := events.NewBroker()
	t.Cleanup(broker.Close)
	evCh, unsub := broker.Subscribe(adminPair.User.ID)
	t.Cleanup(unsub)

	handler := httpapi.NewHandler(httpapi.Dependencies{
		Tokens:         tokens,
		AuthService:    authSvc,
		MeshRegistry:   peerReg,
		MeshPairing:    pairing,
		EventBroker:    broker,
		AuditLog:       auditLog,
		RateLimitRPS:   100,
		RateLimitBurst: 200,
	})

	doReq := func(method, path, bearer string, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	peerPath := "/api/v1/mesh/peers/" + pairedPeer.NodeID

	adminToken := adminPair.Tokens.AccessToken
	memberToken := memberPair.Tokens.AccessToken

	// 1. Unauthenticated -> 401
	if rec := doReq(http.MethodPatch, peerPath, "", `{"name":"Studio"}`); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated PATCH status = %d, want 401", rec.Code)
	}

	// 2. Non-admin member -> 403 forbidden
	if rec := doReq(http.MethodPatch, peerPath, memberToken, `{"name":"Hijacked"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("member PATCH status = %d, want 403 (body=%s)", rec.Code, rec.Body.String())
	}

	// 3. Invalid / empty non-reset name & unknown fields -> 400 validation_error
	for _, badBody := range []string{
		`{"name":""}`,
		`{"name":"   \u0000\r\n  "}`,
		`{"name":"<>"}`,
		`{"name":"Valid","unexpected":true}`,
		``,
	} {
		rec := doReq(http.MethodPatch, peerPath, adminToken, badBody)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("bad body %q status = %d, want 400 (body=%s)", badBody, rec.Code, rec.Body.String())
		}
		var errBody httpapi.ErrorBody
		_ = json.Unmarshal(rec.Body.Bytes(), &errBody)
		if errBody.Code != "validation_error" {
			t.Fatalf("bad body %q code = %q, want validation_error", badBody, errBody.Code)
		}
	}

	// 3b. Oversized JSON body (> 8 KiB) -> 413 payload_too_large
	oversizedBody := `{"name":"` + strings.Repeat("a", 9000) + `"}`
	if rec := doReq(http.MethodPatch, peerPath, adminToken, oversizedBody); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized PATCH body status = %d, want 413 (body=%s)", rec.Code, rec.Body.String())
	}

	// 4. Unknown peer -> 404 peer_not_found
	unknownRec := doReq(http.MethodPatch, "/api/v1/mesh/peers/does-not-exist", adminToken, `{"name":"Ghost"}`)
	if unknownRec.Code != http.StatusNotFound {
		t.Fatalf("unknown peer PATCH status = %d, want 404", unknownRec.Code)
	}
	var notFoundBody httpapi.ErrorBody
	_ = json.Unmarshal(unknownRec.Body.Bytes(), &notFoundBody)
	if notFoundBody.Code != "peer_not_found" {
		t.Fatalf("unknown peer code = %q, want peer_not_found", notFoundBody.Code)
	}

	// 5. Admin PATCH -> 200 OK + reflects in GET /api/v1/mesh/peers & GET /api/v1/nearby + SSE + audit.
	okRec := doReq(http.MethodPatch, peerPath, adminToken, `{"name":"  Living Room Mac  "}`)
	if okRec.Code != http.StatusOK {
		t.Fatalf("admin PATCH status = %d, want 200 (body=%s)", okRec.Code, okRec.Body.String())
	}
	var updatedNode mesh.NodeInfo
	if err := json.Unmarshal(okRec.Body.Bytes(), &updatedNode); err != nil {
		t.Fatalf("unmarshal PATCH response: %v", err)
	}
	if updatedNode.NodeID != pairedPeer.NodeID || updatedNode.Name != "Living Room Mac" || updatedNode.CustomName != "Living Room Mac" {
		t.Fatalf("unexpected PATCH NodeInfo: %+v", updatedNode)
	}

	// Verify SSE mesh.peer_updated broadcast.
	select {
	case ev := <-evCh:
		if ev.Type != events.TypeMeshPeerUpdated {
			t.Fatalf("expected SSE event %q, got %q", events.TypeMeshPeerUpdated, ev.Type)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for mesh.peer_updated SSE event")
	}

	// Verify GET /api/v1/mesh/peers reflects updated name & custom_name.
	peersRec := doReq(http.MethodGet, "/api/v1/mesh/peers", adminToken, "")
	if peersRec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/mesh/peers status = %d, want 200", peersRec.Code)
	}
	var peersPayload struct {
		Peers []mesh.NodeInfo `json:"peers"`
	}
	if err := json.Unmarshal(peersRec.Body.Bytes(), &peersPayload); err != nil {
		t.Fatalf("unmarshal peers: %v", err)
	}
	if len(peersPayload.Peers) != 1 || peersPayload.Peers[0].Name != "Living Room Mac" || peersPayload.Peers[0].CustomName != "Living Room Mac" {
		t.Fatalf("GET /api/v1/mesh/peers did not reflect rename: %+v", peersPayload.Peers)
	}

	// Verify GET /api/v1/nearby reflects updated name.
	nearbyRec := doReq(http.MethodGet, "/api/v1/nearby", adminToken, "")
	if nearbyRec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/nearby status = %d, want 200", nearbyRec.Code)
	}
	var nearbyPayload struct {
		Devices []struct {
			ID   string `json:"id"`
			Kind string `json:"kind"`
			Name string `json:"name"`
		} `json:"devices"`
	}
	if err := json.Unmarshal(nearbyRec.Body.Bytes(), &nearbyPayload); err != nil {
		t.Fatalf("unmarshal nearby: %v", err)
	}
	if len(nearbyPayload.Devices) != 1 || nearbyPayload.Devices[0].ID != pairedPeer.NodeID || nearbyPayload.Devices[0].Name != "Living Room Mac" {
		t.Fatalf("GET /api/v1/nearby did not reflect rename: %+v", nearbyPayload.Devices)
	}

	// Verify audit log recorded mesh.peer.renamed.
	entries, _ := auditLog.ListRecent(10, 0)
	foundAudit := false
	for _, e := range entries {
		if e.Action == "mesh.peer.renamed" && e.TargetID == pairedPeer.NodeID && e.Detail == "Living Room Mac" {
			foundAudit = true
			break
		}
	}
	if !foundAudit {
		t.Fatalf("expected mesh.peer.renamed audit entry, got %+v", entries)
	}

	// 6. reset: true restores default name and clears custom_name.
	resetRec := doReq(http.MethodPatch, peerPath, adminToken, `{"reset":true}`)
	if resetRec.Code != http.StatusOK {
		t.Fatalf("admin PATCH reset status = %d, want 200 (body=%s)", resetRec.Code, resetRec.Body.String())
	}
	var resetNode mesh.NodeInfo
	if err := json.Unmarshal(resetRec.Body.Bytes(), &resetNode); err != nil {
		t.Fatalf("unmarshal reset response: %v", err)
	}
	if resetNode.Name != "Studio-MacBook" || resetNode.CustomName != "" {
		t.Fatalf("expected reset to restore Studio-MacBook and clear custom_name, got %+v", resetNode)
	}

	// Verify GET /api/v1/nearby also reflects reset name.
	nearbyAfterReset := doReq(http.MethodGet, "/api/v1/nearby", adminToken, "")
	var nearbyResetPayload struct {
		Devices []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"devices"`
	}
	_ = json.Unmarshal(nearbyAfterReset.Body.Bytes(), &nearbyResetPayload)
	if len(nearbyResetPayload.Devices) != 1 || nearbyResetPayload.Devices[0].Name != "Studio-MacBook" {
		t.Fatalf("GET /api/v1/nearby did not reflect reset: %+v", nearbyResetPayload.Devices)
	}

	// 7. Guest Funnel router MUST return 404 for PATCH /api/v1/mesh/peers/{nodeId}.
	guestHandler := httpapi.NewGuestFunnelRouter(httpapi.GuestRouterDeps{
		PQCSigner: selfSigner,
	})
	guestReq := httptest.NewRequest(http.MethodPatch, peerPath, strings.NewReader(`{"name":"Pwned"}`))
	guestReq.Header.Set("Content-Type", "application/json")
	guestReq.Header.Set("Authorization", "Bearer "+adminToken)
	guestRec := httptest.NewRecorder()
	guestHandler.ServeHTTP(guestRec, guestReq)
	if guestRec.Code != http.StatusNotFound {
		t.Fatalf("Guest Funnel PATCH %s status = %d, want 404", peerPath, guestRec.Code)
	}
}
