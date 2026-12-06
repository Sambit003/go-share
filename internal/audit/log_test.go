package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go-share/internal/crypto"
)

func TestAuditLogChainSignatureAndTamperDetection(t *testing.T) {
	signer, err := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("GenerateMLDSASigner: %v", err)
	}
	logPath := filepath.Join(t.TempDir(), "audit", "audit.jsonl")

	l, err := Open(logPath, signer, "node-win-01")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	for _, ev := range []RecordInput{
		{ActorID: "u-1", Action: "auth.login", RemoteIP: "192.168.0.10"},
		{ActorID: "u-1", Action: "mesh.pair", TargetID: "node-linux-02", RemoteIP: "192.168.0.10"},
		{ActorID: "u-1", Action: "file.upload", TargetID: "f-123", RemoteIP: "192.168.0.10"},
	} {
		if _, err := l.Record(ev); err != nil {
			t.Fatalf("Record %s: %v", ev.Action, err)
		}
	}
	_ = l.Close()

	// Reopen and append a 4th entry across restart -> chain continues seamlessly!
	l2, err := Open(logPath, signer, "node-win-01")
	if err != nil {
		t.Fatalf("Reopen: %v", err)
	}
	if _, err := l2.Record(RecordInput{ActorID: "u-1", Action: "file.download", TargetID: "f-123", RemoteIP: "192.168.0.129"}); err != nil {
		t.Fatalf("Record 4: %v", err)
	}
	recent, total := l2.ListRecent(2, 0)
	if total != 4 || len(recent) != 2 || recent[0].Seq != 4 || recent[1].Seq != 3 {
		t.Fatalf("unexpected ListRecent: total=%d recent=%+v", total, recent)
	}
	_ = l2.Close()

	resolveKey := func(string) ([]byte, error) { return signer.PublicKeyBytes(), nil }

	// 1. Clean log verifies OK
	rep, err := VerifyFile(logPath, resolveKey)
	if err != nil || rep.VerifiedCount != 4 || rep.FirstSeq != 1 || rep.LastSeq != 4 {
		t.Fatalf("expected valid 4-entry audit log, got rep=%+v err=%v", rep, err)
	}

	rawBytes, _ := os.ReadFile(logPath)
	lines := strings.Split(strings.TrimSpace(string(rawBytes)), "\n")

	// 2. Modified field in line 2 MUST fail verification
	tamperedEdit := filepath.Join(t.TempDir(), "edited.jsonl")
	editedLines := append([]string(nil), lines...)
	editedLines[1] = strings.Replace(editedLines[1], "node-linux-02", "node-evil-99", 1)
	_ = os.WriteFile(tamperedEdit, []byte(strings.Join(editedLines, "\n")+"\n"), 0o600)
	if _, err := VerifyFile(tamperedEdit, resolveKey); err == nil {
		t.Fatal("expected VerifyFile to reject modified entry")
	}

	// 3. Deleted middle line (line 2 removed) MUST fail verification
	tamperedDelete := filepath.Join(t.TempDir(), "deleted.jsonl")
	deletedLines := []string{lines[0], lines[2], lines[3]}
	_ = os.WriteFile(tamperedDelete, []byte(strings.Join(deletedLines, "\n")+"\n"), 0o600)
	if _, err := VerifyFile(tamperedDelete, resolveKey); err == nil {
		t.Fatal("expected VerifyFile to reject deleted entry")
	}

	// 4. Wrong ML-DSA-87 public key MUST fail verification
	otherSigner, _ := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)
	if _, err := VerifyFile(logPath, func(string) ([]byte, error) { return otherSigner.PublicKeyBytes(), nil }); err == nil {
		t.Fatal("expected VerifyFile to fail with wrong ML-DSA-87 public key")
	}
}
