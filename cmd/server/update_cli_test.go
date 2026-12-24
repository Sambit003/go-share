package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"go-share/internal/termui"
)

func buildTestReleaseArchive(t *testing.T, tag, goos, goarch string, binContent []byte) (assetName string, archiveBytes []byte) {
	t.Helper()
	assetName = expectedReleaseAssetName(tag, goos, goarch)
	var buf bytes.Buffer
	if goos == "windows" {
		zw := zip.NewWriter(&buf)
		w, err := zw.Create(fmt.Sprintf("go-share_%s_windows_%s/go-share.exe", tag, goarch))
		if err != nil {
			t.Fatalf("zip create: %v", err)
		}
		_, _ = w.Write(binContent)
		_ = zw.Close()
	} else {
		gw := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gw)
		entryName := fmt.Sprintf("go-share_%s_%s_%s/go-share", tag, goos, goarch)
		_ = tw.WriteHeader(&tar.Header{
			Name:     entryName,
			Mode:     0o755,
			Size:     int64(len(binContent)),
			Typeflag: tar.TypeReg,
		})
		_, _ = tw.Write(binContent)
		_ = tw.Close()
		_ = gw.Close()
	}
	return assetName, buf.Bytes()
}

func TestSelfUpdaterVerifiesSHA384AndReplacesBinary(t *testing.T) {
	newBin := []byte("#!/bin/sh\necho go-share v0.3.0\n")
	assetName, archiveBytes := buildTestReleaseArchive(t, "v0.3.0", runtime.GOOS, runtime.GOARCH, newBin)
	sum := sha512.Sum384(archiveBytes)
	sumsTxt := fmt.Sprintf("%s  %s\n", hex.EncodeToString(sum[:]), assetName)

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/Sambit003/go-share/releases/latest":
			_ = json.NewEncoder(w).Encode(githubRelease{
				TagName: "v0.3.0",
				Assets: []githubAsset{
					{Name: assetName, BrowserDownloadURL: srv.URL + "/dl/" + assetName},
					{Name: "SHA384SUMS.txt", BrowserDownloadURL: srv.URL + "/dl/SHA384SUMS.txt"},
				},
			})
		case "/dl/" + assetName:
			_, _ = w.Write(archiveBytes)
		case "/dl/SHA384SUMS.txt":
			_, _ = w.Write([]byte(sumsTxt))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	exePath := filepath.Join(t.TempDir(), "go-share-test-bin")
	if runtime.GOOS == "windows" {
		exePath += ".exe"
	}
	if err := os.WriteFile(exePath, []byte("old-binary-v0.2.3"), 0o755); err != nil {
		t.Fatalf("seed exe: %v", err)
	}

	// 1. --check does not modify binary
	var checkOut bytes.Buffer
	err := performSelfUpdate(t.Context(), updateOptions{
		repo:           defaultUpdateRepo,
		apiBaseURL:     srv.URL,
		checkOnly:      true,
		goos:           runtime.GOOS,
		goarch:         runtime.GOARCH,
		currentVersion: "v0.2.3",
		exePath:        exePath,
		httpClient:     srv.Client(),
	}, &checkOut)
	if err != nil || !strings.Contains(checkOut.String(), "Update available") {
		t.Fatalf("checkOnly failed: err=%v out=%q", err, checkOut.String())
	}
	stillOld, _ := os.ReadFile(exePath)
	if string(stillOld) != "old-binary-v0.2.3" {
		t.Fatal("expected --check not to modify binary")
	}

	// 2. Full verified update replaces binary atomically
	var updOut bytes.Buffer
	err = performSelfUpdate(t.Context(), updateOptions{
		repo:           defaultUpdateRepo,
		apiBaseURL:     srv.URL,
		goos:           runtime.GOOS,
		goarch:         runtime.GOARCH,
		currentVersion: "v0.2.3",
		exePath:        exePath,
		httpClient:     srv.Client(),
	}, &updOut)
	if err != nil {
		t.Fatalf("performSelfUpdate failed: %v\nout=%s", err, updOut.String())
	}
	gotBin, err := os.ReadFile(exePath)
	if err != nil || !bytes.Equal(gotBin, newBin) {
		t.Fatalf("updated binary mismatch: got=%q err=%v", gotBin, err)
	}
}

func TestSelfUpdaterRejectsTamperedArchive(t *testing.T) {
	assetName, archiveBytes := buildTestReleaseArchive(t, "v0.3.0", runtime.GOOS, runtime.GOARCH, []byte("tampered"))
	// Wrong SHA-384 digest in SHA384SUMS.txt
	wrongSums := strings.Repeat("a", 96) + "  " + assetName + "\n"

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/Sambit003/go-share/releases/latest":
			_ = json.NewEncoder(w).Encode(githubRelease{
				TagName: "v0.3.0",
				Assets: []githubAsset{
					{Name: assetName, BrowserDownloadURL: srv.URL + "/dl/" + assetName},
					{Name: "SHA384SUMS.txt", BrowserDownloadURL: srv.URL + "/dl/SHA384SUMS.txt"},
				},
			})
		case "/dl/" + assetName:
			_, _ = w.Write(archiveBytes)
		case "/dl/SHA384SUMS.txt":
			_, _ = w.Write([]byte(wrongSums))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	exePath := filepath.Join(t.TempDir(), "go-share-orig")
	_ = os.WriteFile(exePath, []byte("intact-original"), 0o755)

	var out bytes.Buffer
	err := performSelfUpdate(t.Context(), updateOptions{
		repo:           defaultUpdateRepo,
		apiBaseURL:     srv.URL,
		goos:           runtime.GOOS,
		goarch:         runtime.GOARCH,
		currentVersion: "v0.2.3",
		exePath:        exePath,
		httpClient:     srv.Client(),
	}, &out)
	if err == nil || !strings.Contains(err.Error(), "SHA-384 checksum mismatch") {
		t.Fatalf("expected SHA-384 checksum mismatch error, got: %v", err)
	}
	got, _ := os.ReadFile(exePath)
	if string(got) != "intact-original" {
		t.Fatalf("CRITICAL: original binary was modified despite checksum failure!")
	}
}

func TestValidateUpdateURLBlocksInsecureRemoteHTTP(t *testing.T) {
	for _, allowed := range []string{
		"https://api.github.com/repos/Sambit003/go-share/releases/latest",
		"https://github.com/Sambit003/go-share/releases/download/v0.2.4/SHA384SUMS.txt",
		"http://127.0.0.1:54321/releases",
		"http://localhost:8080/test.zip",
	} {
		if err := validateUpdateURL(allowed); err != nil {
			t.Fatalf("expected %q allowed, got %v", allowed, err)
		}
	}
	for _, blocked := range []string{
		"http://evil.example.com/go-share.zip",
		"http://192.168.0.50:8080/go-share.zip",
		"ftp://github.com/release.zip",
		"file:///tmp/go-share.zip",
	} {
		if err := validateUpdateURL(blocked); err == nil {
			t.Fatalf("expected %q blocked as insecure updater URL", blocked)
		}
	}
}

func TestUpdateDownloadProgressBarTTYAndNonTTY(t *testing.T) {
	payload := bytes.Repeat([]byte("go-share-release-chunk-"), 1024)
	wantSum := sha512.Sum384(payload)
	wantHex := hex.EncodeToString(wantSum[:])

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			w.Header().Set("Content-Length", fmt.Sprintf("%d", len(payload)))
			_, _ = w.Write(payload)
		case "/fail":
			w.WriteHeader(http.StatusInternalServerError)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// 1. Simulated TTY renders Signal progress bar and finishes cleanly.
	var ttyBuf, dst bytes.Buffer
	ttyUI := termui.NewWithCaps(&ttyBuf, termui.Caps{
		IsTTY:   true,
		Unicode: true,
		Profile: termui.Profile256,
		Width:   100,
	})
	gotHex, err := downloadToFileSHA384WithProgress(t.Context(), srv.Client(), srv.URL+"/ok", &dst, maxUpdateBinarySize, int64(len(payload)), ttyUI, "go-share_v0.4.0.tar.gz")
	if err != nil {
		t.Fatalf("downloadToFileSHA384WithProgress TTY failed: %v", err)
	}
	if gotHex != wantHex {
		t.Fatalf("SHA-384 mismatch: got %s want %s", gotHex, wantHex)
	}
	if !strings.Contains(ttyBuf.String(), "\x1b[38;5;36m") || !strings.Contains(ttyBuf.String(), "Downloaded") {
		t.Fatalf("expected Signal progress bar and summary on TTY, got:\n%q", ttyBuf.String())
	}

	// 2. Non-TTY emits zero ANSI escapes and zero carriage returns.
	var plainBuf, dstPlain bytes.Buffer
	plainUI := termui.NewPlain(&plainBuf)
	gotHex, err = downloadToFileSHA384WithProgress(t.Context(), srv.Client(), srv.URL+"/ok", &dstPlain, maxUpdateBinarySize, int64(len(payload)), plainUI, "go-share_v0.4.0.tar.gz")
	if err != nil || gotHex != wantHex {
		t.Fatalf("downloadToFileSHA384WithProgress plain failed: err=%v hex=%s", err, gotHex)
	}
	if strings.Contains(plainBuf.String(), "\x1b[") || strings.Contains(plainBuf.String(), "\r") {
		t.Fatalf("non-TTY download emitted ANSI or carriage return:\n%q", plainBuf.String())
	}

	// 3. Error path returns HTTP error cleanly.
	var errDst bytes.Buffer
	if _, err := downloadToFileSHA384WithProgress(t.Context(), srv.Client(), srv.URL+"/fail", &errDst, maxUpdateBinarySize, 1024, ttyUI, "bad.tar.gz"); err == nil {
		t.Fatal("expected error on HTTP 500")
	}
}

