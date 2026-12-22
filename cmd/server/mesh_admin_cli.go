package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"go-share/internal/mesh"
	"go-share/internal/qr"
	"go-share/internal/tlsutil"
)

func runMesh(args []string, out, errOut io.Writer) error {
	if len(args) == 0 {
		printMeshUsage(errOut)
		return errors.New("expected mesh subcommand: status, peers, pair, unpair, or rotate-root")
	}
	switch args[0] {
	case "status":
		return runMeshStatus(args[1:], out, errOut)
	case "peers":
		return runMeshPeers(args[1:], out, errOut)
	case "pair":
		return runMeshPair(args[1:], out, errOut)
	case "unpair":
		return runMeshUnpair(args[1:], out, errOut)
	case "rotate-root":
		return runMeshRotateRoot(args[1:], out, errOut)
	case "help", "-h", "--help":
		printMeshUsage(out)
		return nil
	default:
		printMeshUsage(errOut)
		return fmt.Errorf("unknown mesh subcommand %q", args[0])
	}
}

func printMeshUsage(w io.Writer) {
	fmt.Fprint(w, `Usage:
  go-share mesh status       [--url URL] [--config PATH] [--json] [--token JWT | --email E --password P]
  go-share mesh peers        [--url URL] [--config PATH] [--json] [--token JWT | --email E --password P]
  go-share mesh pair start   [--ttl 300] [--no-qr] [--url URL] [--token JWT | --email E --password P]
  go-share mesh pair accept  --peer-url URL --code 123456 [--root-ca-fp HEX] [--pqc-fp HEX] [--url URL] [--token JWT]
  go-share mesh unpair       <node-id> [--url URL] [--token JWT | --email E --password P]
  go-share mesh rotate-root  [--url URL] [--token JWT | --email E --password P]

pair start, unpair, and rotate-root always confirm your account password, even with --token:
pass --password or set GOSHARE_PASSWORD.
`)
}

type meshAdminFlags struct {
	baseURL    string
	configPath string
	token      string
	email      string
	password   string
	jsonOut    bool
}

func bindMeshAdminFlags(fs *flag.FlagSet, f *meshAdminFlags) {
	fs.StringVar(&f.baseURL, "url", "", "Local Go-Share server URL (auto-detected from config if omitted)")
	fs.StringVar(&f.configPath, "config", "", "Path to go-share.env configuration file")
	fs.StringVar(&f.token, "token", os.Getenv("GOSHARE_TOKEN"), "Bearer JWT access token (or GOSHARE_TOKEN)")
	fs.StringVar(&f.email, "email", os.Getenv("GOSHARE_EMAIL"), "Account email for login if --token is not set")
	fs.StringVar(&f.password, "password", os.Getenv("GOSHARE_PASSWORD"), "Account password for login; also confirms pair start, unpair, and rotate-root")
	fs.BoolVar(&f.jsonOut, "json", false, "Emit raw JSON output")
}

func resolveMeshAdminClient(ctx context.Context, f meshAdminFlags) (*http.Client, string, string, error) {
	baseURL, _ := resolveLocalServerURL(f.baseURL, f.configPath)
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if baseURL == "" {
		return nil, "", "", errors.New("could not determine server URL; pass --url or --config")
	}
	client := newLANHTTPClient(20 * time.Second)
	token, err := resolveAuthToken(ctx, client, baseURL, meshCLIOptions{
		token:    f.token,
		email:    f.email,
		password: f.password,
	})
	if err != nil {
		return nil, "", "", err
	}
	return client, baseURL, token, nil
}

// confirmMeshAdminPassword exchanges the account password for a short-lived step-up token, which the
// server requires before it opens pairing, unpairs a node, or rotates the Root CA.
func confirmMeshAdminPassword(ctx context.Context, client *http.Client, baseURL, token, password string) (string, error) {
	if password == "" {
		return "", errors.New("this action needs your account password as well: pass --password or set GOSHARE_PASSWORD")
	}
	var res struct {
		SudoToken string `json:"sudo_token"`
	}
	if err := doMeshAdminJSON(ctx, client, http.MethodPost, baseURL+"/api/v1/auth/verify-password", token, map[string]string{"password": password}, &res); err != nil {
		return "", fmt.Errorf("confirm password: %w", err)
	}
	return res.SudoToken, nil
}

func doMeshAdminJSON(ctx context.Context, client *http.Client, method, targetURL, token string, body any, dst any) error {
	return doMeshAdminSudoJSON(ctx, client, method, targetURL, token, "", body, dst)
}

func doMeshAdminSudoJSON(ctx context.Context, client *http.Client, method, targetURL, token, sudoToken string, body any, dst any) error {
	var bodyReader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, targetURL, bodyReader)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if sudoToken != "" {
		req.Header.Set("X-GoShare-Sudo", sudoToken)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNoContent {
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var apiErr struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(raw, &apiErr)
		if apiErr.Error != "" {
			return fmt.Errorf("HTTP %d: %s", resp.StatusCode, apiErr.Error)
		}
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if dst != nil && len(raw) > 0 {
		return json.Unmarshal(raw, dst)
	}
	return nil
}

func runMeshStatus(args []string, out, errOut io.Writer) error {
	fs := flag.NewFlagSet("mesh status", flag.ContinueOnError)
	fs.SetOutput(errOut)
	var f meshAdminFlags
	bindMeshAdminFlags(fs, &f)
	if err := fs.Parse(reorderPositionalAfterFlags(args, fs)); err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	client, baseURL, token, err := resolveMeshAdminClient(ctx, f)
	if err != nil {
		return err
	}

	var pkiSt mesh.PKIStatus
	pkiErr := doMeshAdminJSON(ctx, client, http.MethodGet, baseURL+"/api/v1/mesh/pki/status", token, nil, &pkiSt)

	var peersResp struct {
		Self  mesh.NodeInfo   `json:"self"`
		Peers []mesh.NodeInfo `json:"peers"`
	}
	if err := doMeshAdminJSON(ctx, client, http.MethodGet, baseURL+"/api/v1/mesh/peers", token, nil, &peersResp); err != nil {
		return fmt.Errorf("fetch mesh peers: %w", err)
	}

	if f.jsonOut {
		payload := map[string]any{
			"self":  peersResp.Self,
			"peers": peersResp.Peers,
		}
		if pkiErr == nil {
			payload["pki"] = pkiSt
		}
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(payload)
	}

	pairedCount := 0
	onlineCount := 0
	for _, p := range peersResp.Peers {
		if p.Paired {
			pairedCount++
		}
		if p.Online {
			onlineCount++
		}
	}

	fmt.Fprintf(out, "Go-Share Mesh & Dual-CA PKI Status\n")
	fmt.Fprintf(out, "  Node:             %s (%s)\n", peersResp.Self.Name, peersResp.Self.NodeID)
	fmt.Fprintf(out, "  Peers:            %d paired · %d online (%d discovered)\n", pairedCount, onlineCount, len(peersResp.Peers))
	if pkiErr == nil {
		fmt.Fprintf(out, "  PKI Role:         %s (epoch #%d · v%d)\n", pkiSt.Role, pkiSt.Epoch, pkiSt.HierarchyVersion)
		fmt.Fprintf(out, "  Mesh ID:          %s\n", pkiSt.MeshID)
		if pkiSt.CertInfo != nil && pkiSt.CertInfo.CAFingerprintShort != "" {
			fmt.Fprintf(out, "  Verify (OS) CA:   %s\n", pkiSt.CertInfo.CAFingerprintShort)
		}
		if pkiSt.CertInfo != nil && pkiSt.CertInfo.SubCANotAfter != nil {
			fmt.Fprintf(out, "  Sub-CA Expires:   %s (needs_renewal=%t)\n", pkiSt.CertInfo.SubCANotAfter.UTC().Format(time.RFC3339), pkiSt.NeedsRenewal)
		}
		if pkiSt.HasStandbyCrossCert && pkiSt.StandbyCrossNotAfter != nil {
			fmt.Fprintf(out, "  Standby CA2:      active (CrossCert expires %s)\n", pkiSt.StandbyCrossNotAfter.UTC().Format(time.RFC3339))
		} else if pkiSt.StandbyNodeID != "" {
			fmt.Fprintf(out, "  Standby CA2:      %s\n", pkiSt.StandbyNodeID)
		}
		if pkiSt.ClockOffsetSec != 0 {
			fmt.Fprintf(out, "  Clock Offset:     %+ds\n", pkiSt.ClockOffsetSec)
		}
		if pkiSt.ClonedNodeDetected {
			fmt.Fprintf(out, "  SECURITY ALERT:   DUPLICATE NodeID CLONE DETECTED ON LAN!\n")
		}
	} else {
		fmt.Fprintf(out, "  PKI Status:       unavailable (%v)\n", pkiErr)
	}
	return nil
}

func runMeshPeers(args []string, out, errOut io.Writer) error {
	fs := flag.NewFlagSet("mesh peers", flag.ContinueOnError)
	fs.SetOutput(errOut)
	var f meshAdminFlags
	bindMeshAdminFlags(fs, &f)
	if err := fs.Parse(reorderPositionalAfterFlags(args, fs)); err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	client, baseURL, token, err := resolveMeshAdminClient(ctx, f)
	if err != nil {
		return err
	}
	var peersResp struct {
		Self  mesh.NodeInfo   `json:"self"`
		Peers []mesh.NodeInfo `json:"peers"`
	}
	if err := doMeshAdminJSON(ctx, client, http.MethodGet, baseURL+"/api/v1/mesh/peers", token, nil, &peersResp); err != nil {
		return err
	}
	if f.jsonOut {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(peersResp)
	}
	if len(peersResp.Peers) == 0 {
		fmt.Fprintln(out, "No mesh peers discovered or paired yet.")
		return nil
	}
	fmt.Fprintf(out, "%-18s %-20s %-8s %-8s %s\n", "NODE ID", "NAME", "PAIRED", "STATE", "URL")
	for _, p := range peersResp.Peers {
		state := "offline"
		if p.Online {
			state = "online"
		}
		paired := "no"
		if p.Paired {
			paired = "yes"
		}
		u := "—"
		if len(p.URLs) > 0 {
			u = p.URLs[0]
		}
		fmt.Fprintf(out, "%-18s %-20s %-8s %-8s %s\n", p.NodeID, p.Name, paired, state, u)
	}
	return nil
}

func runMeshPair(args []string, out, errOut io.Writer) error {
	if len(args) == 0 {
		printMeshUsage(errOut)
		return errors.New("expected `start` or `accept` after `go-share mesh pair`")
	}
	switch args[0] {
	case "start":
		fs := flag.NewFlagSet("mesh pair start", flag.ContinueOnError)
		fs.SetOutput(errOut)
		var f meshAdminFlags
		var ttl int64
		var noQR bool
		bindMeshAdminFlags(fs, &f)
		fs.Int64Var(&ttl, "ttl", 300, "Pairing window lifetime in seconds (max 900)")
		fs.BoolVar(&noQR, "no-qr", false, "Suppress terminal pairing QR code")
		if err := fs.Parse(reorderPositionalAfterFlags(args[1:], fs)); err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		client, baseURL, token, err := resolveMeshAdminClient(ctx, f)
		if err != nil {
			return err
		}
		sudo, err := confirmMeshAdminPassword(ctx, client, baseURL, token, f.password)
		if err != nil {
			return err
		}
		var offer mesh.PairingOffer
		if err := doMeshAdminSudoJSON(ctx, client, http.MethodPost, baseURL+"/api/v1/mesh/pair/start", token, sudo, map[string]any{"ttl_seconds": ttl}, &offer); err != nil {
			return err
		}
		if f.jsonOut {
			enc := json.NewEncoder(out)
			enc.SetIndent("", "  ")
			return enc.Encode(offer)
		}
		fmt.Fprintf(out, "Go-Share Pairing Offer (expires %s)\n", offer.ExpiresAt.UTC().Format(time.RFC3339))
		fmt.Fprintf(out, "  Code:        %s %s\n", offer.Code[:min(3, len(offer.Code))], offer.Code[min(3, len(offer.Code)):])
		fmt.Fprintf(out, "  URL:         %s\n", offer.URL)
		if offer.RootCAFingerprintShort != "" {
			fmt.Fprintf(out, "  Root CA FP:  %s\n", offer.RootCAFingerprintShort)
		}
		if len(offer.FingerprintSHA384) >= 16 {
			fmt.Fprintf(out, "  ML-DSA-87:   %s…\n", offer.FingerprintSHA384[:16])
		}
		if !noQR && offer.QRPayload != "" {
			if sym, qErr := qr.Encode(offer.QRPayload, qr.Low); qErr == nil {
				style, _ := resolveQRStyle("", false, out)
				lines, _ := sym.RenderTerminalLines(qr.TerminalOptions{Style: style, QuietZone: 2})
				fmt.Fprintln(out)
				for _, l := range lines {
					fmt.Fprintf(out, "  %s\n", l)
				}
				fmt.Fprintln(out)
			}
		}
		return nil

	case "accept":
		fs := flag.NewFlagSet("mesh pair accept", flag.ContinueOnError)
		fs.SetOutput(errOut)
		var f meshAdminFlags
		var peerURL, code, pqcFP, rootCAFP string
		bindMeshAdminFlags(fs, &f)
		fs.StringVar(&peerURL, "peer-url", "", "Target peer LAN URL (e.g. https://192.168.0.129:8443)")
		fs.StringVar(&code, "code", "", "6-digit pairing code shown on the target peer")
		fs.StringVar(&pqcFP, "pqc-fp", "", "Optional target peer ML-DSA-87 SHA-384 fingerprint (or >=16-hex prefix)")
		fs.StringVar(&rootCAFP, "root-ca-fp", "", "Optional target peer Root CA SHA-256 fingerprint (or >=16-hex prefix, recommended on shared Wi-Fi)")
		if err := fs.Parse(reorderPositionalAfterFlags(args[1:], fs)); err != nil {
			return err
		}
		if strings.TrimSpace(peerURL) == "" || len(strings.TrimSpace(code)) != 6 {
			return errors.New("usage: go-share mesh pair accept --peer-url <URL> --code <6-digits> [--root-ca-fp HEX] [--pqc-fp HEX]")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		defer cancel()
		client, baseURL, token, err := resolveMeshAdminClient(ctx, f)
		if err != nil {
			return err
		}
		var paired mesh.NodeInfo
		in := mesh.AcceptPairingInput{
			PeerURL:             strings.TrimSpace(peerURL),
			Code:                strings.TrimSpace(code),
			ExpectedFingerprint: strings.TrimSpace(pqcFP),
			ExpectedRootCAFP:    strings.TrimSpace(rootCAFP),
		}
		if err := doMeshAdminJSON(ctx, client, http.MethodPost, baseURL+"/api/v1/mesh/pair/accept", token, in, &paired); err != nil {
			return err
		}
		if f.jsonOut {
			enc := json.NewEncoder(out)
			enc.SetIndent("", "  ")
			return enc.Encode(paired)
		}
		fmt.Fprintf(out, "Paired with %s (%s) — automatic per-node Sub-CA enrollment initiated.\n", paired.Name, paired.NodeID)
		return nil
	default:
		printMeshUsage(errOut)
		return fmt.Errorf("unknown mesh pair action %q (expected `start` or `accept`)", args[0])
	}
}

func runMeshUnpair(args []string, out, errOut io.Writer) error {
	fs := flag.NewFlagSet("mesh unpair", flag.ContinueOnError)
	fs.SetOutput(errOut)
	var f meshAdminFlags
	bindMeshAdminFlags(fs, &f)
	if err := fs.Parse(reorderPositionalAfterFlags(args, fs)); err != nil {
		return err
	}
	if fs.NArg() < 1 || strings.TrimSpace(fs.Arg(0)) == "" {
		return errors.New("usage: go-share mesh unpair <node-id>")
	}
	nodeID := strings.TrimSpace(fs.Arg(0))
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	client, baseURL, token, err := resolveMeshAdminClient(ctx, f)
	if err != nil {
		return err
	}
	sudo, err := confirmMeshAdminPassword(ctx, client, baseURL, token, f.password)
	if err != nil {
		return err
	}
	target := baseURL + "/api/v1/mesh/peers/" + url.PathEscape(nodeID)
	if err := doMeshAdminSudoJSON(ctx, client, http.MethodDelete, target, token, sudo, nil, nil); err != nil {
		return err
	}
	fmt.Fprintf(out, "Unpaired node %s.\n", nodeID)
	return nil
}

func runMeshRotateRoot(args []string, out, errOut io.Writer) error {
	fs := flag.NewFlagSet("mesh rotate-root", flag.ContinueOnError)
	fs.SetOutput(errOut)
	var f meshAdminFlags
	bindMeshAdminFlags(fs, &f)
	if err := fs.Parse(reorderPositionalAfterFlags(args, fs)); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	client, baseURL, token, err := resolveMeshAdminClient(ctx, f)
	if err != nil {
		return err
	}
	sudo, err := confirmMeshAdminPassword(ctx, client, baseURL, token, f.password)
	if err != nil {
		return err
	}
	var res tlsutil.RotateRootResult
	if err := doMeshAdminSudoJSON(ctx, client, http.MethodPost, baseURL+"/api/v1/mesh/pki/rotate-root", token, sudo, nil, &res); err != nil {
		return err
	}
	if f.jsonOut {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(res)
	}
	fmt.Fprintf(out, "Live Mesh Root CA Rotation Complete\n")
	fmt.Fprintf(out, "  Old SHA-256:  %s\n", res.OldFingerprintSHA256)
	fmt.Fprintf(out, "  New SHA-256:  %s\n", res.NewFingerprintSHA256)
	fmt.Fprintf(out, "  Verify (OS):  %s\n", res.NewFingerprintShort)
	if res.HasTransitionCross {
		fmt.Fprintln(out, "  Transition:   90-day CrossCert(CA_next by old_CA) active — zero downtime for existing phones.")
	} else if res.UpgradedFromV1 {
		fmt.Fprintln(out, "  Upgrade:      Migrated legacy v1 Root CA to v2 — run `go-share trust-ca` locally and trust /ca.crt once on phones.")
	}
	return nil
}
