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

	"go-share/internal/cli"
	"go-share/internal/mesh"
	"go-share/internal/qr"
	"go-share/internal/termui"
	"go-share/internal/tlsutil"
)

func runMesh(args []string, out, errOut io.Writer) error {
	return runMeshIO(args, os.Stdin, out, errOut)
}

func runMeshIO(args []string, in io.Reader, out, errOut io.Writer) error {
	if len(args) == 0 {
		printMeshUsage(errOut)
		return errors.New("expected mesh subcommand: status, peers, pair, rename, unpair, rotate-root, or update")
	}
	switch args[0] {
	case "status":
		return runMeshStatus(args[1:], out, errOut)
	case "peers":
		return runMeshPeers(args[1:], out, errOut)
	case "pair":
		return runMeshPair(args[1:], out, errOut)
	case "rename":
		return runMeshRenameIO(args[1:], in, out, errOut)
	case "unpair":
		return runMeshUnpair(args[1:], out, errOut)
	case "rotate-root":
		return runMeshRotateRoot(args[1:], out, errOut)
	case "update":
		return runMeshUpdate(args[1:], out, errOut)
	case "help", "-h", "--help":
		printMeshUsage(out)
		return nil
	default:
		printMeshUsage(errOut)
		return fmt.Errorf("unknown mesh subcommand %q", args[0])
	}
}

func printMeshUsage(w io.Writer) {
	ui := termui.New(w)
	ui.Header("Mesh & Devices", "Connect and manage your other computers and phones")
	fmt.Fprintln(w)
	fmt.Fprintf(w, "  %s\n", ui.Bold("Commands"))
	ui.KV([]termui.KVRow{
		{Key: "go-share mesh status", Value: "Check connected devices and security status [--verbose] [--json]"},
		{Key: "go-share mesh peers", Value: "List paired and nearby devices [--json]"},
		{Key: "go-share mesh pair start", Value: "Show a 6-digit PIN and QR code to pair a device [--ttl 300] [--no-qr] [--verbose] [--json]"},
		{Key: "go-share mesh pair accept", Value: "Join another device (--peer-url URL --code 123456)"},
		{Key: "go-share mesh rename [id] [name]", Value: "Rename a paired computer interactively or directly [--reset] [--json]"},
		{Key: "go-share mesh unpair <id>", Value: "Remove a paired device"},
		{Key: "go-share mesh rotate-root", Value: "Renew this device's security key with zero downtime [--verbose] [--json]"},
		{Key: "go-share mesh update", Value: "Roll out a verified update across paired devices [--version vX.Y.Z] [--peer NAME] [--dry-run] [--force]"},
	})
	fmt.Fprintln(w)
	ui.Hint("auth flags: [--url URL] [--config PATH] [--token JWT | --email E --password P]")
	ui.Hint("pair start, unpair, rotate-root, and update confirm your password interactively (or via --password-stdin / GOSHARE_PASSWORD).")
}

type meshAdminFlags struct {
	baseURL       string
	configPath    string
	token         string
	email         string
	password      string
	passwordStdin bool
	jsonOut       bool
	verbose       bool
}

func bindMeshAdminFlags(fs *flag.FlagSet, f *meshAdminFlags) {
	fs.StringVar(&f.baseURL, "url", "", "Local Go-Share server URL (auto-detected from config if omitted)")
	fs.StringVar(&f.configPath, "config", "", "Path to go-share.env configuration file")
	fs.StringVar(&f.token, "token", os.Getenv("GOSHARE_TOKEN"), "Bearer JWT access token (or GOSHARE_TOKEN)")
	fs.StringVar(&f.email, "email", os.Getenv("GOSHARE_EMAIL"), "Account email for login if --token is not set")
	fs.StringVar(&f.password, "password", os.Getenv("GOSHARE_PASSWORD"), "Account password for login; also confirms pair start, unpair, rotate-root, and update")
	fs.BoolVar(&f.passwordStdin, "password-stdin", false, "Read account password from stdin instead of command-line flags")
	fs.BoolVar(&f.jsonOut, "json", false, "Emit raw JSON output")
	fs.BoolVar(&f.verbose, "verbose", false, "Show technical PKI, certificate, and fingerprint details")
}

func resolveMeshAdminClient(ctx context.Context, f meshAdminFlags) (*http.Client, string, string, error) {
	baseURL, _ := resolveLocalServerURL(f.baseURL, f.configPath)
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if baseURL == "" {
		return nil, "", "", errors.New("could not determine server URL; pass --url or --config")
	}
	client := newLANHTTPClientForServer(20*time.Second, baseURL)
	token, _, err := resolveCLITokenPairForConfig(ctx, client, baseURL, f.token, f.email, f.password, f.configPath)
	if err != nil {
		return nil, "", "", err
	}
	if client != nil && baseURL != "" && strings.TrimSpace(token) != "" {
		_ = refreshCLIPeerDirectory(ctx, client, baseURL, token)
	}
	return client, baseURL, token, nil
}

// confirmMeshAdminPassword exchanges the account password for a short-lived step-up token, which the
// server requires before it opens pairing, unpairs a node, or rotates the Root CA.
func confirmMeshAdminPassword(ctx context.Context, client *http.Client, baseURL, token, password string) (string, error) {
	return confirmMeshAdminPasswordIO(ctx, client, baseURL, token, password, false, os.Stdin, os.Stderr)
}

func confirmMeshAdminPasswordIO(ctx context.Context, client *http.Client, baseURL, token, password string, passwordStdin bool, in io.Reader, errOut io.Writer) (string, error) {
	if password == "" {
		if passwordStdin {
			pw, err := cli.ReadPassword(in, nil, "")
			if err != nil {
				return "", fmt.Errorf("read password from stdin: %w", err)
			}
			password = pw
		} else if cli.IsTerminal(in) {
			pw, err := cli.ReadPassword(in, errOut, "Confirm account password: ")
			if err != nil {
				return "", fmt.Errorf("read account password: %w", err)
			}
			password = pw
		}
	}
	if password == "" {
		return "", errors.New("this action needs your account password as well: run interactively, pass --password-stdin, or set GOSHARE_PASSWORD")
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

	ui := termui.New(out)
	if f.verbose {
		ui.Header("Mesh & Dual-CA PKI", "")
	} else {
		ui.Header("Connected Devices", "")
	}
	fmt.Fprintln(out)

	rows := []termui.KVRow{
		{Key: "Device", Value: fmt.Sprintf("%s (%s)", peersResp.Self.Name, peersResp.Self.NodeID), Bold: true},
		{Key: "Devices", Value: fmt.Sprintf("%d paired · %d online (%d nearby)", pairedCount, onlineCount, len(peersResp.Peers))},
	}
	if pkiErr == nil {
		roleKey := "Role"
		if f.verbose {
			roleKey = "PKI Role"
		}
		rows = append(rows, termui.KVRow{
			Key:   roleKey,
			Value: fmt.Sprintf("%s (epoch #%d · v%d)", pkiSt.Role, pkiSt.Epoch, pkiSt.HierarchyVersion),
		})
		if pkiSt.CertInfo != nil && pkiSt.CertInfo.CAFingerprintShort != "" {
			fpKey := "Safety code"
			if f.verbose {
				fpKey = "Verify (OS) CA"
			}
			rows = append(rows, termui.KVRow{Key: fpKey, Value: pkiSt.CertInfo.CAFingerprintShort, Bold: true})
		}
		if f.verbose {
			rows = append(rows, termui.KVRow{Key: "Mesh ID", Value: pkiSt.MeshID})
			if pkiSt.CertInfo != nil && pkiSt.CertInfo.SubCANotAfter != nil {
				expStr := pkiSt.CertInfo.SubCANotAfter.UTC().Format(time.RFC3339)
				if pkiSt.NeedsRenewal {
					rows = append(rows, termui.KVRow{Key: "Sub-CA Expires", Value: expStr + " (renewal recommended)", Tone: termui.TokenAmber})
				} else {
					rows = append(rows, termui.KVRow{Key: "Sub-CA Expires", Value: expStr + " (healthy)"})
				}
			}
			if pkiSt.HasStandbyCrossCert && pkiSt.StandbyCrossNotAfter != nil {
				rows = append(rows, termui.KVRow{
					Key:   "Standby CA2",
					Value: fmt.Sprintf("active (CrossCert expires %s)", pkiSt.StandbyCrossNotAfter.UTC().Format(time.RFC3339)),
				})
			} else if pkiSt.StandbyNodeID != "" {
				rows = append(rows, termui.KVRow{Key: "Standby CA2", Value: pkiSt.StandbyNodeID})
			}
			if pkiSt.ClockOffsetSec != 0 {
				rows = append(rows, termui.KVRow{Key: "Clock Offset", Value: fmt.Sprintf("%+ds", pkiSt.ClockOffsetSec), Tone: termui.TokenAmber})
			}
		} else if pkiSt.CertInfo != nil && pkiSt.CertInfo.SubCANotAfter != nil {
			if pkiSt.NeedsRenewal {
				rows = append(rows, termui.KVRow{Key: "Security key", Value: "renewal recommended", Tone: termui.TokenAmber})
			} else {
				rows = append(rows, termui.KVRow{Key: "Security key", Value: "healthy", Tone: termui.TokenSignal})
			}
		}
	} else {
		rows = append(rows, termui.KVRow{Key: "Security", Value: fmt.Sprintf("unavailable (%v)", pkiErr), Tone: termui.TokenAmber})
	}
	ui.KV(rows)
	if !f.verbose && pkiErr == nil {
		fmt.Fprintln(out)
		ui.Hint("run `go-share mesh status --verbose` for technical PKI and certificate details.")
	}

	if pkiErr == nil && pkiSt.ClonedNodeDetected {
		fmt.Fprintln(out)
		alertLines := ui.Box([]string{
			ui.DangerBold("Security warning: another device is using this computer's identity"),
			ui.Muted("WARNING: DUPLICATE NodeID CLONE DETECTED ON LAN — review paired devices and renew your security key."),
		})
		for _, l := range alertLines {
			fmt.Fprintf(out, "  %s\n", l)
		}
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
	ui := termui.New(out)
	if len(peersResp.Peers) == 0 {
		ui.Header("Mesh Peers", "")
		fmt.Fprintf(out, "  %s\n", ui.Muted("No mesh peers discovered or paired yet."))
		ui.Hint("run `go-share mesh pair start` on one device and `go-share mesh pair accept` on another.")
		return nil
	}
	dash := "—"
	if !ui.Caps.Unicode {
		dash = "-"
	}
	tableRows := make([][]termui.Cell, 0, len(peersResp.Peers))
	for _, p := range peersResp.Peers {
		stateCell := termui.Cell{Text: "offline", Tone: termui.TokenZinc}
		if p.Online {
			stateCell = termui.Cell{Text: "online", Tone: termui.TokenSignal, Bold: true}
		}
		pairedCell := termui.Cell{Text: "no", Tone: termui.TokenZinc}
		if p.Paired {
			pairedCell = termui.Cell{Text: "yes"}
		}
		u := dash
		if len(p.URLs) > 0 {
			u = p.URLs[0]
		}
		tableRows = append(tableRows, []termui.Cell{
			{Text: p.NodeID, Tone: termui.TokenZinc},
			{Text: p.Name, Bold: true},
			pairedCell,
			stateCell,
			{Text: u},
		})
	}
	ui.TableStyled([]string{"NODE ID", "NAME", "PAIRED", "STATE", "URL"}, tableRows)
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
		sudo, err := confirmMeshAdminPasswordIO(ctx, client, baseURL, token, f.password, f.passwordStdin, os.Stdin, errOut)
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
		ui := termui.New(out)
		codeDisplay := fmt.Sprintf("%s %s", offer.Code[:min(3, len(offer.Code))], offer.Code[min(3, len(offer.Code)):])
		pinPlate := ui.Box([]string{
			fmt.Sprintf("%s   %s", ui.Muted("PIN"), ui.SignalBold(codeDisplay)),
		})
		expStr := offer.ExpiresAt.UTC().Format(time.RFC3339)

		if !noQR && offer.QRPayload != "" {
			if sym, qErr := qr.Encode(offer.QRPayload, qr.Low); qErr == nil {
				style, _ := resolveQRStyle("", false, out)
				lines, qrW := sym.RenderTerminalLines(qr.TerminalOptions{Style: style, QuietZone: 2})
				infoLines := []string{
					ui.BrandMark() + " " + ui.Bold("Go-Share · Pair Device"),
					ui.Muted("Scan on your other device or enter this 6-digit PIN"),
					ui.Rule(39),
				}
				infoLines = append(infoLines, pinPlate...)
				infoLines = append(infoLines,
					"",
					fmt.Sprintf("%s  %s", ui.Muted("Expires    "), expStr),
					fmt.Sprintf("%s  %s", ui.Muted("URL        "), ui.Bold(termui.Sanitize(offer.URL))),
				)
				if offer.RootCAFingerprintShort != "" {
					fpLabel := "Safety code"
					if f.verbose {
						fpLabel = "Root CA FP "
					}
					infoLines = append(infoLines, fmt.Sprintf("%s  %s", ui.Muted(fpLabel), ui.Bold(termui.Sanitize(offer.RootCAFingerprintShort))))
				}
				if f.verbose && len(offer.FingerprintSHA384) >= 16 {
					infoLines = append(infoLines, fmt.Sprintf("%s  %s…", ui.Muted("ML-DSA-87  "), termui.Sanitize(offer.FingerprintSHA384[:16])))
				}
				allowSideBySide := style == qr.TerminalCompact || style == qr.TerminalInvert
				ui.SideBySideQR(lines, qrW, infoLines, allowSideBySide)
				return nil
			}
		}

		ui.Header("Pair Device", fmt.Sprintf("Expires %s", expStr))
		fmt.Fprintln(out)
		for _, l := range pinPlate {
			fmt.Fprintf(out, "  %s\n", l)
		}
		fmt.Fprintln(out)
		kvRows := []termui.KVRow{
			{Key: "URL", Value: offer.URL, Bold: true},
		}
		if offer.RootCAFingerprintShort != "" {
			fpKey := "Safety code"
			if f.verbose {
				fpKey = "Root CA FP"
			}
			kvRows = append(kvRows, termui.KVRow{Key: fpKey, Value: offer.RootCAFingerprintShort, Bold: true})
		}
		if f.verbose && len(offer.FingerprintSHA384) >= 16 {
			kvRows = append(kvRows, termui.KVRow{Key: "ML-DSA-87", Value: offer.FingerprintSHA384[:16] + "…", Tone: termui.TokenZinc})
		}
		ui.KV(kvRows)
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
		ui := termui.New(out)
		ui.Header("Device Paired", "")
		fmt.Fprintf(out, "  %s Paired with %s\n\n", ui.SignalBold("✓"), ui.Bold(termui.Sanitize(paired.Name)))
		acceptRows := []termui.KVRow{
			{Key: "Device ID", Value: paired.NodeID},
			{Key: "Status", Value: "connected — device security synced automatically", Tone: termui.TokenZinc},
		}
		if f.verbose {
			acceptRows[1] = termui.KVRow{Key: "Sub-CA", Value: "automatic per-node enrollment initiated", Tone: termui.TokenZinc}
		}
		ui.KV(acceptRows)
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
	ui := termui.New(out)
	fmt.Fprintf(out, "  %s Unpaired node %s.\n", ui.SignalBold("✓"), ui.Bold(termui.Sanitize(nodeID)))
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
	ui := termui.New(out)
	if f.verbose {
		ui.Header("Mesh Root CA Rotated", "")
		fmt.Fprintf(out, "  %s Live Mesh Root CA rotation complete\n\n", ui.SignalBold("✓"))
	} else {
		ui.Header("Security Key Renewed", "")
		fmt.Fprintf(out, "  %s Security key renewed\n\n", ui.SignalBold("✓"))
	}
	var rows []termui.KVRow
	if f.verbose {
		rows = append(rows,
			termui.KVRow{Key: "Old SHA-256", Value: res.OldFingerprintSHA256, Tone: termui.TokenZinc},
			termui.KVRow{Key: "New SHA-256", Value: res.NewFingerprintSHA256},
			termui.KVRow{Key: "Verify (OS)", Value: res.NewFingerprintShort, Bold: true},
		)
	} else {
		rows = append(rows, termui.KVRow{Key: "Safety code", Value: res.NewFingerprintShort, Bold: true})
	}
	if res.HasTransitionCross {
		transVal := "Existing phones stay connected automatically (90-day CrossCert)."
		if f.verbose {
			transVal = "90-day CrossCert(CA_next by old_CA) active — zero downtime for existing phones."
		}
		rows = append(rows, termui.KVRow{
			Key:   "Transition",
			Value: transVal,
			Tone:  termui.TokenSignal,
		})
	} else if res.UpgradedFromV1 {
		upVal := "Upgraded to the latest local security certificate format."
		if f.verbose {
			upVal = "Migrated legacy v1 Root CA to v2"
		}
		rows = append(rows, termui.KVRow{
			Key:   "Upgrade",
			Value: upVal,
			Tone:  termui.TokenAmber,
		})
	}
	ui.KV(rows)
	if !res.HasTransitionCross && res.UpgradedFromV1 {
		fmt.Fprintln(out)
		ui.Hint("run `go-share trust-ca` locally and trust /ca.crt once on phones.")
	} else if !f.verbose {
		fmt.Fprintln(out)
		ui.Hint("run with --verbose to see full SHA-256 certificate fingerprints.")
	}
	return nil
}
