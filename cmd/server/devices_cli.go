package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"go-share/internal/cli"
	"go-share/internal/mesh"
	"go-share/internal/presence"
	"go-share/internal/termui"
)

const (
	maxDeviceRenameRunes = 64
	minIDPrefixMatchLen  = 6
)

type deviceTargetKind string

const (
	deviceKindClient deviceTargetKind = "client"
	deviceKindMesh   deviceTargetKind = "mesh"
)

type renameScope string

const (
	renameScopeAll  renameScope = "all"
	renameScopeMesh renameScope = "mesh"
)

type renameTarget struct {
	Kind       deviceTargetKind
	ID         string
	Name       string
	CustomName string
	Model      string
	Platform   string
	Status     string
	Online     bool
	HasCustom  bool
}

type renameResult struct {
	Kind       deviceTargetKind `json:"kind"`
	ID         string           `json:"id"`
	OldName    string           `json:"old_name"`
	NewName    string           `json:"new_name"`
	CustomName string           `json:"custom_name,omitempty"`
	Reset      bool             `json:"reset,omitempty"`
	Device     *presence.Device `json:"device,omitempty"`
	Peer       *mesh.NodeInfo   `json:"peer,omitempty"`
}

func runDevices(args []string, out, errOut io.Writer) error {
	return runDevicesIO(args, os.Stdin, out, errOut)
}

func runDevicesIO(args []string, in io.Reader, out, errOut io.Writer) error {
	if out == nil {
		out = io.Discard
	}
	if errOut == nil {
		errOut = io.Discard
	}
	if in == nil {
		in = strings.NewReader("")
	}
	if len(args) == 0 {
		return runDevicesListIO(nil, in, out, errOut)
	}
	if strings.HasPrefix(args[0], "-") {
		if args[0] == "-h" || args[0] == "--help" {
			printDevicesUsage(out)
			return nil
		}
		return runDevicesListIO(args, in, out, errOut)
	}
	switch args[0] {
	case "list", "ls":
		return runDevicesListIO(args[1:], in, out, errOut)
	case "rename":
		return runDevicesRenameIO(args[1:], in, out, errOut, renameScopeAll)
	case "help", "-h", "--help":
		printDevicesUsage(out)
		return nil
	default:
		printDevicesUsage(errOut)
		return fmt.Errorf("unknown devices subcommand %q (expected list or rename)", args[0])
	}
}

func runMeshRenameIO(args []string, in io.Reader, out, errOut io.Writer) error {
	return runDevicesRenameIO(args, in, out, errOut, renameScopeMesh)
}

func printDevicesUsage(w io.Writer) {
	ui := termui.New(w)
	ui.Header("Devices", "List or rename connected phones, browsers, and paired computers")
	fmt.Fprintln(w)
	fmt.Fprintf(w, "  %s\n", ui.Bold("Commands"))
	ui.KV([]termui.KVRow{
		{Key: "go-share devices [list]", Value: "Show connected phones, browsers, and paired computers [--json]"},
		{Key: "go-share devices rename", Value: "Pick a device interactively and rename it"},
		{Key: "go-share devices rename <id-or-name> <new-name>", Value: "Rename a device directly [--json]"},
		{Key: "go-share devices rename --reset <id-or-name>", Value: "Restore a paired computer to its default advertised name"},
	})
	fmt.Fprintln(w)
	ui.Hint("auth flags: [--url URL] [--config PATH] [--token JWT | --email E --password P] (reuses saved 'go-share login')")
}

func resolveAdminFlagsPasswordStdin(f *meshAdminFlags, in io.Reader) error {
	if !f.passwordStdin {
		return nil
	}
	if strings.TrimSpace(f.token) == "" && strings.TrimSpace(f.email) == "" {
		return errors.New("--email is required when using --password-stdin")
	}
	pw, err := cli.ReadPassword(in, nil, "")
	if err != nil {
		return fmt.Errorf("read password from stdin: %w", err)
	}
	if pw == "" {
		return errors.New("password from stdin must not be empty")
	}
	f.password = pw
	return nil
}

func fetchConnectedDevices(ctx context.Context, client *http.Client, baseURL, token string) ([]presence.Device, error) {
	var resp struct {
		Devices []presence.Device `json:"devices"`
	}
	if err := doMeshAdminJSON(ctx, client, http.MethodGet, baseURL+"/api/v1/devices", token, nil, &resp); err != nil {
		return nil, err
	}
	if resp.Devices == nil {
		resp.Devices = []presence.Device{}
	}
	return resp.Devices, nil
}

func fetchPairedMeshPeers(ctx context.Context, client *http.Client, baseURL, token string) (mesh.NodeInfo, []mesh.NodeInfo, error) {
	var resp struct {
		Self  mesh.NodeInfo   `json:"self"`
		Peers []mesh.NodeInfo `json:"peers"`
	}
	if err := doMeshAdminJSON(ctx, client, http.MethodGet, baseURL+"/api/v1/mesh/peers", token, nil, &resp); err != nil {
		return mesh.NodeInfo{}, nil, err
	}
	paired := make([]mesh.NodeInfo, 0, len(resp.Peers))
	for _, p := range resp.Peers {
		if p.Paired {
			paired = append(paired, p)
		}
	}
	return resp.Self, paired, nil
}

func runDevicesListIO(args []string, in io.Reader, out, errOut io.Writer) error {
	fs := flag.NewFlagSet("devices list", flag.ContinueOnError)
	fs.SetOutput(errOut)
	var f meshAdminFlags
	bindMeshAdminFlags(fs, &f)
	fs.Usage = func() {
		printDevicesUsage(errOut)
	}
	if err := fs.Parse(reorderPositionalAfterFlags(args, fs)); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		if strings.EqualFold(fs.Arg(0), "rename") {
			return errors.New("place subcommand before flags: go-share devices rename [flags]")
		}
		return fmt.Errorf("unexpected arguments for 'go-share devices list': %s", termui.Sanitize(strings.Join(fs.Args(), " ")))
	}
	if err := resolveAdminFlagsPasswordStdin(&f, in); err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	client, baseURL, token, err := resolveMeshAdminClient(ctx, f)
	if err != nil {
		return err
	}

	devices, err := fetchConnectedDevices(ctx, client, baseURL, token)
	if err != nil {
		return fmt.Errorf("fetch connected devices: %w", err)
	}
	selfNode, pairedPeers, meshErr := fetchPairedMeshPeers(ctx, client, baseURL, token)
	if meshErr != nil {
		pairedPeers = []mesh.NodeInfo{}
	}

	if f.jsonOut {
		payload := map[string]any{
			"devices": devices,
			"peers":   pairedPeers,
		}
		if meshErr == nil && selfNode.NodeID != "" {
			payload["self"] = selfNode
		}
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(payload)
	}

	ui := termui.New(out)
	ui.Header("Devices", "Connected phones, browsers, and paired computers")
	fmt.Fprintln(out)

	fmt.Fprintf(out, "  %s\n", ui.Bold("Connected Phones & Browsers"))
	if len(devices) == 0 {
		fmt.Fprintf(out, "  %s\n", ui.Muted("No phones or browsers connected right now."))
	} else {
		rows := make([][]termui.Cell, 0, len(devices))
		for _, d := range devices {
			rows = append(rows, []termui.Cell{
				{Text: termui.Sanitize(d.DeviceName), Bold: true},
				{Text: formatClientPlatformModel(d, ui.Caps.Unicode), Tone: termui.TokenZinc},
				{Text: "Connected", Tone: termui.TokenSignal, Bold: true},
				{Text: termui.Sanitize(d.DeviceID), Tone: termui.TokenZinc},
			})
		}
		ui.TableStyled([]string{"NAME", "PLATFORM", "STATUS", "ID"}, rows)
	}

	fmt.Fprintln(out)
	fmt.Fprintf(out, "  %s\n", ui.Bold("Paired Computers"))
	if meshErr != nil {
		if f.verbose {
			fmt.Fprintf(out, "  %s\n", ui.Muted("Mesh unavailable: "+termui.Sanitize(meshErr.Error())))
		} else {
			fmt.Fprintf(out, "  %s\n", ui.Muted("Paired computer list unavailable."))
		}
	} else if len(pairedPeers) == 0 {
		fmt.Fprintf(out, "  %s\n", ui.Muted("No paired computers yet."))
	} else {
		rows := make([][]termui.Cell, 0, len(pairedPeers))
		for _, p := range pairedPeers {
			name := termui.Sanitize(p.Name)
			if strings.TrimSpace(p.CustomName) != "" {
				name += " (custom)"
			}
			statusCell := termui.Cell{Text: "Offline", Tone: termui.TokenZinc}
			if p.Online {
				statusCell = termui.Cell{Text: "Online", Tone: termui.TokenSignal, Bold: true}
			}
			rows = append(rows, []termui.Cell{
				{Text: name, Bold: true},
				{Text: formatPeerPlatform(p), Tone: termui.TokenZinc},
				statusCell,
				{Text: termui.Sanitize(p.NodeID), Tone: termui.TokenZinc},
			})
		}
		ui.TableStyled([]string{"NAME", "PLATFORM", "STATUS", "ID"}, rows)
	}

	fmt.Fprintln(out)
	ui.Hint("run 'go-share devices rename' to rename any device interactively")
	return nil
}

func runDevicesRenameIO(args []string, in io.Reader, out, errOut io.Writer, scope renameScope) error {
	if out == nil {
		out = io.Discard
	}
	if errOut == nil {
		errOut = io.Discard
	}
	if in == nil {
		in = strings.NewReader("")
	}

	cmdName := "devices rename"
	if scope == renameScopeMesh {
		cmdName = "mesh rename"
	}

	fs := flag.NewFlagSet(cmdName, flag.ContinueOnError)
	fs.SetOutput(errOut)
	var f meshAdminFlags
	var resetName bool
	bindMeshAdminFlags(fs, &f)
	fs.BoolVar(&resetName, "reset", false, "Reset a paired computer back to its default advertised name")
	fs.Usage = func() {
		if scope == renameScopeMesh {
			printMeshUsage(errOut)
		} else {
			printDevicesUsage(errOut)
		}
	}
	if err := fs.Parse(reorderPositionalAfterFlags(args, fs)); err != nil {
		return err
	}

	posArgs := fs.Args()
	if len(posArgs) == 0 {
		if resetName {
			return fmt.Errorf("--reset requires a target device ID or name (usage: go-share %s --reset <id-or-name>)", cmdName)
		}
		if f.jsonOut {
			return fmt.Errorf("--json requires positional arguments (usage: go-share %s <id-or-name> <new-name> --json)", cmdName)
		}
		if f.passwordStdin {
			return fmt.Errorf("--password-stdin requires positional arguments (usage: go-share %s <id-or-name> <new-name> --email <email> --password-stdin)", cmdName)
		}
	} else {
		if resetName && len(posArgs) > 1 {
			return fmt.Errorf("--reset does not accept a new name (usage: go-share %s --reset <id-or-name>)", cmdName)
		}
		if !resetName && len(posArgs) < 2 {
			return fmt.Errorf("usage: go-share %s <id-or-name> <new-name> (or run with no arguments for interactive mode)", cmdName)
		}
	}

	if err := resolveAdminFlagsPasswordStdin(&f, in); err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	client, baseURL, token, err := resolveMeshAdminClient(ctx, f)
	if err != nil {
		return err
	}

	targets, err := fetchRenameTargets(ctx, client, baseURL, token, scope)
	if err != nil {
		return err
	}

	if len(posArgs) == 0 {
		return runInteractiveRename(client, baseURL, token, targets, scope, in, out)
	}

	query := strings.TrimSpace(posArgs[0])
	target, err := resolveRenameTarget(targets, query, scope)
	if err != nil {
		return err
	}

	if resetName && target.Kind != deviceKindMesh {
		return errors.New("--reset is only supported for paired computers; pass a new name for phones and browsers")
	}

	var cleanNewName string
	if !resetName {
		rawNew := strings.Join(posArgs[1:], " ")
		cleanNewName, err = validateDeviceRename(rawNew)
		if err != nil {
			return err
		}
	}

	res, err := applyDeviceRename(ctx, client, baseURL, token, target, cleanNewName, resetName)
	if err != nil {
		return err
	}

	if f.jsonOut {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(res)
	}

	ui := termui.New(out)
	printRenameConfirmation(ui, out, res)
	return nil
}

func fetchRenameTargets(ctx context.Context, client *http.Client, baseURL, token string, scope renameScope) ([]renameTarget, error) {
	var targets []renameTarget
	if scope == renameScopeAll {
		devices, err := fetchConnectedDevices(ctx, client, baseURL, token)
		if err != nil {
			return nil, fmt.Errorf("fetch connected devices: %w", err)
		}
		for _, d := range devices {
			targets = append(targets, renameTarget{
				Kind:     deviceKindClient,
				ID:       d.DeviceID,
				Name:     d.DeviceName,
				Model:    d.DeviceModel,
				Platform: d.Platform,
				Status:   "Connected",
				Online:   true,
			})
		}
		_, peers, meshErr := fetchPairedMeshPeers(ctx, client, baseURL, token)
		if meshErr == nil {
			targets = append(targets, peerTargetsFromNodes(peers)...)
		}
		return targets, nil
	}

	_, peers, err := fetchPairedMeshPeers(ctx, client, baseURL, token)
	if err != nil {
		return nil, fmt.Errorf("fetch paired computers: %w", err)
	}
	return peerTargetsFromNodes(peers), nil
}

func peerTargetsFromNodes(peers []mesh.NodeInfo) []renameTarget {
	out := make([]renameTarget, 0, len(peers))
	for _, p := range peers {
		status := "Offline"
		if p.Online {
			status = "Online"
		}
		out = append(out, renameTarget{
			Kind:       deviceKindMesh,
			ID:         p.NodeID,
			Name:       p.Name,
			CustomName: p.CustomName,
			Platform:   formatPeerPlatform(p),
			Status:     status,
			Online:     p.Online,
			HasCustom:  strings.TrimSpace(p.CustomName) != "",
		})
	}
	return out
}

func runInteractiveRename(
	client *http.Client,
	baseURL, token string,
	targets []renameTarget,
	scope renameScope,
	in io.Reader,
	out io.Writer,
) error {
	ui := termui.New(out)
	if len(targets) == 0 {
		if scope == renameScopeMesh {
			ui.Header("Rename Paired Computer", "")
			fmt.Fprintf(out, "  %s\n", ui.Muted("No paired computers found."))
			ui.Hint("run 'go-share mesh pair start' on one computer and 'go-share mesh pair accept' on another")
		} else {
			ui.Header("Rename Device", "")
			fmt.Fprintf(out, "  %s\n", ui.Muted("No connected phones, browsers, or paired computers found."))
			ui.Hint("open Go-Share on your phone or run 'go-share mesh pair start' to pair a computer")
		}
		return nil
	}

	if scope == renameScopeMesh {
		ui.Header("Rename Paired Computer", "Choose a paired computer to set a nickname or reset to default")
	} else {
		ui.Header("Rename Device", "Choose a connected phone, browser, or paired computer to rename")
	}
	fmt.Fprintln(out)

	sep := " · "
	dash := "—"
	if !ui.Caps.Unicode {
		sep = " - "
		dash = "-"
	}
	reader := bufio.NewReader(in)

	for {
		for i, t := range targets {
			safeName := termui.Sanitize(t.Name)
			kindLabel := targetDisplayKind(t)
			statusStyled := ui.Muted(t.Status)
			if t.Online {
				statusStyled = ui.Signal(t.Status)
			}
			customSuffix := ""
			if t.Kind == deviceKindMesh && t.HasCustom {
				customSuffix = ui.Muted(" (custom)")
			}
			fmt.Fprintf(out, "  %s %s%s%s%s%s%s\n",
				ui.Muted(fmt.Sprintf("[%d]", i+1)),
				ui.Bold(safeName),
				ui.Muted(sep),
				ui.Muted(kindLabel),
				ui.Muted(sep),
				statusStyled,
				customSuffix,
			)
		}

		// Selection prompt loop.
		var chosenIdx int
		for {
			fmt.Fprintf(out, "\n  Choose a device to rename [1-%d] (q to quit): ", len(targets))
			line, eof, err := readInteractiveLine(reader)
			if err != nil {
				return err
			}
			if eof {
				fmt.Fprintln(out)
				return nil
			}
			choice := strings.TrimSpace(line)
			if choice == "" ||
				strings.EqualFold(choice, "q") ||
				strings.EqualFold(choice, "quit") ||
				strings.EqualFold(choice, "exit") {
				return nil
			}
			n, convErr := strconv.Atoi(choice)
			if convErr != nil || n < 1 || n > len(targets) {
				fmt.Fprintf(out, "  %s Invalid selection %q %s enter a number between 1 and %d, or q to quit.\n",
					ui.WarnBold("!"), termui.Sanitize(choice), dash, len(targets))
				continue
			}
			chosenIdx = n - 1
			break
		}

		target := &targets[chosenIdx]
		safeCurrent := termui.Sanitize(target.Name)

		// New name prompt loop.
		for {
			if target.Kind == deviceKindMesh && target.HasCustom {
				fmt.Fprintf(out, "  New name for %q (1-64 chars, \"reset\" for default, Enter to cancel): ", safeCurrent)
			} else {
				fmt.Fprintf(out, "  New name for %q (1-64 chars, Enter to cancel): ", safeCurrent)
			}
			line, eof, err := readInteractiveLine(reader)
			if err != nil {
				return err
			}
			if eof {
				fmt.Fprintln(out)
				return nil
			}
			trimmed := strings.TrimSpace(line)
			if trimmed == "" {
				fmt.Fprintln(out)
				break
			}

			isReset := target.Kind == deviceKindMesh && strings.EqualFold(trimmed, "reset")
			var cleanNew string
			if !isReset {
				var vErr error
				cleanNew, vErr = validateDeviceRename(trimmed)
				if vErr != nil {
					fmt.Fprintf(out, "  %s %s\n", ui.WarnBold("!"), termui.Sanitize(vErr.Error()))
					continue
				}
			}

			reqCtx, reqCancel := context.WithTimeout(context.Background(), 15*time.Second)
			res, patchErr := applyDeviceRename(reqCtx, client, baseURL, token, *target, cleanNew, isReset)
			reqCancel()
			if patchErr != nil {
				ui.ErrorBox(patchErr, "")
				fmt.Fprintln(out)
				break
			}

			// Update in-memory list item immediately before looping back to picker.
			target.Name = res.NewName
			target.CustomName = res.CustomName
			if target.Kind == deviceKindMesh {
				target.HasCustom = !isReset && strings.TrimSpace(res.CustomName) != ""
			}

			printRenameConfirmation(ui, out, res)
			fmt.Fprintln(out)
			break
		}
	}
}

func applyDeviceRename(
	ctx context.Context,
	client *http.Client,
	baseURL, token string,
	target renameTarget,
	newName string,
	reset bool,
) (renameResult, error) {
	switch target.Kind {
	case deviceKindClient:
		endpoint := baseURL + "/api/v1/devices/" + url.PathEscape(target.ID)
		payload := struct {
			DeviceName string `json:"device_name"`
		}{DeviceName: newName}
		var updated presence.Device
		if err := doMeshAdminJSON(ctx, client, http.MethodPatch, endpoint, token, payload, &updated); err != nil {
			return renameResult{}, fmt.Errorf("rename device: %w", err)
		}
		finalName := strings.TrimSpace(updated.DeviceName)
		if finalName == "" {
			finalName = newName
		}
		return renameResult{
			Kind:    deviceKindClient,
			ID:      target.ID,
			OldName: target.Name,
			NewName: finalName,
			Device:  &updated,
		}, nil

	case deviceKindMesh:
		endpoint := baseURL + "/api/v1/mesh/peers/" + url.PathEscape(target.ID)
		payload := struct {
			Name  string `json:"name"`
			Reset bool   `json:"reset,omitempty"`
		}{
			Name:  newName,
			Reset: reset,
		}
		var updated mesh.NodeInfo
		if err := doMeshAdminJSON(ctx, client, http.MethodPatch, endpoint, token, payload, &updated); err != nil {
			if reset {
				return renameResult{}, fmt.Errorf("reset paired computer name: %w", err)
			}
			return renameResult{}, fmt.Errorf("rename paired computer: %w", err)
		}
		finalName := strings.TrimSpace(updated.Name)
		if finalName == "" {
			finalName = newName
		}
		customName := strings.TrimSpace(updated.CustomName)
		if !reset && customName == "" {
			customName = finalName
		}
		if reset {
			customName = ""
		}
		return renameResult{
			Kind:       deviceKindMesh,
			ID:         target.ID,
			OldName:    target.Name,
			NewName:    finalName,
			CustomName: customName,
			Reset:      reset,
			Peer:       &updated,
		}, nil

	default:
		return renameResult{}, fmt.Errorf("unsupported device kind %q", target.Kind)
	}
}

func resolveRenameTarget(targets []renameTarget, query string, scope renameScope) (renameTarget, error) {
	q := strings.TrimSpace(query)
	if q == "" {
		return renameTarget{}, errors.New("device ID or name must not be empty")
	}

	// 1. Exact ID match (case-insensitive).
	var exactID []renameTarget
	for _, t := range targets {
		if strings.EqualFold(strings.TrimSpace(t.ID), q) {
			exactID = append(exactID, t)
		}
	}
	if len(exactID) == 1 {
		return exactID[0], nil
	}
	if len(exactID) > 1 {
		return renameTarget{}, formatAmbiguousTargetError(q, exactID)
	}

	// 2. Unique ID prefix match (>= 6 characters).
	if len(q) >= minIDPrefixMatchLen {
		ql := strings.ToLower(q)
		var prefixMatches []renameTarget
		for _, t := range targets {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(t.ID)), ql) {
				prefixMatches = append(prefixMatches, t)
			}
		}
		if len(prefixMatches) == 1 {
			return prefixMatches[0], nil
		}
		if len(prefixMatches) > 1 {
			return renameTarget{}, formatAmbiguousTargetError(q, prefixMatches)
		}
	}

	// 3. Case-insensitive exact current name match.
	var nameMatches []renameTarget
	for _, t := range targets {
		if strings.EqualFold(strings.TrimSpace(t.Name), q) ||
			strings.EqualFold(strings.TrimSpace(termui.Sanitize(t.Name)), q) {
			nameMatches = append(nameMatches, t)
		}
	}
	if len(nameMatches) == 1 {
		return nameMatches[0], nil
	}
	if len(nameMatches) > 1 {
		return renameTarget{}, formatAmbiguousTargetError(q, nameMatches)
	}

	if scope == renameScopeMesh {
		return renameTarget{}, fmt.Errorf("no paired computer matching %q found (run 'go-share mesh peers' to list paired computers)", termui.Sanitize(q))
	}
	return renameTarget{}, fmt.Errorf("no device matching %q found (run 'go-share devices' to list connected devices and paired computers)", termui.Sanitize(q))
}

func formatAmbiguousTargetError(query string, matches []renameTarget) error {
	parts := make([]string, 0, len(matches))
	for _, m := range matches {
		parts = append(parts, fmt.Sprintf("%s [%s] (%s)", termui.Sanitize(m.Name), targetDisplayKind(m), termui.Sanitize(m.ID)))
	}
	return fmt.Errorf("ambiguous device %q matches %d devices: %s — specify a unique device ID", termui.Sanitize(query), len(matches), strings.Join(parts, ", "))
}

func validateDeviceRename(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("device name must be 1-%d characters", maxDeviceRenameRunes)
	}
	sanitized := strings.TrimSpace(termui.Sanitize(trimmed))
	if sanitized == "" {
		return "", fmt.Errorf("device name must contain 1-%d printable characters", maxDeviceRenameRunes)
	}
	n := utf8.RuneCountInString(sanitized)
	if n < 1 || n > maxDeviceRenameRunes {
		return "", fmt.Errorf("device name must be 1-%d characters (got %d)", maxDeviceRenameRunes, n)
	}
	return sanitized, nil
}

func readInteractiveLine(r *bufio.Reader) (line string, eof bool, err error) {
	s, err := r.ReadString('\n')
	if err != nil {
		if errors.Is(err, io.EOF) {
			if len(s) == 0 {
				return "", true, nil
			}
			return strings.TrimRight(s, "\r\n"), false, nil
		}
		return "", false, err
	}
	return strings.TrimRight(s, "\r\n"), false, nil
}

func printRenameConfirmation(ui *termui.Renderer, out io.Writer, res renameResult) {
	check := "✓"
	if !ui.Caps.Unicode {
		check = "OK"
	}
	oldSafe := termui.Sanitize(res.OldName)
	newSafe := termui.Sanitize(res.NewName)
	if res.Reset {
		fmt.Fprintf(out, "  %s Reset %q to default name %q\n", ui.SignalBold(check), oldSafe, newSafe)
		return
	}
	fmt.Fprintf(out, "  %s Renamed %q -> %q\n", ui.SignalBold(check), oldSafe, newSafe)
}

func targetDisplayKind(t renameTarget) string {
	if t.Kind == deviceKindMesh {
		return "Computer"
	}
	switch strings.ToLower(strings.TrimSpace(t.Platform)) {
	case "ios", "android":
		return "Phone"
	default:
		return "Browser"
	}
}

func formatClientPlatformModel(dev presence.Device, useUnicode bool) string {
	sep := " · "
	if !useUnicode {
		sep = " - "
	}
	plat := formatPlatformName(dev.Platform)
	model := strings.TrimSpace(termui.Sanitize(dev.DeviceModel))
	if model != "" && plat != "" && !strings.EqualFold(model, plat) {
		return plat + sep + model
	}
	if model != "" {
		return model
	}
	if plat != "" {
		return plat
	}
	return "-"
}

func formatPeerPlatform(p mesh.NodeInfo) string {
	osName := formatPlatformName(p.OS)
	arch := strings.TrimSpace(termui.Sanitize(p.Arch))
	if osName != "" && arch != "" {
		return osName + "/" + arch
	}
	if osName != "" {
		return osName
	}
	if arch != "" {
		return arch
	}
	return "-"
}

func formatPlatformName(raw string) string {
	s := strings.TrimSpace(termui.Sanitize(raw))
	switch strings.ToLower(s) {
	case "", "unknown":
		return ""
	case "ios":
		return "iOS"
	case "android":
		return "Android"
	case "macos", "darwin":
		return "macOS"
	case "windows":
		return "Windows"
	case "linux":
		return "Linux"
	case "chromeos", "chrome os":
		return "ChromeOS"
	default:
		return s
	}
}
