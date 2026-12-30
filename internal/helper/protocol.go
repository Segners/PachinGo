package helper

import (
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"strings"
)

const (
	// BinaryPath is the canonical root-owned location of pachingo-helper on remote Linux hosts.
	BinaryPath = "/usr/local/sbin/pachingo-helper"

	// JSONPrefix marks the single structured JSON result line emitted at the end of a helper run.
	JSONPrefix = "PACHINGO_HELPER_JSON:"

	// ErrPrefix marks a structured rejection message emitted when an invalid command is intercepted.
	ErrPrefix = "PACHINGO_HELPER_ERR:"

	// DelayedRebootArg is an internal-only argument used to detach the 1-second reboot trigger.
	DelayedRebootArg = "--internal-delayed-reboot"
)

// Supported fixed verbs (closed whitelist).
const (
	VerbPing            = "ping"
	VerbCheck           = "check"
	VerbUpgrade         = "upgrade"
	VerbUpgradeSecurity = "upgrade-security"
	VerbReboot          = "reboot"
	VerbInventory       = "inventory"
)

var defaultSafeScanRoots = []string{"/var/www", "/opt", "/srv", "/app", "/home"}

var forbiddenRootPrefixes = []string{
	"/etc",
	"/proc",
	"/sys",
	"/dev",
	"/boot",
	"/root",
	"/run",
	"/var/run",
	"/var/log",
	"/var/lib/docker/overlay2",
}

// UpdateItem mirrors patch.Update without pulling external dependencies into pachingo-helper.
type UpdateItem struct {
	Package      string `json:"package"`
	CurrentVer   string `json:"current_version"`
	AvailableVer string `json:"available_version"`
	Severity     string `json:"severity"`
}

// TechItem mirrors inventory.Tech without pulling external dependencies into pachingo-helper.
type TechItem struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Source  string `json:"source"`
	Path    string `json:"path,omitempty"`
}

// Response is the structured payload emitted by pachingo-helper on stdout.
type Response struct {
	OK              bool         `json:"ok"`
	Verb            string       `json:"verb"`
	Version         string       `json:"version,omitempty"`
	OS              string       `json:"os,omitempty"`
	PM              string       `json:"pm,omitempty"`
	Updates         []UpdateItem `json:"updates,omitempty"`
	RebootRequired  bool         `json:"reboot_required"`
	RebootScheduled bool         `json:"reboot_scheduled,omitempty"`
	Techs           []TechItem   `json:"techs,omitempty"`
	Error           string       `json:"error,omitempty"`
}

// Invocation represents a strictly validated pachingo-helper request.
type Invocation struct {
	Verb           string
	PackageManager string
	Roots          []string
}

func isAllowedChar(r rune) bool {
	return (r >= 'a' && r <= 'z') ||
		(r >= 'A' && r <= 'Z') ||
		(r >= '0' && r <= '9') ||
		r == '.' || r == '_' || r == '-' || r == '/' || r == ',' || r == '=' || r == ' ' || r == ':'
}

func validateSafeASCII(s string) error {
	if len(s) > 512 {
		return errors.New("command exceeds maximum length (512 bytes)")
	}
	for _, r := range s {
		if !isAllowedChar(r) {
			return fmt.Errorf("forbidden character %q in command", r)
		}
	}
	return nil
}

// ValidateSafeRoot checks that a scan root is a clean, non-sensitive POSIX absolute path.
func ValidateSafeRoot(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("empty root path")
	}
	if !strings.HasPrefix(trimmed, "/") {
		return "", fmt.Errorf("root %q must start with '/'", trimmed)
	}
	for _, r := range trimmed {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-' || r == '/') {
			return "", fmt.Errorf("root %q contains invalid character %q", trimmed, r)
		}
	}
	for _, seg := range strings.Split(trimmed, "/") {
		if seg == ".." || seg == ".ssh" {
			return "", fmt.Errorf("root %q contains forbidden segment %q", trimmed, seg)
		}
	}
	cleaned := path.Clean(trimmed)
	if cleaned == "/" {
		return "", errors.New("scanning '/' is not permitted")
	}
	for _, bad := range forbiddenRootPrefixes {
		if cleaned == bad || strings.HasPrefix(cleaned, bad+"/") {
			return "", fmt.Errorf("root %q is in a restricted system directory", cleaned)
		}
	}
	return cleaned, nil
}

// SanitizeClientRoots converts client config scan_roots (which may contain $HOME or ~)
// into clean absolute paths accepted by pachingo-helper.
func SanitizeClientRoots(roots []string) []string {
	var clean []string
	seen := map[string]struct{}{}
	add := func(candidate string) {
		c, err := ValidateSafeRoot(candidate)
		if err != nil {
			return
		}
		if _, ok := seen[c]; !ok {
			seen[c] = struct{}{}
			clean = append(clean, c)
		}
	}
	for _, r := range roots {
		r = strings.TrimSpace(r)
		switch {
		case r == "$HOME" || r == "~":
			add("/home")
		case strings.HasPrefix(r, "$HOME/"):
			add("/home")
		case strings.HasPrefix(r, "~/"):
			add("/home")
		default:
			add(r)
		}
	}
	if len(clean) == 0 {
		return append([]string(nil), defaultSafeScanRoots...)
	}
	return clean
}

// ParseInvocation strictly validates CLI arguments or OpenSSH ForceCommand's SSH_ORIGINAL_COMMAND.
// Any shell metacharacter, unknown flag, or extra positional token is rejected.
func ParseInvocation(args []string, sshOrigCmd string) (Invocation, error) {
	var tokens []string
	if len(args) > 0 {
		for _, a := range args {
			if err := validateSafeASCII(a); err != nil {
				return Invocation{}, err
			}
			if strings.Contains(a, " ") {
				return Invocation{}, errors.New("whitespace inside single argument is not allowed")
			}
			tokens = append(tokens, a)
		}
	} else {
		trimmed := strings.TrimSpace(sshOrigCmd)
		if trimmed == "" {
			return Invocation{}, errors.New("missing command verb (allowed: ping, check, upgrade, upgrade-security, inventory, reboot)")
		}
		if err := validateSafeASCII(trimmed); err != nil {
			return Invocation{}, err
		}
		tokens = strings.Fields(trimmed)
	}

	// Strip optional leading sudo [-n] and pachingo-helper path when passed via SSH_ORIGINAL_COMMAND.
	if len(tokens) > 0 && (tokens[0] == "sudo" || tokens[0] == "/usr/bin/sudo" || tokens[0] == "/bin/sudo") {
		tokens = tokens[1:]
		if len(tokens) > 0 && tokens[0] == "-n" {
			tokens = tokens[1:]
		}
	}
	if len(tokens) > 0 && (tokens[0] == "pachingo-helper" || tokens[0] == BinaryPath || path.Base(tokens[0]) == "pachingo-helper") {
		tokens = tokens[1:]
	}

	if len(tokens) == 0 {
		return Invocation{}, errors.New("missing command verb")
	}

	verb := tokens[0]
	rest := tokens[1:]
	inv := Invocation{Verb: verb}

	switch verb {
	case VerbPing, VerbReboot:
		if len(rest) != 0 {
			return Invocation{}, fmt.Errorf("verb %q accepts no arguments", verb)
		}
	case VerbCheck, VerbUpgrade, VerbUpgradeSecurity:
		for _, arg := range rest {
			if strings.HasPrefix(arg, "--pm=") {
				pm := strings.ToLower(strings.TrimPrefix(arg, "--pm="))
				switch pm {
				case "apt", "dnf", "yum", "apk":
					inv.PackageManager = pm
				default:
					return Invocation{}, fmt.Errorf("invalid --pm value %q", pm)
				}
			} else {
				return Invocation{}, fmt.Errorf("unexpected argument %q for %s", arg, verb)
			}
		}
	case VerbInventory:
		for _, arg := range rest {
			if strings.HasPrefix(arg, "--roots=") {
				rawList := strings.TrimPrefix(arg, "--roots=")
				if rawList == "" {
					return Invocation{}, errors.New("empty --roots value")
				}
				var parsedRoots []string
				for _, part := range strings.Split(rawList, ",") {
					cleaned, err := ValidateSafeRoot(part)
					if err != nil {
						return Invocation{}, err
					}
					parsedRoots = append(parsedRoots, cleaned)
				}
				inv.Roots = parsedRoots
			} else {
				return Invocation{}, fmt.Errorf("unexpected argument %q for inventory", arg)
			}
		}
		if len(inv.Roots) == 0 {
			inv.Roots = append([]string(nil), defaultSafeScanRoots...)
		}
	default:
		return Invocation{}, fmt.Errorf("disallowed command %q (only ping, check, upgrade, upgrade-security, inventory, reboot allowed)", verb)
	}

	return inv, nil
}

// BuildRemoteCommand constructs the exact shell-free SSH command string sent by PachinGo client.
func BuildRemoteCommand(useSudo bool, inv Invocation) string {
	var parts []string
	if useSudo {
		parts = append(parts, "sudo", "-n")
	}
	parts = append(parts, BinaryPath, inv.Verb)
	if inv.PackageManager != "" && (inv.Verb == VerbCheck || inv.Verb == VerbUpgrade || inv.Verb == VerbUpgradeSecurity) {
		parts = append(parts, "--pm="+strings.ToLower(strings.TrimSpace(inv.PackageManager)))
	}
	if inv.Verb == VerbInventory && len(inv.Roots) > 0 {
		cleanRoots := SanitizeClientRoots(inv.Roots)
		if len(cleanRoots) > 0 {
			parts = append(parts, "--roots="+strings.Join(cleanRoots, ","))
		}
	}
	return strings.Join(parts, " ")
}

// ExtractResponse parses the trailing PACHINGO_HELPER_JSON payload from remote command output.
func ExtractResponse(output string) (*Response, error) {
	lines := strings.Split(strings.ReplaceAll(output, "\r\n", "\n"), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if strings.HasPrefix(line, JSONPrefix) {
			raw := strings.TrimPrefix(line, JSONPrefix)
			var resp Response
			if err := json.Unmarshal([]byte(raw), &resp); err != nil {
				return nil, fmt.Errorf("invalid helper JSON response: %w", err)
			}
			if !resp.OK && resp.Error != "" {
				return &resp, errors.New(resp.Error)
			}
			return &resp, nil
		}
		if strings.HasPrefix(line, ErrPrefix) {
			return nil, errors.New(strings.TrimSpace(strings.TrimPrefix(line, ErrPrefix)))
		}
	}
	trimmed := strings.TrimSpace(output)
	if trimmed == "" {
		return nil, errors.New("empty response from pachingo-helper (vérifiez que /usr/local/sbin/pachingo-helper est installé et autorisé dans sudoers)")
	}
	if len(trimmed) > 600 {
		trimmed = trimmed[:600] + "…"
	}
	return nil, fmt.Errorf("réponse pachingo-helper invalide : %s", trimmed)
}

// IsHelperInterceptOutput detects whether a standard SSH command was intercepted by a ForceCommand pachingo-helper setup.
func IsHelperInterceptOutput(output string) bool {
	return strings.Contains(output, ErrPrefix) || strings.Contains(output, JSONPrefix)
}
