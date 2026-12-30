package executor

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"

	"github.com/Segners/PachinGo/internal/config"
	"github.com/Segners/PachinGo/internal/helper"
	"github.com/Segners/PachinGo/internal/patch"
	"github.com/Segners/PachinGo/internal/sshx"
	"golang.org/x/crypto/ssh"
)

// LogFunc receives live console lines for a target.
type LogFunc func(target, line string)

// SSHTarget implements Target over SSH.
type SSHTarget struct {
	cfg    *config.Config
	target config.Target
}

// NewSSHTarget wraps a config target.
func NewSSHTarget(cfg *config.Config, t config.Target) *SSHTarget {
	return &SSHTarget{cfg: cfg, target: t}
}

// Name returns the target name.
func (t *SSHTarget) Name() string {
	return t.target.Name
}

// ConfigTarget returns the underlying config.
func (t *SSHTarget) ConfigTarget() config.Target {
	return t.target
}

func attachFilteredLogger(client *sshx.Client, targetName string, log LogFunc) {
	if log == nil {
		return
	}
	client.SetLineLogger(func(line string) {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, helper.JSONPrefix) {
			return
		}
		log(targetName, line)
	})
}

func convertHelperUpdates(items []helper.UpdateItem) []Update {
	if len(items) == 0 {
		return nil
	}
	out := make([]Update, len(items))
	for i, it := range items {
		out[i] = Update{
			Package:      it.Package,
			CurrentVer:   it.CurrentVer,
			AvailableVer: it.AvailableVer,
			Severity:     it.Severity,
		}
	}
	return out
}

func execViaHelper(ctx context.Context, cfg *config.Config, t config.Target, client *sshx.Client, verb string, hr *HostResult) error {
	useSudo := !strings.EqualFold(cfg.EffectiveUser(t), "root")
	cmd := helper.BuildRemoteCommand(useSudo, helper.Invocation{
		Verb:           verb,
		PackageManager: t.PackageManager,
	})
	out, runErr := client.Run(ctx, cmd)

	if verb == helper.VerbReboot {
		if resp, pErr := helper.ExtractResponse(out); pErr == nil && resp.OK {
			hr.RebootRequired = false
			return nil
		}
		var exitMissing *ssh.ExitMissingError
		if errors.As(runErr, &exitMissing) || errors.Is(runErr, io.EOF) {
			hr.RebootRequired = false
			return nil
		}
	}

	resp, parseErr := helper.ExtractResponse(out)
	if resp != nil && resp.OS != "" {
		hr.OS = resp.OS
	}
	if parseErr != nil {
		return parseErr
	}
	if runErr != nil && !resp.OK {
		return runErr
	}
	hr.Updates = convertHelperUpdates(resp.Updates)
	hr.RebootRequired = resp.RebootRequired
	return nil
}

func (t *SSHTarget) withManager(ctx context.Context, log LogFunc, fn func(*sshx.Client, *patch.Manager) error) error {
	if log != nil {
		log(t.target.Name, "→ connexion SSH…")
	}
	client, err := sshx.Dial(ctx, t.cfg, t.target)
	if err != nil {
		return err
	}
	defer func() { _ = client.Close() }()
	attachFilteredLogger(client, t.target.Name, log)
	mgr, err := patch.New(ctx, client)
	if err != nil {
		return err
	}
	return fn(client, mgr)
}

// CheckUpdates lists pending updates.
func (t *SSHTarget) CheckUpdates(ctx context.Context) ([]Update, error) {
	if t.cfg.EffectiveMode(t.target) == config.ModeHelper {
		client, err := sshx.Dial(ctx, t.cfg, t.target)
		if err != nil {
			return nil, err
		}
		defer func() { _ = client.Close() }()
		var hr HostResult
		if err := execViaHelper(ctx, t.cfg, t.target, client, helper.VerbCheck, &hr); err != nil {
			return nil, err
		}
		return hr.Updates, nil
	}
	var updates []Update
	err := t.withManager(ctx, nil, func(_ *sshx.Client, mgr *patch.Manager) error {
		var err error
		updates, err = mgr.CheckUpdates(ctx)
		return err
	})
	return updates, err
}

// ApplyUpdates applies package upgrades.
func (t *SSHTarget) ApplyUpdates(ctx context.Context) error {
	if t.cfg.EffectiveMode(t.target) == config.ModeHelper {
		client, err := sshx.Dial(ctx, t.cfg, t.target)
		if err != nil {
			return err
		}
		defer func() { _ = client.Close() }()
		var hr HostResult
		return execViaHelper(ctx, t.cfg, t.target, client, helper.VerbUpgrade, &hr)
	}
	return t.withManager(ctx, nil, func(_ *sshx.Client, mgr *patch.Manager) error {
		return mgr.ApplyUpdates(ctx)
	})
}

// IsRebootRequired checks reboot flag.
func (t *SSHTarget) IsRebootRequired(ctx context.Context) (bool, error) {
	if t.cfg.EffectiveMode(t.target) == config.ModeHelper {
		client, err := sshx.Dial(ctx, t.cfg, t.target)
		if err != nil {
			return false, err
		}
		defer func() { _ = client.Close() }()
		var hr HostResult
		if err := execViaHelper(ctx, t.cfg, t.target, client, helper.VerbCheck, &hr); err != nil {
			return false, err
		}
		return hr.RebootRequired, nil
	}
	var needed bool
	err := t.withManager(ctx, nil, func(_ *sshx.Client, mgr *patch.Manager) error {
		var err error
		needed, err = mgr.IsRebootRequired(ctx)
		return err
	})
	return needed, err
}

// HostResult is the outcome for one target in a pool run.
type HostResult struct {
	Name           string   `json:"name"`
	Kind           string   `json:"kind"`
	Host           string   `json:"host"`
	OS             string   `json:"os,omitempty"`
	Updates        []Update `json:"updates,omitempty"`
	RebootRequired bool     `json:"reboot_required"`
	Error          string   `json:"error,omitempty"`
}

func emit(log LogFunc, target, line string) {
	if log != nil {
		log(target, line)
	}
}

func poolSize(n int) int {
	if n <= 0 {
		return 1
	}
	return n
}

// runPool ouvre une session SSH par cible et exécute action en parallèle.
func runPool(
	ctx context.Context,
	cfg *config.Config,
	names []string,
	log LogFunc,
	helperVerb string,
	action func(context.Context, *patch.Manager, *HostResult) error,
) ([]HostResult, error) {
	targets, err := cfg.SelectTargets(names)
	if err != nil {
		return nil, err
	}
	results := make([]HostResult, len(targets))
	sem := make(chan struct{}, poolSize(cfg.Concurrency))
	var wg sync.WaitGroup

	for i, t := range targets {
		wg.Add(1)
		go func(i int, t config.Target) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			hr := HostResult{
				Name: t.Name,
				Kind: string(t.Kind),
				Host: t.Host,
			}
			emit(log, t.Name, "→ connexion SSH…")
			client, err := sshx.Dial(ctx, cfg, t)
			if err != nil {
				hr.Error = err.Error()
				emit(log, t.Name, "✗ "+err.Error())
				results[i] = hr
				return
			}
			defer func() { _ = client.Close() }()
			attachFilteredLogger(client, t.Name, log)

			if cfg.EffectiveMode(t) == config.ModeHelper {
				if err := execViaHelper(ctx, cfg, t, client, helperVerb, &hr); err != nil {
					hr.Error = err.Error()
					emit(log, t.Name, "✗ "+err.Error())
				}
				results[i] = hr
				return
			}

			mgr, err := patch.New(ctx, client)
			if err != nil {
				// Automatic ForceCommand detection fallback: if OpenSSH routed our shell probe
				// into a restricted pachingo-helper key, transparently execute via pachingo-helper.
				if helper.IsHelperInterceptOutput(err.Error()) {
					emit(log, t.Name, "→ clé SSH ForceCommand détectée, bascule sur pachingo-helper…")
					if hErr := execViaHelper(ctx, cfg, t, client, helperVerb, &hr); hErr != nil {
						hr.Error = hErr.Error()
						emit(log, t.Name, "✗ "+hErr.Error())
					}
					results[i] = hr
					return
				}
				hr.Error = err.Error()
				emit(log, t.Name, "✗ "+err.Error())
				results[i] = hr
				return
			}
			hr.OS = mgr.OSPrettyName(ctx)
			if err := action(ctx, mgr, &hr); err != nil && hr.Error == "" {
				hr.Error = err.Error()
			}
			results[i] = hr
		}(i, t)
	}
	wg.Wait()
	return results, nil
}

// CheckAll vérifie les mises à jour des cibles demandées.
// Une liste de noms vide couvre toutes les cibles activées.
func CheckAll(ctx context.Context, cfg *config.Config, names []string, log LogFunc) ([]HostResult, error) {
	return runPool(ctx, cfg, names, log, helper.VerbCheck, func(ctx context.Context, mgr *patch.Manager, hr *HostResult) error {
		emit(log, hr.Name, "→ check updates ("+mgr.PackageManager()+")…")
		updates, err := mgr.CheckUpdates(ctx)
		if err != nil {
			emit(log, hr.Name, "✗ "+err.Error())
			return err
		}
		hr.Updates = updates
		reboot, _ := mgr.IsRebootRequired(ctx)
		hr.RebootRequired = reboot
		emit(log, hr.Name, fmt.Sprintf("✓ %d update(s), reboot=%v", len(updates), reboot))
		return nil
	})
}

// ApplyAll applique les upgrades sur les cibles demandées.
// La confirmation est exigée par l'appelant. Liste vide = toutes les cibles activées.
func ApplyAll(ctx context.Context, cfg *config.Config, names []string, log LogFunc) ([]HostResult, error) {
	return runPool(ctx, cfg, names, log, helper.VerbUpgrade, func(ctx context.Context, mgr *patch.Manager, hr *HostResult) error {
		emit(log, hr.Name, "→ upgrade ("+mgr.PackageManager()+")…")
		if err := mgr.ApplyUpdates(ctx); err != nil {
			emit(log, hr.Name, "✗ "+err.Error())
			return err
		}
		reboot, err := mgr.IsRebootRequired(ctx)
		if err != nil {
			hr.Error = fmt.Sprintf("upgrade ok but reboot check failed: %v", err)
			emit(log, hr.Name, "⚠ "+hr.Error)
			return nil
		}
		hr.RebootRequired = reboot
		emit(log, hr.Name, fmt.Sprintf("✓ upgrade ok, reboot=%v", reboot))
		return nil
	})
}

// ApplySecurityAll applies only security updates on the selected targets.
func ApplySecurityAll(ctx context.Context, cfg *config.Config, names []string, log LogFunc) ([]HostResult, error) {
	return runPool(ctx, cfg, names, log, helper.VerbUpgradeSecurity, func(ctx context.Context, mgr *patch.Manager, hr *HostResult) error {
		emit(log, hr.Name, "→ security upgrade ("+mgr.PackageManager()+")…")
		if err := mgr.ApplySecurityUpdates(ctx); err != nil {
			emit(log, hr.Name, "✗ "+err.Error())
			return err
		}
		reboot, err := mgr.IsRebootRequired(ctx)
		if err != nil {
			hr.Error = fmt.Sprintf("security upgrade ok but reboot check failed: %v", err)
			emit(log, hr.Name, "⚠ "+hr.Error)
			return nil
		}
		hr.RebootRequired = reboot
		emit(log, hr.Name, fmt.Sprintf("✓ security upgrade ok, reboot=%v", reboot))
		return nil
	})
}

// RebootAll triggers a graceful reboot on the selected targets.
func RebootAll(ctx context.Context, cfg *config.Config, names []string, log LogFunc) ([]HostResult, error) {
	return runPool(ctx, cfg, names, log, helper.VerbReboot, func(ctx context.Context, mgr *patch.Manager, hr *HostResult) error {
		emit(log, hr.Name, "→ envoi de la commande de redémarrage…")
		if err := mgr.Reboot(ctx); err != nil {
			emit(log, hr.Name, "✗ "+err.Error())
			return err
		}
		hr.RebootRequired = false
		emit(log, hr.Name, "✓ redémarrage programmé (la machine va couper la session SSH)")
		return nil
	})
}
