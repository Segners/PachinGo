import {Dispatch, FormEvent, SetStateAction, useEffect, useState} from 'react';
import {executor, main} from '../../wailsjs/go/models';
import {ConfirmDialogState, HostKeyDialogState, isHostKeyError, ProxmoxGuestItem, Target} from '../types';
import {IconCopy, IconFolder, IconKey, IconShield, IconX} from './Icons';

export function ConfirmModal({
    dialog,
    busy,
    onClose,
    onDelete,
    onUpgrade,
    onReboot,
}: {
    dialog: ConfirmDialogState;
    busy: boolean;
    onClose: () => void;
    onDelete: (name: string) => void;
    onUpgrade: (names: string[], securityOnly: boolean) => void;
    onReboot: (names: string[]) => void;
}) {
    if (!dialog) return null;

    return (
        <div className="modal-backdrop" role="dialog" aria-modal="true" onClick={onClose}>
            <div className="modal-panel" onClick={(ev) => ev.stopPropagation()}>
                {dialog.kind === 'delete' ? (
                    <>
                        <div className="modal-head">
                            <h3>Supprimer « {dialog.targetName} » ?</h3>
                            <button type="button" className="btn btn-ghost btn-icon" onClick={onClose}>
                                <IconX />
                            </button>
                        </div>
                        <div className="modal-body">
                            <p className="modal-desc">
                                Cette cible sera retirée du fichier de configuration YAML actif.
                            </p>
                        </div>
                        <div className="modal-foot">
                            <button type="button" className="btn btn-secondary" onClick={onClose}>
                                Annuler
                            </button>
                            <button
                                type="button"
                                className="btn btn-danger"
                                disabled={busy}
                                onClick={() => onDelete(dialog.targetName)}
                            >
                                Supprimer
                            </button>
                        </div>
                    </>
                ) : dialog.kind === 'reboot' ? (
                    <>
                        <div className="modal-head">
                            <h3>Redémarrer {dialog.targetNames.length} machine(s) ?</h3>
                            <button type="button" className="btn btn-ghost btn-icon" onClick={onClose}>
                                <IconX />
                            </button>
                        </div>
                        <div className="modal-body">
                            <p className="modal-desc">
                                Un ordre de redémarrage système sera transmis via SSH aux hôtes suivants :
                            </p>
                            <div className="target-chip-cloud">
                                {dialog.targetNames.map((n) => (
                                    <span key={n} className="pill pill-warn mono">
                                        {n}
                                    </span>
                                ))}
                            </div>
                        </div>
                        <div className="modal-foot">
                            <button type="button" className="btn btn-secondary" onClick={onClose}>
                                Annuler
                            </button>
                            <button
                                type="button"
                                className="btn btn-danger"
                                disabled={busy}
                                onClick={() => onReboot(dialog.targetNames)}
                            >
                                Confirmer le redémarrage
                            </button>
                        </div>
                    </>
                ) : (
                    <>
                        <div className="modal-head">
                            <h3>
                                {dialog.securityOnly
                                    ? `Appliquer les correctifs de sécurité (${dialog.targetNames.length})`
                                    : `Mettre à jour tous les paquets (${dialog.targetNames.length})`}
                            </h3>
                            <button type="button" className="btn btn-ghost btn-icon" onClick={onClose}>
                                <IconX />
                            </button>
                        </div>
                        <div className="modal-body">
                            <p className="modal-desc">
                                {dialog.securityOnly
                                    ? 'Seuls les paquets marqués sécurité seront mis à jour via SSH sur :'
                                    : 'Tous les paquets disponibles seront mis à jour via SSH sur :'}
                            </p>
                            <div className="target-chip-cloud">
                                {dialog.targetNames.map((n) => (
                                    <span key={n} className="pill pill-accent mono">
                                        {n}
                                    </span>
                                ))}
                            </div>
                        </div>
                        <div className="modal-foot">
                            <button type="button" className="btn btn-secondary" onClick={onClose}>
                                Annuler
                            </button>
                            <button
                                type="button"
                                className="btn btn-primary"
                                disabled={busy}
                                onClick={() => onUpgrade(dialog.targetNames, dialog.securityOnly)}
                            >
                                Lancer la mise à jour
                            </button>
                        </div>
                    </>
                )}
            </div>
        </div>
    );
}

export function HostKeyModal({
    state,
    onClose,
    onToggleReplace,
    onApprove,
}: {
    state: HostKeyDialogState;
    onClose: () => void;
    onToggleReplace: (v: boolean) => void;
    onApprove: () => void;
}) {
    if (!state) return null;

    return (
        <div className="modal-backdrop" role="dialog" aria-modal="true" onClick={onClose}>
            <div className="modal-panel" onClick={(ev) => ev.stopPropagation()}>
                <div className="modal-head">
                    <h3>Empreinte SSH — {state.targetName}</h3>
                    <button type="button" className="btn btn-ghost btn-icon" onClick={onClose}>
                        <IconX />
                    </button>
                </div>

                <div className="modal-body">
                    {state.loading ? (
                        <div style={{display: 'flex', alignItems: 'center', gap: '10px', padding: '8px 0'}}>
                            <span className="spinner" />
                            <span className="muted">Lecture de la clé publique distante…</span>
                        </div>
                    ) : state.error ? (
                        <p className="err-text" style={{margin: 0}}>
                            {state.error}
                        </p>
                    ) : state.info ? (
                        <>
                            <div style={{display: 'flex', gap: '6px', flexWrap: 'wrap'}}>
                                <span className="pill mono">
                                    {state.info.host}:{state.info.port}
                                </span>
                                <span className="pill pill-accent mono">{state.info.key_type}</span>
                                {state.info.status === 'trusted' ? (
                                    <span className="pill pill-ok">Approuvée</span>
                                ) : state.info.status === 'mismatch' ? (
                                    <span className="pill pill-danger">Conflit de clé</span>
                                ) : (
                                    <span className="pill pill-warn">Clé inconnue</span>
                                )}
                            </div>

                            <div className="field">
                                <span className="field-label">Empreinte SHA-256 du serveur</span>
                                <div className="fingerprint-box">{state.info.fingerprint}</div>
                            </div>

                            <p className="field-hint">
                                Fichier : <code className="mono">{state.info.known_hosts_path}</code>
                            </p>

                            {state.info.status === 'mismatch' && (
                                <label className="checkbox-label" style={{color: 'var(--danger-text)'}}>
                                    <input
                                        type="checkbox"
                                        checked={state.replaceMismatch}
                                        onChange={(e) => onToggleReplace(e.target.checked)}
                                    />
                                    <span>Je confirme la réinstallation de cet hôte — remplacer l&apos;ancienne clé</span>
                                </label>
                            )}
                        </>
                    ) : null}
                </div>

                <div className="modal-foot">
                    <button type="button" className="btn btn-secondary" onClick={onClose}>
                        Fermer
                    </button>
                    {state.info && state.info.status !== 'trusted' && (
                        <button
                            type="button"
                            className="btn btn-primary"
                            disabled={state.loading || (state.info.status === 'mismatch' && !state.replaceMismatch)}
                            onClick={onApprove}
                        >
                            Approuver dans known_hosts
                        </button>
                    )}
                </div>
            </div>
        </div>
    );
}

export function GlobalSettingsModal({
    open,
    busy,
    settings,
    setSettings,
    scanRootsText,
    setScanRootsText,
    onOpenHelperGuide,
    onClose,
    onSubmit,
}: {
    open: boolean;
    busy: boolean;
    settings: main.GlobalSettings;
    setSettings: Dispatch<SetStateAction<main.GlobalSettings>>;
    scanRootsText: string;
    setScanRootsText: (v: string) => void;
    onOpenHelperGuide: () => void;
    onClose: () => void;
    onSubmit: (e: FormEvent) => void;
}) {
    if (!open) return null;

    return (
        <div className="modal-backdrop" role="dialog" aria-modal="true" onClick={onClose}>
            <form className="modal-panel wide" onClick={(ev) => ev.stopPropagation()} onSubmit={onSubmit}>
                <div className="modal-head">
                    <h3>Paramètres SSH, Micro-sonde &amp; Bastion</h3>
                    <button type="button" className="btn btn-ghost btn-icon" onClick={onClose}>
                        <IconX />
                    </button>
                </div>

                <div className="modal-body">
                    <div
                        style={{
                            display: 'flex',
                            flexWrap: 'wrap',
                            alignItems: 'flex-end',
                            justifyContent: 'space-between',
                            gap: '10px',
                            padding: '11px 12px',
                            border: '1px solid var(--border)',
                            borderRadius: 'var(--radius-md)',
                            background: 'var(--bg-subtle)',
                        }}
                    >
                        <label className="field" style={{flex: '1 1 280px'}}>
                            <span className="field-label">Mode d&apos;exécution par défaut sur le parc</span>
                            <select
                                value={settings.default_mode || 'standard'}
                                onChange={(e) => setSettings({...settings, default_mode: e.target.value})}
                            >
                                <option value="standard">SSH standard (sudo classique / root)</option>
                                <option value="helper">Micro-sonde pachingo-helper (compte MAJ verrouillé)</option>
                            </select>
                        </label>

                        <button
                            type="button"
                            className="btn btn-secondary"
                            onClick={onOpenHelperGuide}
                        >
                            <IconShield />
                            <span>Script d&apos;installation Linux…</span>
                        </button>
                    </div>

                    <div className="grid-2">
                        <label className="field">
                            <span className="field-label">Connexions parallèles (1–128)</span>
                            <input
                                type="number"
                                min={1}
                                max={128}
                                value={settings.concurrency}
                                onChange={(e) =>
                                    setSettings({...settings, concurrency: Number(e.target.value)})
                                }
                            />
                        </label>
                        <label className="field">
                            <span className="field-label">Utilisateur SSH par défaut</span>
                            <input
                                value={settings.default_user}
                                onChange={(e) => setSettings({...settings, default_user: e.target.value})}
                            />
                        </label>
                        <label className="field">
                            <span className="field-label">Timeout de connexion</span>
                            <input
                                placeholder="10s"
                                value={settings.connect_timeout}
                                onChange={(e) => setSettings({...settings, connect_timeout: e.target.value})}
                            />
                        </label>
                        <label className="field">
                            <span className="field-label">Timeout d&apos;exécution</span>
                            <input
                                placeholder="5m"
                                value={settings.command_timeout}
                                onChange={(e) => setSettings({...settings, command_timeout: e.target.value})}
                            />
                        </label>
                        <label className="field">
                            <span className="field-label">Fichier known_hosts</span>
                            <input
                                value={settings.known_hosts}
                                onChange={(e) => setSettings({...settings, known_hosts: e.target.value})}
                            />
                        </label>
                        <label className="field">
                            <span className="field-label">Clé privée par défaut</span>
                            <input
                                value={settings.default_private_key}
                                onChange={(e) =>
                                    setSettings({...settings, default_private_key: e.target.value})
                                }
                            />
                        </label>
                    </div>

                    <div
                        style={{
                            borderTop: '1px solid var(--border)',
                            paddingTop: '12px',
                            display: 'flex',
                            flexDirection: 'column',
                            gap: '10px',
                        }}
                    >
                        <span className="field-label" style={{fontWeight: 600}}>
                            Bastion / ProxyJump global (optionnel)
                        </span>
                        <div className="grid-2">
                            <label className="field">
                                <span className="field-label">Hôte Bastion</span>
                                <input
                                    placeholder="ops@bastion.lan:22"
                                    value={settings.jump_host}
                                    onChange={(e) => setSettings({...settings, jump_host: e.target.value})}
                                />
                            </label>
                            <label className="field">
                                <span className="field-label">Clé privée Bastion</span>
                                <input
                                    placeholder="Par défaut : clé globale"
                                    value={settings.jump_private_key}
                                    onChange={(e) =>
                                        setSettings({...settings, jump_private_key: e.target.value})
                                    }
                                />
                            </label>
                        </div>
                    </div>

                    <label className="field">
                        <span className="field-label">Répertoires racines d&apos;inventaire (séparés par des virgules)</span>
                        <input
                            value={scanRootsText}
                            onChange={(e) => setScanRootsText(e.target.value)}
                            placeholder="/var/www, /opt, /srv, /app, $HOME"
                        />
                    </label>
                </div>

                <div className="modal-foot">
                    <button type="button" className="btn btn-secondary" onClick={onClose}>
                        Annuler
                    </button>
                    <button type="submit" className="btn btn-primary" disabled={busy}>
                        Enregistrer
                    </button>
                </div>
            </form>
        </div>
    );
}

type PveRequestForm = {
    base_url: string;
    token_id: string;
    token_secret: string;
    insecure_skip_verify: boolean;
    only_running: boolean;
};

export function ProxmoxModal({
    open,
    busy,
    pveReq,
    setPveReq,
    pveSSHUser,
    setPveSSHUser,
    pveSSHKey,
    setPveSSHKey,
    pveGuests,
    setPveGuests,
    onClose,
    onDiscover,
    onImport,
}: {
    open: boolean;
    busy: boolean;
    pveReq: PveRequestForm;
    setPveReq: Dispatch<SetStateAction<PveRequestForm>>;
    pveSSHUser: string;
    setPveSSHUser: (v: string) => void;
    pveSSHKey: string;
    setPveSSHKey: (v: string) => void;
    pveGuests: ProxmoxGuestItem[];
    setPveGuests: Dispatch<SetStateAction<ProxmoxGuestItem[]>>;
    onClose: () => void;
    onDiscover: (e: FormEvent) => void;
    onImport: () => void;
}) {
    if (!open) return null;

    const selectedValidCount = pveGuests.filter((g) => g.selected && g.host.trim()).length;

    return (
        <div className="modal-backdrop" role="dialog" aria-modal="true" onClick={onClose}>
            <div className="modal-panel wide" onClick={(ev) => ev.stopPropagation()}>
                <div className="modal-head">
                    <h3>Importer depuis Proxmox VE</h3>
                    <button type="button" className="btn btn-ghost btn-icon" onClick={onClose}>
                        <IconX />
                    </button>
                </div>

                <div className="modal-body">
                    <p className="modal-desc">
                        Interroge un cluster Proxmox VE via un jeton API en lecture seule (rôle{' '}
                        <code className="mono">PVEAuditor</code>). Le secret n&apos;est jamais écrit sur disque.
                    </p>

                    <form
                        onSubmit={onDiscover}
                        style={{
                            display: 'flex',
                            flexDirection: 'column',
                            gap: '10px',
                            padding: '12px',
                            border: '1px solid var(--border)',
                            borderRadius: 'var(--radius-md)',
                            background: 'var(--bg-subtle)',
                        }}
                    >
                        <div className="grid-2">
                            <label className="field">
                                <span className="field-label">URL de l&apos;API Proxmox</span>
                                <input
                                    required
                                    placeholder="https://pve.lan:8006"
                                    value={pveReq.base_url}
                                    onChange={(e) => setPveReq({...pveReq, base_url: e.target.value})}
                                />
                            </label>
                            <label className="field">
                                <span className="field-label">ID du Token API</span>
                                <input
                                    required
                                    placeholder="audit@pve!pachingo"
                                    value={pveReq.token_id}
                                    onChange={(e) => setPveReq({...pveReq, token_id: e.target.value})}
                                />
                            </label>
                        </div>

                        <label className="field">
                            <span className="field-label">Secret du Token API</span>
                            <input
                                required
                                type="password"
                                autoComplete="off"
                                placeholder="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
                                value={pveReq.token_secret}
                                onChange={(e) => setPveReq({...pveReq, token_secret: e.target.value})}
                            />
                        </label>

                        <div
                            style={{
                                display: 'flex',
                                flexWrap: 'wrap',
                                alignItems: 'center',
                                justifyContent: 'space-between',
                                gap: '10px',
                                paddingTop: '4px',
                            }}
                        >
                            <div style={{display: 'flex', gap: '14px', flexWrap: 'wrap'}}>
                                <label className="checkbox-label">
                                    <input
                                        type="checkbox"
                                        checked={pveReq.only_running}
                                        onChange={(e) =>
                                            setPveReq({...pveReq, only_running: e.target.checked})
                                        }
                                    />
                                    <span>Actives uniquement</span>
                                </label>
                                <label className="checkbox-label">
                                    <input
                                        type="checkbox"
                                        checked={pveReq.insecure_skip_verify}
                                        onChange={(e) =>
                                            setPveReq({...pveReq, insecure_skip_verify: e.target.checked})
                                        }
                                    />
                                    <span>Certificat auto-signé</span>
                                </label>
                            </div>

                            <button type="submit" className="btn btn-secondary" disabled={busy}>
                                Découvrir les machines
                            </button>
                        </div>
                    </form>

                    {pveGuests.length > 0 && (
                        <>
                            <div className="grid-2">
                                <label className="field">
                                    <span className="field-label">Utilisateur SSH à assigner</span>
                                    <input
                                        value={pveSSHUser}
                                        onChange={(e) => setPveSSHUser(e.target.value)}
                                    />
                                </label>
                                <label className="field">
                                    <span className="field-label">Clé privée SSH à assigner</span>
                                    <input
                                        value={pveSSHKey}
                                        onChange={(e) => setPveSSHKey(e.target.value)}
                                    />
                                </label>
                            </div>

                            <div className="surface-card" style={{maxHeight: '230px', overflowY: 'auto'}}>
                                <table className="data-table">
                                    <thead>
                                        <tr>
                                            <th style={{width: '34px'}}></th>
                                            <th>VMID</th>
                                            <th>Nom</th>
                                            <th>Type</th>
                                            <th>Nœud</th>
                                            <th>Adresse IP</th>
                                        </tr>
                                    </thead>
                                    <tbody>
                                        {pveGuests.map((g, idx) => (
                                            <tr key={`${g.node}-${g.vmid}`}>
                                                <td>
                                                    <input
                                                        type="checkbox"
                                                        checked={g.selected}
                                                        onChange={(e) => {
                                                            const next = [...pveGuests];
                                                            next[idx] = {...g, selected: e.target.checked};
                                                            setPveGuests(next);
                                                        }}
                                                    />
                                                </td>
                                                <td className="mono muted">{g.vmid}</td>
                                                <td className="host-name">{g.name}</td>
                                                <td>
                                                    <span className="pill pill-upper">{g.kind}</span>
                                                </td>
                                                <td className="mono muted">{g.node}</td>
                                                <td>
                                                    <input
                                                        className="inline-ip-input"
                                                        placeholder="IP requise"
                                                        value={g.host}
                                                        onChange={(e) => {
                                                            const val = e.target.value;
                                                            const next = [...pveGuests];
                                                            next[idx] = {
                                                                ...g,
                                                                host: val,
                                                                selected: Boolean(val.trim()),
                                                            };
                                                            setPveGuests(next);
                                                        }}
                                                    />
                                                </td>
                                            </tr>
                                        ))}
                                    </tbody>
                                </table>
                            </div>
                        </>
                    )}
                </div>

                <div className="modal-foot">
                    <button type="button" className="btn btn-secondary" onClick={onClose}>
                        Fermer
                    </button>
                    {pveGuests.length > 0 && (
                        <button
                            type="button"
                            className="btn btn-primary"
                            disabled={busy || selectedValidCount === 0}
                            onClick={onImport}
                        >
                            Importer ({selectedValidCount})
                        </button>
                    )}
                </div>
            </div>
        </div>
    );
}

export type HelperDeployFormState = {
    adminUser: string;
    adminPass: string;
    switchMode: boolean;
};

export type ProxmoxSSHDeployFormState = {
    proxmoxHost: string;
    proxmoxPort: number;
    proxmoxUser: string;
    proxmoxKey: string;
    proxmoxKeyPass: string;
    proxmoxPass: string;
    excludeVMIDs: string;
    switchMode: boolean;
};

export function HelperSetupModal({
    open,
    busy,
    targets,
    defaultMode,
    defaultPrivateKey,
    publicKey,
    setPublicKey,
    installScript,
    proxmoxScript,
    deployResults,
    pveDeployResults,
    pveDeployError,
    onPickPrivateKey,
    onRunProxmoxSSHDeploy,
    onProbeProxmoxHostKey,
    onRunBulkDeploy,
    onCopyText,
    onClose,
}: {
    open: boolean;
    busy: boolean;
    targets: Target[];
    defaultMode: string;
    defaultPrivateKey: string;
    publicKey: string;
    setPublicKey: (v: string) => void;
    installScript: string;
    proxmoxScript: string;
    deployResults: executor.DeployHelperResult[];
    pveDeployResults: executor.ProxmoxLXCDeployResult[];
    pveDeployError: string;
    onPickPrivateKey: () => Promise<string>;
    onRunProxmoxSSHDeploy: (form: ProxmoxSSHDeployFormState) => void;
    onProbeProxmoxHostKey: (host: string, port: number) => void;
    onRunBulkDeploy: (targetNames: string[], form: HelperDeployFormState) => void;
    onCopyText: (text: string, label: string) => void;
    onClose: () => void;
}) {
    const [modeTab, setModeTab] = useState<'pve-ssh' | 'ssh-bulk' | 'scripts'>('pve-ssh');
    const [scriptKind, setScriptKind] = useState<'proxmox' | 'single'>('proxmox');
    const [selectedNames, setSelectedNames] = useState<string[]>([]);
    const [deployForm, setDeployForm] = useState<HelperDeployFormState>({
        adminUser: 'root',
        adminPass: '',
        switchMode: true,
    });
    const [pveForm, setPveForm] = useState<ProxmoxSSHDeployFormState>({
        proxmoxHost: '',
        proxmoxPort: 22,
        proxmoxUser: 'root',
        proxmoxKey: '',
        proxmoxKeyPass: '',
        proxmoxPass: '',
        excludeVMIDs: '',
        switchMode: true,
    });

    const enabledTargets = targets.filter((t) => t.enabled !== false);

    useEffect(() => {
        if (!open) return;
        const enabled = targets.filter((t) => t.enabled !== false);
        const notYetHelper = enabled.filter((t) =>
            t.mode ? t.mode !== 'helper' : defaultMode !== 'helper',
        );
        setSelectedNames((notYetHelper.length > 0 ? notYetHelper : enabled).map((t) => t.name));
        setDeployForm((prev) => ({...prev, adminPass: ''}));
        setPveForm((prev) => ({
            ...prev,
            proxmoxKey: prev.proxmoxKey || defaultPrivateKey || '',
            proxmoxKeyPass: '',
            proxmoxPass: '',
        }));
    }, [open, targets, defaultMode, defaultPrivateKey]);

    if (!open) return null;

    const selectedSet = new Set(selectedNames);

    function toggleHost(name: string) {
        if (selectedSet.has(name)) {
            setSelectedNames(selectedNames.filter((n) => n !== name));
        } else {
            setSelectedNames([...selectedNames, name]);
        }
    }

    function handleBulkSubmit(e: FormEvent) {
        e.preventDefault();
        onRunBulkDeploy(selectedNames, deployForm);
    }

    function handlePveSSHSubmit(e: FormEvent) {
        e.preventDefault();
        onRunProxmoxSSHDeploy(pveForm);
    }

    const activeManualScript = scriptKind === 'proxmox' ? proxmoxScript : installScript;

    return (
        <div className="modal-backdrop" role="dialog" aria-modal="true" onClick={onClose}>
            <div className="modal-panel wide" onClick={(ev) => ev.stopPropagation()}>
                <div className="modal-head">
                    <h3>Déploiement Micro-sonde — pachingo-helper</h3>
                    <button type="button" className="btn btn-ghost btn-icon" onClick={onClose}>
                        <IconX />
                    </button>
                </div>

                <div className="modal-body">
                    <div className="segmented" role="tablist" aria-label="Méthode de déploiement">
                        <button
                            type="button"
                            className={modeTab === 'pve-ssh' ? 'seg-btn active' : 'seg-btn'}
                            onClick={() => setModeTab('pve-ssh')}
                        >
                            Via SSH Proxmox (tous les LXC)
                        </button>
                        <button
                            type="button"
                            className={modeTab === 'ssh-bulk' ? 'seg-btn active' : 'seg-btn'}
                            onClick={() => setModeTab('ssh-bulk')}
                        >
                            SSH direct (VM &amp; LXC)
                        </button>
                        <button
                            type="button"
                            className={modeTab === 'scripts' ? 'seg-btn active' : 'seg-btn'}
                            onClick={() => setModeTab('scripts')}
                        >
                            Scripts manuels
                        </button>
                    </div>

                    <label className="field">
                        <span className="field-label">
                            Clé publique SSH à autoriser sur le compte verrouillé <code className="mono">pachingo</code>
                        </span>
                        <input
                            className="mono"
                            placeholder="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA... pachingo-controller"
                            value={publicKey}
                            onChange={(e) => setPublicKey(e.target.value)}
                        />
                    </label>

                    {modeTab === 'pve-ssh' && (
                        <form
                            id="pve-ssh-helper-form"
                            onSubmit={handlePveSSHSubmit}
                            style={{display: 'flex', flexDirection: 'column', gap: '12px'}}
                        >
                            <p className="modal-desc">
                                Connectez-vous une seule fois en SSH à votre <strong>serveur Proxmox VE</strong> (avec
                                votre compte <code className="mono">root</code> ou <code className="mono">sudo</code>{' '}
                                Proxmox) : PachinGo envoie le binaire au nœud et équipe tous vos conteneurs LXC démarrés
                                via <code className="mono">pct push</code> sans avoir besoin des mots de passe internes
                                des LXC.
                            </p>

                            <div style={{display: 'grid', gridTemplateColumns: '1fr 90px auto', gap: '8px', alignItems: 'end'}}>
                                <label className="field">
                                    <span className="field-label">IP ou hôte SSH du serveur Proxmox</span>
                                    <input
                                        required
                                        placeholder="ex. 10.0.0.2 ou pve.lan"
                                        value={pveForm.proxmoxHost}
                                        onChange={(e) =>
                                            setPveForm({...pveForm, proxmoxHost: e.target.value})
                                        }
                                    />
                                </label>
                                <label className="field">
                                    <span className="field-label">Port SSH</span>
                                    <input
                                        type="number"
                                        min={1}
                                        max={65535}
                                        value={pveForm.proxmoxPort || 22}
                                        onChange={(e) =>
                                            setPveForm({...pveForm, proxmoxPort: Number(e.target.value)})
                                        }
                                    />
                                </label>
                                <button
                                    type="button"
                                    className="btn btn-secondary"
                                    style={{height: '33px'}}
                                    disabled={busy || !pveForm.proxmoxHost.trim()}
                                    title="Vérifier et approuver l'empreinte SSH du serveur Proxmox dans known_hosts"
                                    onClick={() =>
                                        onProbeProxmoxHostKey(
                                            pveForm.proxmoxHost.trim(),
                                            pveForm.proxmoxPort || 22,
                                        )
                                    }
                                >
                                    <IconKey />
                                    <span>Clé SSH</span>
                                </button>
                            </div>

                            <div className="grid-2">
                                <label className="field">
                                    <span className="field-label">Compte Proxmox (root ou user sudo)</span>
                                    <input
                                        required
                                        placeholder="root ou admin-pve"
                                        value={pveForm.proxmoxUser}
                                        onChange={(e) =>
                                            setPveForm({...pveForm, proxmoxUser: e.target.value})
                                        }
                                    />
                                </label>
                                <label className="field">
                                    <span className="field-label">Mot de passe Sudo (et/ou SSH) Proxmox</span>
                                    <input
                                        type="password"
                                        autoComplete="off"
                                        placeholder="Mot de passe sudo sur Proxmox"
                                        value={pveForm.proxmoxPass}
                                        onChange={(e) =>
                                            setPveForm({...pveForm, proxmoxPass: e.target.value})
                                        }
                                    />
                                </label>
                            </div>

                            <div style={{display: 'grid', gridTemplateColumns: '1fr auto 200px', gap: '8px', alignItems: 'end'}}>
                                <label className="field">
                                    <span className="field-label">Clé privée SSH de connexion au Proxmox</span>
                                    <input
                                        className="mono"
                                        placeholder="~/.ssh/id_ed25519"
                                        value={pveForm.proxmoxKey}
                                        onChange={(e) =>
                                            setPveForm({...pveForm, proxmoxKey: e.target.value})
                                        }
                                    />
                                </label>
                                <button
                                    type="button"
                                    className="btn btn-secondary"
                                    style={{height: '33px'}}
                                    disabled={busy}
                                    onClick={async () => {
                                        const chosen = await onPickPrivateKey();
                                        if (chosen) {
                                            setPveForm({...pveForm, proxmoxKey: chosen});
                                        }
                                    }}
                                >
                                    <IconFolder />
                                    <span>Parcourir…</span>
                                </button>
                                <label className="field">
                                    <span className="field-label">Passphrase clé (si chiffrée)</span>
                                    <input
                                        type="password"
                                        autoComplete="off"
                                        placeholder="Vide si sans passphrase"
                                        value={pveForm.proxmoxKeyPass}
                                        onChange={(e) =>
                                            setPveForm({...pveForm, proxmoxKeyPass: e.target.value})
                                        }
                                    />
                                </label>
                            </div>

                            <label className="field">
                                <span className="field-label">VMIDs à exclure (optionnel, séparés par des virgules)</span>
                                <input
                                    placeholder="ex. 100, 999"
                                    value={pveForm.excludeVMIDs}
                                    onChange={(e) =>
                                        setPveForm({...pveForm, excludeVMIDs: e.target.value})
                                    }
                                />
                            </label>

                            <label className="checkbox-label">
                                <input
                                    type="checkbox"
                                    checked={pveForm.switchMode}
                                    onChange={(e) =>
                                        setPveForm({...pveForm, switchMode: e.target.checked})
                                    }
                                />
                                <span>
                                    Basculer automatiquement les cibles LXC correspondantes (nom ou IP) sur{' '}
                                    <code className="mono">user: pachingo</code> + mode{' '}
                                    <code className="mono">Micro-sonde</code>
                                </span>
                            </label>

                            {pveDeployError && (
                                <div
                                    style={{
                                        padding: '10px 12px',
                                        borderRadius: 'var(--radius-sm)',
                                        border: '1px solid var(--danger-border)',
                                        background: 'var(--danger-bg)',
                                        display: 'flex',
                                        flexWrap: 'wrap',
                                        alignItems: 'center',
                                        justifyContent: 'space-between',
                                        gap: '8px',
                                    }}
                                >
                                    <span className="err-text">{pveDeployError}</span>
                                    {isHostKeyError(pveDeployError) && pveForm.proxmoxHost.trim() && (
                                        <button
                                            type="button"
                                            className="btn btn-secondary btn-sm"
                                            onClick={() =>
                                                onProbeProxmoxHostKey(
                                                    pveForm.proxmoxHost.trim(),
                                                    pveForm.proxmoxPort || 22,
                                                )
                                            }
                                        >
                                            <IconKey />
                                            <span>Approuver la clé SSH du Proxmox</span>
                                        </button>
                                    )}
                                </div>
                            )}

                            {pveDeployResults.length > 0 && (
                                <div className="surface-card" style={{maxHeight: '175px', overflowY: 'auto'}}>
                                    <table className="data-table">
                                        <thead>
                                            <tr>
                                                <th>VMID</th>
                                                <th>Conteneur LXC</th>
                                                <th>IP détectée</th>
                                                <th>Résultat</th>
                                            </tr>
                                        </thead>
                                        <tbody>
                                            {pveDeployResults.map((r) => (
                                                <tr key={r.vmid}>
                                                    <td className="mono muted">{r.vmid}</td>
                                                    <td className="host-name">{r.name}</td>
                                                    <td className="mono muted">{(r.ips ?? [])[0] || '—'}</td>
                                                    <td>
                                                        {r.success ? (
                                                            <span className="pill pill-ok">
                                                                {r.detail || 'Installée'}
                                                            </span>
                                                        ) : (
                                                            <span className="err-text">{r.error}</span>
                                                        )}
                                                    </td>
                                                </tr>
                                            ))}
                                        </tbody>
                                    </table>
                                </div>
                            )}
                        </form>
                    )}

                    {modeTab === 'ssh-bulk' && (
                        <form
                            id="bulk-helper-form"
                            onSubmit={handleBulkSubmit}
                            style={{display: 'flex', flexDirection: 'column', gap: '12px'}}
                        >
                            <p className="modal-desc">
                                Se connecte directement en SSH à l&apos;intérieur de chaque machine sélectionnée (idéal
                                pour les <strong>VM QEMU</strong> ou serveurs dédiés où vous connaissez un compte{' '}
                                <code className="mono">root</code> / <code className="mono">sudo</code> interne).
                            </p>

                            <div className="grid-2">
                                <label className="field">
                                    <span className="field-label">Utilisateur admin / root interne à la VM</span>
                                    <input
                                        placeholder="Vide = utilisateur actuel de chaque cible"
                                        value={deployForm.adminUser}
                                        onChange={(e) =>
                                            setDeployForm({...deployForm, adminUser: e.target.value})
                                        }
                                    />
                                </label>
                                <label className="field">
                                    <span className="field-label">Mot de passe SSH / Sudo interne (optionnel)</span>
                                    <input
                                        type="password"
                                        autoComplete="off"
                                        placeholder="Vide si accès clé root / NOPASSWD"
                                        value={deployForm.adminPass}
                                        onChange={(e) =>
                                            setDeployForm({...deployForm, adminPass: e.target.value})
                                        }
                                    />
                                </label>
                            </div>

                            <div className="surface-card">
                                <div className="selection-bar" style={{borderTop: 'none'}}>
                                    <span>
                                        <span className="selection-count">{selectedNames.length}</span> /{' '}
                                        {enabledTargets.length} cible(s) sélectionnée(s)
                                    </span>
                                    <div className="toolbar-group" style={{gap: '10px'}}>
                                        <button
                                            type="button"
                                            className="link-btn"
                                            disabled={busy}
                                            onClick={() => setSelectedNames(enabledTargets.map((t) => t.name))}
                                        >
                                            Toutes ({enabledTargets.length})
                                        </button>
                                        <button
                                            type="button"
                                            className="link-btn"
                                            disabled={busy}
                                            onClick={() => setSelectedNames([])}
                                        >
                                            Aucune
                                        </button>
                                    </div>
                                </div>

                                {enabledTargets.length === 0 ? (
                                    <div style={{padding: '16px', textAlign: 'center'}} className="muted">
                                        Ajoutez d&apos;abord vos cibles dans Parc SSH.
                                    </div>
                                ) : (
                                    <div className="table-scroll" style={{maxHeight: '150px', overflowY: 'auto'}}>
                                        <table className="data-table">
                                            <tbody>
                                                {enabledTargets.map((t) => {
                                                    const isChecked = selectedSet.has(t.name);
                                                    const usesHelper = t.mode
                                                        ? t.mode === 'helper'
                                                        : defaultMode === 'helper';
                                                    return (
                                                        <tr
                                                            key={t.name}
                                                            className="clickable"
                                                            onClick={() => !busy && toggleHost(t.name)}
                                                        >
                                                            <td
                                                                className="col-check"
                                                                onClick={(ev) => ev.stopPropagation()}
                                                            >
                                                                <input
                                                                    type="checkbox"
                                                                    checked={isChecked}
                                                                    disabled={busy}
                                                                    onChange={() => toggleHost(t.name)}
                                                                />
                                                            </td>
                                                            <td className="host-name">{t.name}</td>
                                                            <td>
                                                                <span className="pill pill-upper">{t.kind}</span>
                                                            </td>
                                                            <td className="mono muted">{t.host}</td>
                                                            <td className="col-right">
                                                                {usesHelper ? (
                                                                    <span className="pill pill-accent">Micro-sonde</span>
                                                                ) : (
                                                                    <span className="faint" style={{fontSize: '11.5px'}}>
                                                                        Standard
                                                                    </span>
                                                                )}
                                                            </td>
                                                        </tr>
                                                    );
                                                })}
                                            </tbody>
                                        </table>
                                    </div>
                                )}
                            </div>

                            <label className="checkbox-label">
                                <input
                                    type="checkbox"
                                    checked={deployForm.switchMode}
                                    onChange={(e) =>
                                        setDeployForm({...deployForm, switchMode: e.target.checked})
                                    }
                                />
                                <span>
                                    Basculer automatiquement les cibles équipées sur{' '}
                                    <code className="mono">user: pachingo</code> + mode{' '}
                                    <code className="mono">Micro-sonde</code>
                                </span>
                            </label>

                            {deployResults.length > 0 && (
                                <div className="surface-card" style={{maxHeight: '150px', overflowY: 'auto'}}>
                                    <table className="data-table">
                                        <thead>
                                            <tr>
                                                <th>Hôte</th>
                                                <th>Arch</th>
                                                <th>Résultat</th>
                                            </tr>
                                        </thead>
                                        <tbody>
                                            {deployResults.map((r) => (
                                                <tr key={r.name}>
                                                    <td className="host-name">{r.name}</td>
                                                    <td className="mono muted">{r.arch || '—'}</td>
                                                    <td>
                                                        {r.success ? (
                                                            <span className="pill pill-ok">
                                                                {r.detail || 'Installée'}
                                                            </span>
                                                        ) : (
                                                            <span className="err-text">{r.error}</span>
                                                        )}
                                                    </td>
                                                </tr>
                                            ))}
                                        </tbody>
                                    </table>
                                </div>
                            )}
                        </form>
                    )}

                    {modeTab === 'scripts' && (
                        <>
                            <div style={{display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '10px', flexWrap: 'wrap'}}>
                                <div className="segmented">
                                    <button
                                        type="button"
                                        className={scriptKind === 'proxmox' ? 'seg-btn active' : 'seg-btn'}
                                        onClick={() => setScriptKind('proxmox')}
                                    >
                                        Script hôte Proxmox (LXC)
                                    </button>
                                    <button
                                        type="button"
                                        className={scriptKind === 'single' ? 'seg-btn active' : 'seg-btn'}
                                        onClick={() => setScriptKind('single')}
                                    >
                                        Script unitaire / Template VM
                                    </button>
                                </div>
                                <span className="muted" style={{fontSize: '12px'}}>
                                    {scriptKind === 'proxmox'
                                        ? 'À lancer en root sur Proxmox (avec pachingo-helper-linux-amd64 dans /root/)'
                                        : 'À lancer en root sur une VM (avec le binaire dans /usr/local/sbin/pachingo-helper)'}
                                </span>
                            </div>

                            <div className="terminal-card" style={{minHeight: '210px'}}>
                                <div className="terminal-head">
                                    <span className="terminal-title">
                                        {scriptKind === 'proxmox' ? 'proxmox-deploy-lxc.sh' : 'install-helper.sh'}
                                    </span>
                                    <button
                                        type="button"
                                        className="term-action-btn"
                                        onClick={() =>
                                            onCopyText(activeManualScript, 'Script copié dans le presse-papiers.')
                                        }
                                    >
                                        <IconCopy />
                                        <span>Copier</span>
                                    </button>
                                </div>
                                <pre className="terminal-body" style={{maxHeight: '230px'}}>
                                    {activeManualScript}
                                </pre>
                            </div>
                        </>
                    )}
                </div>

                <div className="modal-foot">
                    <button type="button" className="btn btn-secondary" onClick={onClose}>
                        Fermer
                    </button>
                    {modeTab === 'pve-ssh' ? (
                        <button
                            type="submit"
                            form="pve-ssh-helper-form"
                            className="btn btn-primary"
                            disabled={busy || !pveForm.proxmoxHost.trim() || !publicKey.trim()}
                        >
                            <IconShield />
                            <span>Déployer sur tous les LXC via Proxmox</span>
                        </button>
                    ) : modeTab === 'ssh-bulk' ? (
                        <button
                            type="submit"
                            form="bulk-helper-form"
                            className="btn btn-primary"
                            disabled={busy || selectedNames.length === 0 || !publicKey.trim()}
                        >
                            <IconShield />
                            <span>Déployer sur {selectedNames.length} cible(s)</span>
                        </button>
                    ) : (
                        <button
                            type="button"
                            className="btn btn-primary"
                            onClick={() => onCopyText(activeManualScript, 'Script copié dans le presse-papiers.')}
                        >
                            <IconCopy />
                            <span>Copier le script</span>
                        </button>
                    )}
                </div>
            </div>
        </div>
    );
}
