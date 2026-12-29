import {Dispatch, FormEvent, SetStateAction} from 'react';
import {main} from '../../wailsjs/go/models';
import {ConfirmDialogState, HostKeyDialogState, ProxmoxGuestItem} from '../types';
import {IconX} from './Icons';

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
    onClose,
    onSubmit,
}: {
    open: boolean;
    busy: boolean;
    settings: main.GlobalSettings;
    setSettings: Dispatch<SetStateAction<main.GlobalSettings>>;
    scanRootsText: string;
    setScanRootsText: (v: string) => void;
    onClose: () => void;
    onSubmit: (e: FormEvent) => void;
}) {
    if (!open) return null;

    return (
        <div className="modal-backdrop" role="dialog" aria-modal="true" onClick={onClose}>
            <form className="modal-panel wide" onClick={(ev) => ev.stopPropagation()} onSubmit={onSubmit}>
                <div className="modal-head">
                    <h3>Paramètres SSH, Bastion &amp; Inventaire</h3>
                    <button type="button" className="btn btn-ghost btn-icon" onClick={onClose}>
                        <IconX />
                    </button>
                </div>

                <div className="modal-body">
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
