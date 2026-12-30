import {Dispatch, FormEvent, SetStateAction, useEffect, useState} from 'react';
import {TargetFormState} from '../types';
import {IconChevronDown, IconChevronRight, IconEye, IconEyeOff, IconX} from './Icons';

export type TargetDrawerProps = {
    open: boolean;
    editing: boolean;
    busy: boolean;
    form: TargetFormState;
    setForm: Dispatch<SetStateAction<TargetFormState>>;
    tagsInput: string;
    setTagsInput: (v: string) => void;
    hasStoredSSHPass: boolean;
    hasStoredSudoPass: boolean;
    hasStoredKeyPass: boolean;
    clearSSHPass: boolean;
    setClearSSHPass: (v: boolean) => void;
    clearSudoPass: boolean;
    setClearSudoPass: (v: boolean) => void;
    clearKeyPass: boolean;
    setClearKeyPass: (v: boolean) => void;
    onClose: () => void;
    onSubmit: (e: FormEvent) => void;
};

export function TargetDrawer({
    open,
    editing,
    busy,
    form,
    setForm,
    tagsInput,
    setTagsInput,
    hasStoredSSHPass,
    hasStoredSudoPass,
    hasStoredKeyPass,
    clearSSHPass,
    setClearSSHPass,
    clearSudoPass,
    setClearSudoPass,
    clearKeyPass,
    setClearKeyPass,
    onClose,
    onSubmit,
}: TargetDrawerProps) {
    const [showAdvanced, setShowAdvanced] = useState(false);
    const [showSecrets, setShowSecrets] = useState(false);

    useEffect(() => {
        if (!open) return;
        setShowSecrets(false);
        const hasExistingAdvanced =
            editing &&
            Boolean(
                form.jump_host ||
                    form.mode ||
                    form.package_manager ||
                    hasStoredSSHPass ||
                    hasStoredSudoPass ||
                    hasStoredKeyPass,
            );
        setShowAdvanced(hasExistingAdvanced);
    }, [
        open,
        editing,
        form.name,
        form.jump_host,
        form.mode,
        form.package_manager,
        hasStoredSSHPass,
        hasStoredSudoPass,
        hasStoredKeyPass,
    ]);

    if (!open) return null;

    const configuredSecretsCount =
        Number(hasStoredKeyPass && !clearKeyPass) +
        Number(hasStoredSudoPass && !clearSudoPass) +
        Number(hasStoredSSHPass && !clearSSHPass);

    return (
        <div className="drawer-backdrop" role="dialog" aria-modal="true" onClick={onClose}>
            <form className="drawer-panel" onClick={(ev) => ev.stopPropagation()} onSubmit={onSubmit}>
                <div className="drawer-head">
                    <h2>{editing ? `Modifier « ${form.name} »` : 'Nouvelle cible SSH'}</h2>
                    <button
                        type="button"
                        className="btn btn-ghost btn-icon"
                        aria-label="Fermer le panneau"
                        onClick={onClose}
                    >
                        <IconX />
                    </button>
                </div>

                <div className="drawer-body">
                    <label className="field">
                        <span className="field-label">Identifiant unique</span>
                        <input
                            required
                            autoFocus={!editing}
                            placeholder="ex. web-prod-01"
                            value={form.name}
                            disabled={editing}
                            onChange={(e) => setForm({...form, name: e.target.value})}
                        />
                    </label>

                    <div className="grid-host">
                        <label className="field">
                            <span className="field-label">Adresse IP ou nom d&apos;hôte</span>
                            <input
                                required
                                placeholder="10.0.0.11 ou srv.lan"
                                value={form.host}
                                onChange={(e) => setForm({...form, host: e.target.value})}
                            />
                        </label>
                        <label className="field">
                            <span className="field-label">Port SSH</span>
                            <input
                                type="number"
                                min={1}
                                max={65535}
                                value={form.port || 22}
                                onChange={(e) => setForm({...form, port: Number(e.target.value)})}
                            />
                        </label>
                    </div>

                    <div className="grid-2">
                        <label className="field">
                            <span className="field-label">Type de machine</span>
                            <select
                                value={form.kind}
                                onChange={(e) => setForm({...form, kind: e.target.value})}
                            >
                                <option value="vm">VM (QEMU / KVM)</option>
                                <option value="lxc">LXC (Conteneur)</option>
                            </select>
                        </label>
                        <label className="field">
                            <span className="field-label">Utilisateur SSH</span>
                            <input
                                placeholder="Par défaut (YAML global)"
                                value={form.user || ''}
                                onChange={(e) => setForm({...form, user: e.target.value})}
                            />
                        </label>
                    </div>

                    <label className="field">
                        <span className="field-label">Clé privée SSH</span>
                        <input
                            placeholder="~/.ssh/id_ed25519"
                            value={form.private_key || ''}
                            onChange={(e) => setForm({...form, private_key: e.target.value})}
                        />
                    </label>

                    <label className="field">
                        <span className="field-label">Tags (séparés par des virgules)</span>
                        <input
                            placeholder="prod, web, proxmox"
                            value={tagsInput}
                            onChange={(e) => setTagsInput(e.target.value)}
                        />
                    </label>

                    {/* Progressive Disclosure for Advanced Options & Encrypted Secrets */}
                    <div className="disclosure-box">
                        <button
                            type="button"
                            className="disclosure-trigger"
                            onClick={() => setShowAdvanced((v) => !v)}
                            aria-expanded={showAdvanced}
                        >
                            <span style={{display: 'inline-flex', alignItems: 'center', gap: '8px'}}>
                                <span>Options avancées &amp; Secrets</span>
                                {configuredSecretsCount > 0 && (
                                    <span className="pill pill-accent">
                                        {configuredSecretsCount} chiffré{configuredSecretsCount > 1 ? 's' : ''}
                                    </span>
                                )}
                            </span>
                            {showAdvanced ? <IconChevronDown /> : <IconChevronRight />}
                        </button>

                        {showAdvanced && (
                            <div className="disclosure-content">
                                <label className="field">
                                    <span className="field-label">Mode d&apos;exécution distant</span>
                                    <select
                                        value={form.mode || ''}
                                        onChange={(e) => setForm({...form, mode: e.target.value})}
                                    >
                                        <option value="">Par défaut (réglage global)</option>
                                        <option value="helper">Micro-sonde verrouillée (pachingo-helper)</option>
                                        <option value="standard">SSH standard (agentless)</option>
                                    </select>
                                </label>

                                <div className="grid-2">
                                    <label className="field">
                                        <span className="field-label">Bastion dédié</span>
                                        <input
                                            placeholder="ops@bastion.lan:22"
                                            value={form.jump_host || ''}
                                            onChange={(e) => setForm({...form, jump_host: e.target.value})}
                                        />
                                    </label>
                                    <label className="field">
                                        <span className="field-label">Gestionnaire paquets</span>
                                        <select
                                            value={form.package_manager || ''}
                                            onChange={(e) =>
                                                setForm({...form, package_manager: e.target.value})
                                            }
                                        >
                                            <option value="">Détection auto</option>
                                            <option value="apt">apt (Debian / Ubuntu)</option>
                                            <option value="dnf">dnf (RHEL / Fedora)</option>
                                            <option value="yum">yum (CentOS / RHEL)</option>
                                            <option value="apk">apk (Alpine)</option>
                                        </select>
                                    </label>
                                </div>

                                <div
                                    style={{
                                        display: 'flex',
                                        alignItems: 'center',
                                        justifyContent: 'space-between',
                                        paddingTop: '4px',
                                        borderTop: '1px solid var(--border)',
                                    }}
                                >
                                    <span className="field-hint">Secrets locaux chiffrés (AES-256-GCM)</span>
                                    <button
                                        type="button"
                                        className="btn btn-ghost btn-sm"
                                        onClick={() => setShowSecrets((v) => !v)}
                                    >
                                        {showSecrets ? <IconEyeOff /> : <IconEye />}
                                        <span>{showSecrets ? 'Masquer' : 'Afficher'}</span>
                                    </button>
                                </div>

                                <label className="field">
                                    <span className="field-label">Passphrase de clé privée</span>
                                    <input
                                        type={showSecrets ? 'text' : 'password'}
                                        autoComplete="new-password"
                                        disabled={clearKeyPass}
                                        placeholder={
                                            editing && hasStoredKeyPass
                                                ? '•••••••• (enregistrée — laisser vide pour conserver)'
                                                : 'Optionnel si la clé est protégée'
                                        }
                                        value={form.key_passphrase || ''}
                                        onChange={(e) => setForm({...form, key_passphrase: e.target.value})}
                                    />
                                </label>
                                {editing && hasStoredKeyPass && (
                                    <label className="checkbox-label">
                                        <input
                                            type="checkbox"
                                            checked={clearKeyPass}
                                            onChange={(e) => setClearKeyPass(e.target.checked)}
                                        />
                                        <span>Supprimer la passphrase enregistrée</span>
                                    </label>
                                )}

                                <label className="field">
                                    <span className="field-label">Mot de passe Sudo dédié</span>
                                    <input
                                        type={showSecrets ? 'text' : 'password'}
                                        autoComplete="new-password"
                                        disabled={clearSudoPass}
                                        placeholder={
                                            editing && hasStoredSudoPass
                                                ? '•••••••• (enregistré — laisser vide pour conserver)'
                                                : 'Optionnel pour élévation sudo sans NOPASSWD'
                                        }
                                        value={form.sudo_password || ''}
                                        onChange={(e) => setForm({...form, sudo_password: e.target.value})}
                                    />
                                </label>
                                {editing && hasStoredSudoPass && (
                                    <label className="checkbox-label">
                                        <input
                                            type="checkbox"
                                            checked={clearSudoPass}
                                            onChange={(e) => setClearSudoPass(e.target.checked)}
                                        />
                                        <span>Supprimer le mot de passe Sudo enregistré</span>
                                    </label>
                                )}

                                <label className="field">
                                    <span className="field-label">Mot de passe SSH (repli sans clé)</span>
                                    <input
                                        type={showSecrets ? 'text' : 'password'}
                                        autoComplete="new-password"
                                        disabled={clearSSHPass}
                                        placeholder={
                                            editing && hasStoredSSHPass
                                                ? '•••••••• (enregistré — laisser vide pour conserver)'
                                                : 'Optionnel (clé SSH recommandée)'
                                        }
                                        value={form.ssh_password || ''}
                                        onChange={(e) => setForm({...form, ssh_password: e.target.value})}
                                    />
                                </label>
                                {editing && hasStoredSSHPass && (
                                    <label className="checkbox-label">
                                        <input
                                            type="checkbox"
                                            checked={clearSSHPass}
                                            onChange={(e) => setClearSSHPass(e.target.checked)}
                                        />
                                        <span>Supprimer le mot de passe SSH enregistré</span>
                                    </label>
                                )}
                            </div>
                        )}
                    </div>
                </div>

                <div className="drawer-foot">
                    <label className="checkbox-label">
                        <input
                            type="checkbox"
                            checked={form.enabled !== false}
                            onChange={(e) => setForm({...form, enabled: e.target.checked})}
                        />
                        <span>Cible active</span>
                    </label>

                    <div className="header-actions">
                        <button type="button" className="btn btn-secondary" onClick={onClose}>
                            Annuler
                        </button>
                        <button type="submit" className="btn btn-primary" disabled={busy}>
                            {editing ? 'Enregistrer' : 'Ajouter la cible'}
                        </button>
                    </div>
                </div>
            </form>
        </div>
    );
}
