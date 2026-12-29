import {FormEvent, useCallback, useEffect, useMemo, useRef, useState} from 'react';
import './App.css';
import logo from './assets/pachingo.png';
import {
    ApplySecurityUpdates,
    ApplyUpdates,
    CancelOperation,
    CheckUpdates,
    DeleteTarget,
    DiscoverProxmox,
    ExportExcel,
    ExportExcelAs,
    GetAuditTail,
    GetConfigPath,
    GetExportsDir,
    GetGlobalSettings,
    ImportProxmoxTargets,
    ListTargets,
    OpenPath,
    ProbeTargetHostKey,
    RebootTargets,
    SaveGlobalSettings,
    ScanInventory,
    SelectConfigFile,
    TrustTargetHostKey,
    UpsertTargetWithSecrets,
} from '../wailsjs/go/main/App';
import {main, proxmox, sshx} from '../wailsjs/go/models';
import {EventsOn} from '../wailsjs/runtime/runtime';

type Target = {
    name: string;
    kind: string;
    host: string;
    user?: string;
    port?: number;
    private_key?: string;
    key_passphrase_enc?: string;
    password_enc?: string;
    sudo_password_enc?: string;
    jump_host?: string;
    package_manager?: string;
    tags?: string[];
    enabled?: boolean;
};

type HostResult = {
    name: string;
    kind: string;
    host: string;
    os?: string;
    updates?: { package: string; current_version: string; available_version: string; severity?: string }[];
    reboot_required: boolean;
    error?: string;
};

type HostInventory = {
    name: string;
    kind: string;
    host: string;
    os?: string;
    techs: { name: string; version: string; source: string; path?: string }[];
    error?: string;
};

type AuditEvent = {
    time: string;
    user: string;
    action: string;
    target?: string;
    success: boolean;
    detail?: string;
};

type Tab = 'targets' | 'patch' | 'inventory' | 'export';
type StatusTone = 'info' | 'success' | 'error' | 'busy';

type ConfirmDialogState =
    | { kind: 'delete'; targetName: string }
    | { kind: 'upgrade'; targetNames: string[]; securityOnly: boolean }
    | { kind: 'reboot'; targetNames: string[] }
    | null;

type HostKeyDialogState = {
    targetName: string;
    loading: boolean;
    info: sshx.HostKeyInfo | null;
    error: string;
    replaceMismatch: boolean;
} | null;

const HOST_VALID_RE = /^[a-zA-Z0-9.:-]+$/;
const USER_VALID_RE = /^[a-zA-Z_][a-zA-Z0-9._-]{0,62}\$?$/;

function formatAuditTime(iso: string): string {
    if (!iso) return '—';
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso;
    return d.toLocaleString('fr-FR', {
        day: '2-digit',
        month: '2-digit',
        year: 'numeric',
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
    });
}

function techBadgeClass(techName: string): string {
    const lower = techName.toLowerCase();
    if (lower.includes('angular') || lower.includes('nest')) return 'badge tech-angular';
    if (lower.includes('react')) return 'badge tech-react';
    if (lower.includes('vue') || lower.includes('nuxt')) return 'badge tech-vue';
    if (lower.includes('next')) return 'badge tech-next';
    if (lower.includes('django')) return 'badge tech-django';
    if (lower.includes('fastapi')) return 'badge tech-fastapi';
    if (lower.includes('flask')) return 'badge tech-flask';
    if (lower.includes('laravel') || lower.includes('symfony')) return 'badge tech-php';
    if (lower === 'go') return 'badge tech-go';
    if (lower.includes('docker')) return 'badge tech-docker';
    if (lower.includes('blazor') || lower.includes('net')) return 'badge tech-dotnet';
    return 'badge badge-cyan';
}

function consoleLineClass(line: string): string {
    const trimmed = line.trimStart();
    if (trimmed.startsWith('✓')) return 'console-line ok';
    if (trimmed.startsWith('✗')) return 'console-line err';
    if (trimmed.startsWith('⚠')) return 'console-line warn';
    if (trimmed.startsWith('→')) return 'console-line step';
    return 'console-line';
}

function parentDir(filePath: string): string {
    const idx = Math.max(filePath.lastIndexOf('/'), filePath.lastIndexOf('\\'));
    return idx > 0 ? filePath.slice(0, idx) : filePath;
}

function isHostKeyError(errText?: string): boolean {
    if (!errText) return false;
    const low = errText.toLowerCase();
    return low.includes('known_hosts') || low.includes('knownhosts') || low.includes('key is unknown') || low.includes('key mismatch');
}

/** Sélecteur de cibles activées avec filtres rapides (Tout, Aucun, VM, LXC, Tags). */
function TargetPicker({
    targets,
    selected,
    onChange,
    disabled,
}: {
    targets: Target[];
    selected: string[];
    onChange: (names: string[]) => void;
    disabled?: boolean;
}) {
    const enabled = useMemo(() => targets.filter((t) => t.enabled !== false), [targets]);
    const selectedSet = useMemo(() => new Set(selected), [selected]);

    const availableTags = useMemo(() => {
        const s = new Set<string>();
        for (const t of enabled) {
            for (const tag of t.tags ?? []) {
                if (tag) s.add(tag);
            }
        }
        return Array.from(s).slice(0, 6);
    }, [enabled]);

    function apply(kind: 'all' | 'none' | 'vm' | 'lxc') {
        if (kind === 'all') {
            onChange(enabled.map((t) => t.name));
            return;
        }
        if (kind === 'none') {
            onChange([]);
            return;
        }
        onChange(enabled.filter((t) => t.kind === kind).map((t) => t.name));
    }

    function selectByTag(tag: string) {
        onChange(enabled.filter((t) => (t.tags ?? []).includes(tag)).map((t) => t.name));
    }

    function toggle(name: string) {
        if (selectedSet.has(name)) {
            onChange(selected.filter((n) => n !== name));
            return;
        }
        onChange([...selected, name]);
    }

    return (
        <div className="picker-box">
            <div className="picker-top">
                <div className="filter-group">
                    <button type="button" className="ghost" disabled={disabled} onClick={() => apply('all')}>
                        Tout ({enabled.length})
                    </button>
                    <button type="button" className="ghost" disabled={disabled} onClick={() => apply('none')}>
                        Aucun
                    </button>
                    <button type="button" className="ghost" disabled={disabled} onClick={() => apply('vm')}>
                        VM
                    </button>
                    <button type="button" className="ghost" disabled={disabled} onClick={() => apply('lxc')}>
                        LXC
                    </button>
                    {availableTags.map((tag) => (
                        <button
                            key={tag}
                            type="button"
                            className="ghost"
                            disabled={disabled}
                            onClick={() => selectByTag(tag)}
                        >
                            #{tag}
                        </button>
                    ))}
                </div>
                <span className="picker-count">
                    {selected.length} / {enabled.length} sélectionnée{selected.length > 1 ? 's' : ''}
                </span>
            </div>
            {enabled.length === 0 ? (
                <p className="muted" style={{margin: 0}}>
                    Aucune cible activée dans la configuration.
                </p>
            ) : (
                <ul className="picker-list">
                    {enabled.map((t) => {
                        const isChecked = selectedSet.has(t.name);
                        return (
                            <li key={t.name}>
                                <label className={isChecked ? 'picker-item checked' : 'picker-item'}>
                                    <input
                                        type="checkbox"
                                        checked={isChecked}
                                        disabled={disabled}
                                        onChange={() => toggle(t.name)}
                                    />
                                    <strong>{t.name}</strong>
                                    <span className={t.kind === 'lxc' ? 'badge badge-lxc' : 'badge badge-vm'}>
                                        {t.kind}
                                    </span>
                                    <span className="muted mono">{t.host}</span>
                                </label>
                            </li>
                        );
                    })}
                </ul>
            )}
        </div>
    );
}

type TargetFormState = Target & {
    ssh_password?: string;
    sudo_password?: string;
    key_passphrase?: string;
};

const emptyForm: TargetFormState = {
    name: '',
    kind: 'vm',
    host: '',
    user: '',
    port: 22,
    private_key: '~/.ssh/id_ed25519',
    jump_host: '',
    package_manager: '',
    tags: [],
    enabled: true,
    ssh_password: '',
    sudo_password: '',
    key_passphrase: '',
};

const defaultGlobalSettings: main.GlobalSettings = {
    concurrency: 8,
    default_user: 'root',
    default_port: 22,
    connect_timeout: '10s',
    command_timeout: '5m',
    known_hosts: '~/.ssh/known_hosts',
    default_private_key: '~/.ssh/id_ed25519',
    jump_host: '',
    jump_user: '',
    jump_private_key: '',
    scan_roots: ['/var/www', '/opt', '/srv', '/app', '$HOME'],
};

function App() {
    const [tab, setTab] = useState<Tab>('targets');
    const [configPath, setConfigPath] = useState('');
    const [targets, setTargets] = useState<Target[]>([]);
    const [globalSettings, setGlobalSettings] = useState<main.GlobalSettings>(defaultGlobalSettings);
    const [scanRootsText, setScanRootsText] = useState('');
    const [showSettingsModal, setShowSettingsModal] = useState(false);

    const [form, setForm] = useState<TargetFormState>(emptyForm);
    const [editing, setEditing] = useState(false);
    const [hasStoredSSHPass, setHasStoredSSHPass] = useState(false);
    const [hasStoredSudoPass, setHasStoredSudoPass] = useState(false);
    const [hasStoredKeyPass, setHasStoredKeyPass] = useState(false);
    const [clearSSHPass, setClearSSHPass] = useState(false);
    const [clearSudoPass, setClearSudoPass] = useState(false);
    const [clearKeyPass, setClearKeyPass] = useState(false);
    const [showSecrets, setShowSecrets] = useState(false);

    const [busy, setBusy] = useState(false);
    const [status, setStatus] = useState('');
    const [statusTone, setStatusTone] = useState<StatusTone>('info');

    const [checks, setChecks] = useState<HostResult[]>([]);
    const [inventory, setInventory] = useState<HostInventory[]>([]);
    const [defaultExportsDir, setDefaultExportsDir] = useState('');
    const [exportPath, setExportPath] = useState('');
    const [exportWithCheck, setExportWithCheck] = useState(true);
    const [audit, setAudit] = useState<AuditEvent[]>([]);

    const [tagsInput, setTagsInput] = useState('');
    const [targetFilter, setTargetFilter] = useState<'all' | 'enabled' | 'vm' | 'lxc'>('all');
    const [targetSearch, setTargetSearch] = useState('');
    const [pkgSearch, setPkgSearch] = useState('');
    const [pkgOnlySecurity, setPkgOnlySecurity] = useState(false);
    const [invSearch, setInvSearch] = useState('');
    const [auditFilter, setAuditFilter] = useState<'all' | 'failures' | 'upgrade' | 'config'>('all');

    const [selectedPatchTarget, setSelectedPatchTarget] = useState<string | null>(null);
    const [consoleByTarget, setConsoleByTarget] = useState<Record<string, string>>({});
    const [patchSel, setPatchSel] = useState<string[]>([]);
    const [invSel, setInvSel] = useState<string[]>([]);

    const [confirmDialog, setConfirmDialog] = useState<ConfirmDialogState>(null);
    const [hostKeyDialog, setHostKeyDialog] = useState<HostKeyDialogState>(null);

    // Proxmox VE Discovery Modal state
    const [showProxmoxModal, setShowProxmoxModal] = useState(false);
    const [pveReq, setPveReq] = useState({
        base_url: 'https://10.0.0.2:8006',
        token_id: 'root@pam!pachingo',
        token_secret: '',
        insecure_skip_verify: false,
        only_running: true,
    });
    const [pveSSHUser, setPveSSHUser] = useState('deploy');
    const [pveSSHKey, setPveSSHKey] = useState('~/.ssh/id_ed25519');
    const [pveGuests, setPveGuests] = useState<(proxmox.Guest & { selected: boolean })[]>([]);

    const consoleRef = useRef<HTMLPreElement | null>(null);
    const selReady = useRef(false);

    const notify = useCallback((msg: string, tone: StatusTone = 'info') => {
        setStatus(msg);
        setStatusTone(tone);
    }, []);

    const refresh = useCallback(async () => {
        const [path, list, events, gs, expDir] = await Promise.all([
            GetConfigPath(),
            ListTargets(),
            GetAuditTail(60),
            GetGlobalSettings().catch(() => defaultGlobalSettings),
            GetExportsDir().catch(() => ''),
        ]);
        setConfigPath(path);
        setTargets(list ?? []);
        setAudit(events ?? []);
        setGlobalSettings(gs);
        setScanRootsText((gs.scan_roots ?? []).join(', '));
        setDefaultExportsDir(expDir);
    }, []);

    useEffect(() => {
        refresh().catch((e) => notify(String(e), 'error'));
    }, [refresh, notify]);

    useEffect(() => {
        const enabled = targets.filter((t) => t.enabled !== false).map((t) => t.name);
        if (!selReady.current) {
            if (targets.length === 0) return;
            setPatchSel(enabled);
            setInvSel(enabled);
            selReady.current = true;
            return;
        }
        const allowed = new Set(enabled);
        setPatchSel((cur) => cur.filter((n) => allowed.has(n)));
        setInvSel((cur) => cur.filter((n) => allowed.has(n)));
    }, [targets]);

    useEffect(() => {
        if (!('runtime' in window)) return;
        const off = EventsOn('patch:log', (payload: { target?: string; line?: string }) => {
            const target = payload?.target;
            const line = payload?.line ?? '';
            if (!target) return;
            setConsoleByTarget((prev) => ({
                ...prev,
                [target]: (prev[target] ? prev[target] + '\n' : '') + line,
            }));
            setSelectedPatchTarget((cur) => cur ?? target);
        });
        return () => {
            off();
        };
    }, []);

    useEffect(() => {
        if (consoleRef.current) {
            consoleRef.current.scrollTop = consoleRef.current.scrollHeight;
        }
    }, [consoleByTarget, selectedPatchTarget]);

    useEffect(() => {
        const onKey = (ev: KeyboardEvent) => {
            if (ev.key === 'Escape') {
                setConfirmDialog(null);
                setHostKeyDialog(null);
                setShowSettingsModal(false);
                setShowProxmoxModal(false);
            }
        };
        window.addEventListener('keydown', onKey);
        return () => window.removeEventListener('keydown', onKey);
    }, []);

    async function handleCancelOp() {
        try {
            const cancelled = await CancelOperation();
            if (cancelled) {
                notify('Opération interrompue par l’opérateur.', 'info');
            }
        } catch (e) {
            notify(String(e), 'error');
        }
    }

    async function pickConfig() {
        try {
            const path = await SelectConfigFile();
            if (path) {
                setConfigPath(path);
                selReady.current = false;
                await refresh();
                notify('Fichier de configuration chargé avec succès.', 'success');
            }
        } catch (e) {
            notify(String(e), 'error');
        }
    }

    async function onSaveGlobalSettings(e: FormEvent) {
        e.preventDefault();
        setBusy(true);
        try {
            const roots = scanRootsText
                .split(',')
                .map((r) => r.trim())
                .filter(Boolean);
            await SaveGlobalSettings(
                new main.GlobalSettings({
                    ...globalSettings,
                    concurrency: Number(globalSettings.concurrency) || 8,
                    default_port: Number(globalSettings.default_port) || 22,
                    scan_roots: roots,
                }),
            );
            setShowSettingsModal(false);
            await refresh();
            notify('Paramètres SSH & Bastion enregistrés.', 'success');
        } catch (err) {
            notify(String(err), 'error');
        } finally {
            setBusy(false);
        }
    }

    function startEdit(t: Target) {
        setEditing(true);
        setHasStoredSSHPass(Boolean(t.password_enc));
        setHasStoredSudoPass(Boolean(t.sudo_password_enc));
        setHasStoredKeyPass(Boolean(t.key_passphrase_enc));
        setClearSSHPass(false);
        setClearSudoPass(false);
        setClearKeyPass(false);
        setShowSecrets(false);
        setForm({
            ...emptyForm,
            ...t,
            port: t.port || 22,
            jump_host: t.jump_host || '',
            ssh_password: '',
            sudo_password: '',
            key_passphrase: '',
        });
        setTagsInput((t.tags ?? []).join(', '));
    }

    function startCreate() {
        setEditing(false);
        setHasStoredSSHPass(false);
        setHasStoredSudoPass(false);
        setHasStoredKeyPass(false);
        setClearSSHPass(false);
        setClearSudoPass(false);
        setClearKeyPass(false);
        setShowSecrets(false);
        setForm({...emptyForm});
        setTagsInput('');
    }

    async function onSave(e: FormEvent) {
        e.preventDefault();
        const hostTrimmed = form.host.trim();
        const userTrimmed = (form.user ?? '').trim();
        const portNum = Number(form.port) || 22;

        if (!hostTrimmed || hostTrimmed.startsWith('-') || !HOST_VALID_RE.test(hostTrimmed)) {
            notify('Hôte ou adresse IP invalide.', 'error');
            return;
        }
        if (portNum < 1 || portNum > 65535) {
            notify('Le port SSH doit être compris entre 1 et 65535.', 'error');
            return;
        }
        if (userTrimmed && !USER_VALID_RE.test(userTrimmed)) {
            notify("Nom d'utilisateur SSH invalide.", 'error');
            return;
        }

        setBusy(true);
        try {
            const tags = tagsInput
                .split(',')
                .map((s) => s.trim())
                .filter(Boolean);
            const enabled = form.enabled !== false;
            await UpsertTargetWithSecrets(
                {
                    name: form.name.trim(),
                    kind: form.kind,
                    host: hostTrimmed,
                    user: userTrimmed || undefined,
                    port: portNum,
                    private_key: form.private_key?.trim() || undefined,
                    jump_host: form.jump_host?.trim() || undefined,
                    package_manager: form.package_manager?.trim() || undefined,
                    tags,
                    enabled,
                },
                new main.TargetSecrets({
                    ssh_password: form.ssh_password?.trim() || '',
                    sudo_password: form.sudo_password?.trim() || '',
                    key_passphrase: form.key_passphrase?.trim() || '',
                    clear_ssh_password: clearSSHPass,
                    clear_sudo_password: clearSudoPass,
                    clear_key_passphrase: clearKeyPass,
                }),
            );
            notify(
                editing ? `Cible « ${form.name.trim()} » mise à jour.` : `Cible « ${form.name.trim()} » enregistrée.`,
                'success',
            );
            startCreate();
            await refresh();
        } catch (err) {
            notify(String(err), 'error');
        } finally {
            setBusy(false);
        }
    }

    async function executeDelete(name: string) {
        setConfirmDialog(null);
        setBusy(true);
        try {
            await DeleteTarget(name);
            if (editing && form.name === name) startCreate();
            notify(`Cible « ${name} » supprimée de la configuration.`, 'success');
            await refresh();
        } catch (err) {
            notify(String(err), 'error');
        } finally {
            setBusy(false);
        }
    }

    async function openHostKeyModal(targetName: string) {
        setHostKeyDialog({
            targetName,
            loading: true,
            info: null,
            error: '',
            replaceMismatch: false,
        });
        try {
            const info = await ProbeTargetHostKey(targetName);
            setHostKeyDialog((cur) => (cur ? {...cur, loading: false, info} : null));
        } catch (err) {
            setHostKeyDialog((cur) => (cur ? {...cur, loading: false, error: String(err)} : null));
        }
    }

    async function approveHostKey() {
        if (!hostKeyDialog?.info) return;
        const {targetName, info, replaceMismatch} = hostKeyDialog;
        setHostKeyDialog({...hostKeyDialog, loading: true, error: ''});
        try {
            const updated = await TrustTargetHostKey(targetName, info.fingerprint, replaceMismatch);
            setHostKeyDialog((cur) => (cur ? {...cur, loading: false, info: updated} : null));
            notify(`Empreinte SSH de « ${targetName} » enregistrée dans known_hosts.`, 'success');
            await refresh();
        } catch (err) {
            setHostKeyDialog((cur) => (cur ? {...cur, loading: false, error: String(err)} : null));
        }
    }

    async function runProxmoxDiscover(e: FormEvent) {
        e.preventDefault();
        setBusy(true);
        notify('Interrogation lecture seule du cluster Proxmox VE…', 'busy');
        try {
            const list = await DiscoverProxmox(new proxmox.DiscoverRequest(pveReq));
            const enriched = (list ?? []).map((g) => ({
                ...g,
                selected: Boolean(g.host),
            }));
            setPveGuests(enriched);
            notify(`${enriched.length} machine(s) VM/LXC découverte(s) sur Proxmox.`, 'success');
            await refresh();
        } catch (err) {
            notify(String(err), 'error');
        } finally {
            setBusy(false);
        }
    }

    async function runProxmoxImport() {
        const chosen = pveGuests.filter((g) => g.selected && g.host.trim() !== '');
        if (chosen.length === 0) {
            notify('Sélectionnez au moins un invité Proxmox disposant d’une adresse IP.', 'error');
            return;
        }
        setBusy(true);
        try {
            const count = await ImportProxmoxTargets(
                chosen.map((g) => new proxmox.Guest(g)),
                pveSSHUser,
                pveSSHKey,
            );
            setShowProxmoxModal(false);
            setPveGuests([]);
            selReady.current = false;
            await refresh();
            notify(`${count} cible(s) Proxmox importée(s) dans le YAML.`, 'success');
        } catch (err) {
            notify(String(err), 'error');
        } finally {
            setBusy(false);
        }
    }

    function selectedHosts(names: string[]) {
        const wanted = new Set(names);
        return targets.filter((t) => t.enabled !== false && wanted.has(t.name));
    }

    async function runCheck() {
        if (patchSel.length === 0) {
            notify('Sélectionnez au moins une cible à vérifier.', 'error');
            return;
        }
        setBusy(true);
        notify(`Vérification dry-run en cours sur ${patchSel.length} cible(s)…`, 'busy');
        setConsoleByTarget({});
        const placeholders = selectedHosts(patchSel).map((t) => ({
            name: t.name,
            kind: t.kind,
            host: t.host,
            updates: [],
            reboot_required: false,
        }));
        setChecks(placeholders);
        if (placeholders[0]) setSelectedPatchTarget(placeholders[0].name);
        try {
            const res = await CheckUpdates(patchSel);
            const list = res ?? [];
            setChecks(list);
            const errCount = list.filter((r) => Boolean(r.error)).length;
            const totalUpd = list.reduce((acc, r) => acc + (r.updates?.length ?? 0), 0);
            const secUpd = list.reduce(
                (acc, r) => acc + (r.updates ?? []).filter((u) => u.severity === 'security').length,
                0,
            );
            notify(
                errCount > 0
                    ? `Check terminé avec ${errCount} erreur(s) — ${totalUpd} paquet(s) dont ${secUpd} de sécurité.`
                    : `Check terminé — ${totalUpd} paquet(s) disponible(s) dont ${secUpd} correctif(s) de sécurité.`,
                errCount > 0 ? 'error' : 'success',
            );
            await refresh();
        } catch (err) {
            notify(String(err), 'error');
        } finally {
            setBusy(false);
        }
    }

    function promptUpgrade(securityOnly: boolean) {
        if (patchSel.length === 0) {
            notify('Sélectionnez au moins une cible à mettre à jour.', 'error');
            return;
        }
        setConfirmDialog({kind: 'upgrade', targetNames: [...patchSel], securityOnly});
    }

    async function executeUpgrade(targetNames: string[], securityOnly: boolean) {
        setConfirmDialog(null);
        setBusy(true);
        notify(
            securityOnly
                ? `Application des correctifs de sécurité sur ${targetNames.length} cible(s)…`
                : `Application complète des mises à jour sur ${targetNames.length} cible(s)…`,
            'busy',
        );
        setConsoleByTarget({});
        const placeholders = selectedHosts(targetNames).map((t) => ({
            name: t.name,
            kind: t.kind,
            host: t.host,
            updates: [],
            reboot_required: false,
        }));
        setChecks(placeholders);
        if (placeholders[0]) setSelectedPatchTarget(placeholders[0].name);
        try {
            const fn = securityOnly ? ApplySecurityUpdates : ApplyUpdates;
            const res = await fn(true, targetNames);
            const list = res ?? [];
            setChecks(list);
            const errCount = list.filter((r) => Boolean(r.error)).length;
            notify(
                errCount > 0
                    ? `Upgrade terminé avec ${errCount} erreur(s). Consultez la console SSH.`
                    : `Upgrade ${securityOnly ? 'sécurité ' : ''}appliqué avec succès sur ${list.length} cible(s).`,
                errCount > 0 ? 'error' : 'success',
            );
            await refresh();
        } catch (err) {
            notify(String(err), 'error');
        } finally {
            setBusy(false);
        }
    }

    async function executeReboot(targetNames: string[]) {
        setConfirmDialog(null);
        setBusy(true);
        notify(`Envoi de l'ordre de redémarrage sur ${targetNames.length} cible(s)…`, 'busy');
        if (targetNames[0]) setSelectedPatchTarget(targetNames[0]);
        try {
            const res = await RebootTargets(true, targetNames);
            const list = res ?? [];
            const byName = new Map(list.map((r) => [r.name, r]));
            setChecks((prev) =>
                prev.map((c) => {
                    const rb = byName.get(c.name);
                    if (!rb) return c;
                    return {
                        ...c,
                        reboot_required: rb.error ? c.reboot_required : false,
                        error: rb.error || c.error,
                    };
                }),
            );
            const errCount = list.filter((r) => Boolean(r.error)).length;
            notify(
                errCount > 0
                    ? `Redémarrage terminé avec ${errCount} erreur(s).`
                    : `Redémarrage programmé sur ${list.length} machine(s) (coupure SSH en cours).`,
                errCount > 0 ? 'error' : 'success',
            );
            await refresh();
        } catch (err) {
            notify(String(err), 'error');
        } finally {
            setBusy(false);
        }
    }

    async function runInventory() {
        if (invSel.length === 0) {
            notify('Sélectionnez au moins une cible à scanner.', 'error');
            return;
        }
        setBusy(true);
        notify(`Scan d'inventaire groupé en cours sur ${invSel.length} cible(s)…`, 'busy');
        try {
            const res = await ScanInventory(invSel);
            const list = res ?? [];
            setInventory(list);
            const detected = list.reduce((acc, h) => acc + (h.techs?.length ?? 0), 0);
            notify(`Inventaire terminé — ${detected} composant(s) détecté(s).`, 'success');
            await refresh();
        } catch (err) {
            notify(String(err), 'error');
        } finally {
            setBusy(false);
        }
    }

    async function runExport(pickLocation: boolean) {
        setBusy(true);
        notify(
            pickLocation
                ? "Choix de l'emplacement d'enregistrement…"
                : 'Génération du rapport Excel sécurisé…',
            'busy',
        );
        try {
            const path = pickLocation
                ? await ExportExcelAs(exportWithCheck)
                : await ExportExcel(exportWithCheck);
            if (!path) {
                setStatus('');
                return;
            }
            setExportPath(path);
            notify(`Rapport Excel enregistré : ${path}`, 'success');
            await refresh();
        } catch (err) {
            notify(String(err), 'error');
        } finally {
            setBusy(false);
        }
    }

    async function handleOpenExport(path: string) {
        try {
            await OpenPath(path);
        } catch (err) {
            notify(String(err), 'error');
        }
    }

    async function copyConsole() {
        if (!selectedPatchTarget) return;
        const text = consoleByTarget[selectedPatchTarget];
        if (!text) return;
        try {
            await navigator.clipboard.writeText(text);
            notify(`Sortie console de « ${selectedPatchTarget} » copiée.`, 'success');
        } catch {
            notify('Impossible de copier dans le presse-papiers.', 'error');
        }
    }

    function clearConsole() {
        if (!selectedPatchTarget) return;
        setConsoleByTarget((prev) => ({...prev, [selectedPatchTarget]: ''}));
    }

    // Metrics
    const enabledCount = useMemo(() => targets.filter((t) => t.enabled !== false).length, [targets]);
    const vmCount = useMemo(() => targets.filter((t) => t.kind === 'vm').length, [targets]);
    const lxcCount = useMemo(() => targets.filter((t) => t.kind === 'lxc').length, [targets]);
    const protectedSecretsCount = useMemo(
        () =>
            targets.filter((t) =>
                Boolean(t.password_enc || t.sudo_password_enc || t.key_passphrase_enc),
            ).length,
        [targets],
    );

    const filteredTargets = useMemo(() => {
        const q = targetSearch.trim().toLowerCase();
        return targets.filter((t) => {
            if (targetFilter === 'enabled' && t.enabled === false) return false;
            if (targetFilter === 'vm' && t.kind !== 'vm') return false;
            if (targetFilter === 'lxc' && t.kind !== 'lxc') return false;
            if (!q) return true;
            const hay = `${t.name} ${t.host} ${t.user ?? ''} ${t.jump_host ?? ''} ${(t.tags ?? []).join(' ')}`.toLowerCase();
            return hay.includes(q);
        });
    }, [targets, targetFilter, targetSearch]);

    const totalUpdatesCount = useMemo(
        () => checks.reduce((acc, c) => acc + (c.updates?.length ?? 0), 0),
        [checks],
    );
    const securityUpdatesCount = useMemo(
        () =>
            checks.reduce(
                (acc, c) => acc + (c.updates ?? []).filter((u) => u.severity === 'security').length,
                0,
            ),
        [checks],
    );
    const rebootCount = useMemo(() => checks.filter((c) => c.reboot_required).length, [checks]);
    const patchErrorCount = useMemo(() => checks.filter((c) => Boolean(c.error)).length, [checks]);

    const flatUpdates = useMemo(() => {
        const q = pkgSearch.trim().toLowerCase();
        return checks.flatMap((c) =>
            (c.updates ?? [])
                .filter((u) => {
                    if (pkgOnlySecurity && u.severity !== 'security') return false;
                    if (!q) return true;
                    return (
                        c.name.toLowerCase().includes(q) ||
                        u.package.toLowerCase().includes(q) ||
                        u.available_version.toLowerCase().includes(q)
                    );
                })
                .map((u) => ({host: c.name, ...u})),
        );
    }, [checks, pkgSearch, pkgOnlySecurity]);

    const totalTechsCount = useMemo(
        () => inventory.reduce((acc, h) => acc + (h.techs?.length ?? 0), 0),
        [inventory],
    );

    const filteredInventory = useMemo(() => {
        const q = invSearch.trim().toLowerCase();
        if (!q) return inventory;
        return inventory
            .map((h) => {
                if (h.name.toLowerCase().includes(q) || (h.error && h.error.toLowerCase().includes(q))) {
                    return h;
                }
                const matchingTechs = h.techs.filter((t) =>
                    `${t.name} ${t.version} ${t.source} ${t.path ?? ''}`.toLowerCase().includes(q),
                );
                if (matchingTechs.length === 0) return null;
                return {...h, techs: matchingTechs};
            })
            .filter((h): h is HostInventory => h !== null);
    }, [inventory, invSearch]);

    const filteredAudit = useMemo(() => {
        return [...audit].reverse().filter((e) => {
            if (auditFilter === 'failures') return !e.success;
            if (auditFilter === 'upgrade') return e.action.startsWith('upgrade');
            if (auditFilter === 'config') return e.action.startsWith('config') || e.action.startsWith('hostkey') || e.action.startsWith('proxmox');
            return true;
        });
    }, [audit, auditFilter]);

    const activeConsoleText = selectedPatchTarget ? consoleByTarget[selectedPatchTarget] ?? '' : '';

    return (
        <div className="app-shell">
            <header className="top-bar">
                <div className="top-inner">
                    <div className="brand-block">
                        <div className="logo-frame">
                            <img className="logo" src={logo} alt="Logo PachinGo" />
                        </div>
                        <div className="brand-copy">
                            <div className="brand-row">
                                <p className="brand">
                                    Pachin<span className="brand-go">Go</span>
                                </p>
                                <span className="led-pill" title="StrictHostKeyChecking, Bastion & AES-256-GCM">
                                    <span className="led-dot" />
                                    SSH Durci
                                </span>
                            </div>
                            <p className="sub">Patch management &amp; inventaire multi-stack — VM / LXC / Proxmox</p>
                        </div>
                    </div>

                    <nav className="nav" aria-label="Sections principales">
                        <button
                            type="button"
                            className={tab === 'targets' ? 'nav-btn active' : 'nav-btn'}
                            onClick={() => setTab('targets')}
                        >
                            Cibles
                            <span className="nav-count">{targets.length}</span>
                        </button>
                        <button
                            type="button"
                            className={tab === 'patch' ? 'nav-btn active' : 'nav-btn'}
                            onClick={() => setTab('patch')}
                        >
                            Patch
                            {totalUpdatesCount > 0 && <span className="nav-count">{totalUpdatesCount}</span>}
                        </button>
                        <button
                            type="button"
                            className={tab === 'inventory' ? 'nav-btn active' : 'nav-btn'}
                            onClick={() => setTab('inventory')}
                        >
                            Inventaire
                            {totalTechsCount > 0 && <span className="nav-count">{totalTechsCount}</span>}
                        </button>
                        <button
                            type="button"
                            className={tab === 'export' ? 'nav-btn active' : 'nav-btn'}
                            onClick={() => setTab('export')}
                        >
                            Export &amp; Audit
                        </button>
                    </nav>
                </div>
            </header>

            <div className="workspace">
                <div className="context-strip">
                    <div className="config-pill-group">
                        <span className="config-label">YAML</span>
                        <code className="config-path" title={configPath}>
                            {configPath || 'Chargement…'}
                        </code>
                        <button type="button" className="ghost" disabled={busy} onClick={pickConfig}>
                            Changer…
                        </button>
                        <button
                            type="button"
                            className="ghost"
                            disabled={busy}
                            onClick={() => setShowSettingsModal(true)}
                        >
                            Paramètres SSH &amp; Bastion…
                        </button>
                    </div>
                    <div className="security-badges">
                        {globalSettings.jump_host && (
                            <span className="sec-chip" title={`Bastion global: ${globalSettings.jump_host}`}>
                                Bastion : {globalSettings.jump_host}
                            </span>
                        )}
                        <span className="sec-chip emerald">known_hosts SHA-256</span>
                        <span className="sec-chip">AES-256-GCM</span>
                    </div>
                </div>

                {status ? (
                    <div className={`status-banner ${statusTone}`} role="status">
                        <div className="status-content">
                            {busy && <span className="spinner" aria-hidden="true" />}
                            <span>{status}</span>
                        </div>
                        <div className="btn-row">
                            {busy ? (
                                <button type="button" className="danger sm" onClick={handleCancelOp}>
                                    Stop / Annuler
                                </button>
                            ) : (
                                <button
                                    type="button"
                                    className="status-close"
                                    aria-label="Fermer la notification"
                                    onClick={() => setStatus('')}
                                >
                                    ×
                                </button>
                            )}
                        </div>
                    </div>
                ) : null}

                <main>
                    {tab === 'targets' && (
                        <section className="panel">
                            <div className="panel-head">
                                <div>
                                    <h1>Parc de cibles SSH</h1>
                                    <p className="lead">
                                        Gérez vos VM et LXC, importez automatiquement depuis un cluster Proxmox VE, et
                                        approuvez les empreintes `known_hosts` en SHA-256.
                                    </p>
                                </div>
                                <div className="btn-row">
                                    <button
                                        type="button"
                                        className="secondary"
                                        disabled={busy}
                                        onClick={() => setShowProxmoxModal(true)}
                                    >
                                        Importer Proxmox VE…
                                    </button>
                                    <button type="button" onClick={startCreate}>
                                        + Nouvelle cible
                                    </button>
                                </div>
                            </div>

                            <div className="kpi-grid">
                                <div className="kpi-card">
                                    <span className="kpi-label">Total configuré</span>
                                    <span className="kpi-value">{targets.length}</span>
                                    <span className="kpi-sub">Hôtes déclarés dans le YAML</span>
                                </div>
                                <div className="kpi-card emerald">
                                    <span className="kpi-label">Cibles actives</span>
                                    <span className="kpi-value">{enabledCount}</span>
                                    <span className="kpi-sub">Prêtes pour check &amp; inventaire</span>
                                </div>
                                <div className="kpi-card cyan">
                                    <span className="kpi-label">Topologie VM / LXC</span>
                                    <span className="kpi-value">
                                        {vmCount} / {lxcCount}
                                    </span>
                                    <span className="kpi-sub">Machines virtuelles vs conteneurs</span>
                                </div>
                                <div className="kpi-card">
                                    <span className="kpi-label">Cibles avec secrets</span>
                                    <span className="kpi-value">{protectedSecretsCount}</span>
                                    <span className="kpi-sub">Clé / Sudo / SSH séparés &amp; chiffrés</span>
                                </div>
                            </div>

                            <div className="split">
                                <div className="table-card">
                                    <div className="table-card-head">
                                        <div className="filter-group">
                                            {(
                                                [
                                                    ['all', 'Toutes'],
                                                    ['enabled', 'Actives'],
                                                    ['vm', 'VM'],
                                                    ['lxc', 'LXC'],
                                                ] as const
                                            ).map(([key, label]) => (
                                                <button
                                                    key={key}
                                                    type="button"
                                                    className={targetFilter === key ? 'ghost active' : 'ghost'}
                                                    onClick={() => setTargetFilter(key)}
                                                >
                                                    {label}
                                                </button>
                                            ))}
                                        </div>
                                        <input
                                            className="search-input"
                                            type="search"
                                            placeholder="Rechercher nom, IP, bastion, tag…"
                                            value={targetSearch}
                                            onChange={(e) => setTargetSearch(e.target.value)}
                                        />
                                    </div>
                                    <div className="table-wrap">
                                        <table>
                                            <thead>
                                                <tr>
                                                    <th>Cible</th>
                                                    <th>Type</th>
                                                    <th>Connexion</th>
                                                    <th>Authentification</th>
                                                    <th className="actions">Actions</th>
                                                </tr>
                                            </thead>
                                            <tbody>
                                                {filteredTargets.length === 0 ? (
                                                    <tr>
                                                        <td colSpan={5} className="empty-cell">
                                                            {targets.length === 0
                                                                ? 'Aucune cible configurée — ajoutez-en une ou importez depuis Proxmox VE.'
                                                                : 'Aucune cible ne correspond à votre filtre.'}
                                                        </td>
                                                    </tr>
                                                ) : (
                                                    filteredTargets.map((t) => {
                                                        const isActive = t.enabled !== false;
                                                        const hasKey = Boolean(t.private_key);
                                                        const hasKeyPass = Boolean(t.key_passphrase_enc);
                                                        const hasSudo = Boolean(t.sudo_password_enc);
                                                        const hasSSHPass = Boolean(t.password_enc);
                                                        return (
                                                            <tr key={t.name} className={isActive ? '' : 'row-disabled'}>
                                                                <td>
                                                                    <div className="host-cell">
                                                                        <span
                                                                            className={
                                                                                isActive ? 'state-dot' : 'state-dot off'
                                                                            }
                                                                            title={isActive ? 'Activée' : 'Désactivée'}
                                                                        />
                                                                        <span>{t.name}</span>
                                                                    </div>
                                                                    {(t.tags?.length ?? 0) > 0 && (
                                                                        <div className="tag-list">
                                                                            {(t.tags ?? []).map((tag) => (
                                                                                <span key={tag} className="tag-chip">
                                                                                    {tag}
                                                                                </span>
                                                                            ))}
                                                                        </div>
                                                                    )}
                                                                </td>
                                                                <td>
                                                                    <span
                                                                        className={
                                                                            t.kind === 'lxc'
                                                                                ? 'badge badge-lxc'
                                                                                : 'badge badge-vm'
                                                                        }
                                                                    >
                                                                        {t.kind}
                                                                    </span>
                                                                    {t.package_manager && (
                                                                        <div style={{marginTop: '0.25rem'}}>
                                                                            <span className="badge badge-neutral mono">
                                                                                {t.package_manager}
                                                                            </span>
                                                                        </div>
                                                                    )}
                                                                </td>
                                                                <td className="mono">
                                                                    <div>
                                                                        {t.user ? `${t.user}@` : ''}
                                                                        {t.host}
                                                                        {t.port && t.port !== 22 ? `:${t.port}` : ''}
                                                                    </div>
                                                                    {t.jump_host && (
                                                                        <div className="muted" style={{fontSize: '0.73rem'}}>
                                                                            via {t.jump_host}
                                                                        </div>
                                                                    )}
                                                                </td>
                                                                <td>
                                                                    <div className="tag-list" style={{marginTop: 0}}>
                                                                        {hasKey && (
                                                                            <span className="badge badge-ok">
                                                                                {hasKeyPass ? 'Clé + Passphrase' : 'Clé SSH'}
                                                                            </span>
                                                                        )}
                                                                        {hasSudo && (
                                                                            <span className="badge badge-cyan">
                                                                                Sudo dédié
                                                                            </span>
                                                                        )}
                                                                        {hasSSHPass && (
                                                                            <span className="badge badge-warn">
                                                                                Pass SSH
                                                                            </span>
                                                                        )}
                                                                        {!hasKey && !hasSudo && !hasSSHPass && (
                                                                            <span className="badge badge-neutral">
                                                                                Agent / Défaut
                                                                            </span>
                                                                        )}
                                                                    </div>
                                                                </td>
                                                                <td className="actions">
                                                                    <div className="actions-inner">
                                                                        <button
                                                                            type="button"
                                                                            className="ghost"
                                                                            title="Inspecter ou approuver l'empreinte SSH SHA-256"
                                                                            onClick={() => openHostKeyModal(t.name)}
                                                                        >
                                                                            Clé SSH
                                                                        </button>
                                                                        <button
                                                                            type="button"
                                                                            className="secondary sm"
                                                                            onClick={() => startEdit(t)}
                                                                        >
                                                                            Éditer
                                                                        </button>
                                                                        <button
                                                                            type="button"
                                                                            className="danger"
                                                                            onClick={() =>
                                                                                setConfirmDialog({
                                                                                    kind: 'delete',
                                                                                    targetName: t.name,
                                                                                })
                                                                            }
                                                                        >
                                                                            Suppr.
                                                                        </button>
                                                                    </div>
                                                                </td>
                                                            </tr>
                                                        );
                                                    })
                                                )}
                                            </tbody>
                                        </table>
                                    </div>
                                </div>

                                <form className="form-card" onSubmit={onSave}>
                                    <div className="form-card-head">
                                        <h2>{editing ? `Modifier « ${form.name} »` : 'Ajouter une cible'}</h2>
                                        {editing && (
                                            <button type="button" className="ghost" onClick={startCreate}>
                                                Annuler
                                            </button>
                                        )}
                                    </div>

                                    <label className="field">
                                        Nom unique
                                        <input
                                            required
                                            placeholder="ex. web-prod-01"
                                            value={form.name}
                                            disabled={editing}
                                            onChange={(e) => setForm({...form, name: e.target.value})}
                                        />
                                    </label>

                                    <div className="form-grid-2">
                                        <label className="field">
                                            Type d&apos;hôte
                                            <select
                                                value={form.kind}
                                                onChange={(e) => setForm({...form, kind: e.target.value})}
                                            >
                                                <option value="vm">VM (QEMU / KVM)</option>
                                                <option value="lxc">LXC (Conteneur)</option>
                                            </select>
                                        </label>
                                        <label className="field">
                                            Gestionnaire de paquets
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

                                    <div className="form-grid-host">
                                        <label className="field">
                                            Hôte / Adresse IP
                                            <input
                                                required
                                                placeholder="10.0.0.11 ou srv.lan"
                                                value={form.host}
                                                onChange={(e) => setForm({...form, host: e.target.value})}
                                            />
                                        </label>
                                        <label className="field">
                                            Port SSH
                                            <input
                                                type="number"
                                                min={1}
                                                max={65535}
                                                value={form.port || 22}
                                                onChange={(e) =>
                                                    setForm({...form, port: Number(e.target.value)})
                                                }
                                            />
                                        </label>
                                    </div>

                                    <div className="form-grid-2">
                                        <label className="field">
                                            Utilisateur SSH
                                            <input
                                                placeholder="deploy / root"
                                                value={form.user || ''}
                                                onChange={(e) => setForm({...form, user: e.target.value})}
                                            />
                                        </label>
                                        <label className="field">
                                            Bastion / ProxyJump (optionnel)
                                            <input
                                                placeholder="ops@bastion.lan:22"
                                                value={form.jump_host || ''}
                                                onChange={(e) =>
                                                    setForm({...form, jump_host: e.target.value})
                                                }
                                            />
                                        </label>
                                    </div>

                                    <label className="field">
                                        Clé privée SSH
                                        <input
                                            placeholder="~/.ssh/id_ed25519"
                                            value={form.private_key || ''}
                                            onChange={(e) => setForm({...form, private_key: e.target.value})}
                                        />
                                    </label>

                                    <div className="secret-box">
                                        <div className="picker-top">
                                            <strong style={{fontSize: '0.82rem'}}>
                                                Secrets séparés (AES-256-GCM)
                                            </strong>
                                            <button
                                                type="button"
                                                className="ghost"
                                                onClick={() => setShowSecrets((v) => !v)}
                                            >
                                                {showSecrets ? 'Masquer' : 'Afficher'}
                                            </button>
                                        </div>

                                        <label className="field">
                                            <span>Passphrase de clé privée (si clé chiffrée)</span>
                                            <input
                                                type={showSecrets ? 'text' : 'password'}
                                                autoComplete="new-password"
                                                disabled={clearKeyPass}
                                                placeholder={
                                                    editing && hasStoredKeyPass
                                                        ? '•••••••• (passphrase enregistrée)'
                                                        : 'Vide si clé sans passphrase'
                                                }
                                                value={form.key_passphrase || ''}
                                                onChange={(e) =>
                                                    setForm({...form, key_passphrase: e.target.value})
                                                }
                                            />
                                        </label>
                                        {editing && hasStoredKeyPass && (
                                            <label className="check-row">
                                                <input
                                                    type="checkbox"
                                                    checked={clearKeyPass}
                                                    onChange={(e) => setClearKeyPass(e.target.checked)}
                                                />
                                                Supprimer la passphrase de clé enregistrée
                                            </label>
                                        )}

                                        <label className="field">
                                            <span>Secret sudo dédié (`sudo_password_enc`)</span>
                                            <input
                                                type={showSecrets ? 'text' : 'password'}
                                                autoComplete="new-password"
                                                disabled={clearSudoPass}
                                                placeholder={
                                                    editing && hasStoredSudoPass
                                                        ? '•••••••• (secret sudo enregistré)'
                                                        : 'Pour sudo -S sans activer le pass SSH'
                                                }
                                                value={form.sudo_password || ''}
                                                onChange={(e) =>
                                                    setForm({...form, sudo_password: e.target.value})
                                                }
                                            />
                                        </label>
                                        {editing && hasStoredSudoPass && (
                                            <label className="check-row">
                                                <input
                                                    type="checkbox"
                                                    checked={clearSudoPass}
                                                    onChange={(e) => setClearSudoPass(e.target.checked)}
                                                />
                                                Supprimer le secret sudo enregistré
                                            </label>
                                        )}

                                        <label className="field">
                                            <span>Mot de passe de connexion SSH (repli `password_enc`)</span>
                                            <input
                                                type={showSecrets ? 'text' : 'password'}
                                                autoComplete="new-password"
                                                disabled={clearSSHPass}
                                                placeholder={
                                                    editing && hasStoredSSHPass
                                                        ? '•••••••• (mot de passe SSH enregistré)'
                                                        : 'Déconseillé si clé SSH disponible'
                                                }
                                                value={form.ssh_password || ''}
                                                onChange={(e) =>
                                                    setForm({...form, ssh_password: e.target.value})
                                                }
                                            />
                                        </label>
                                        {editing && hasStoredSSHPass && (
                                            <label className="check-row">
                                                <input
                                                    type="checkbox"
                                                    checked={clearSSHPass}
                                                    onChange={(e) => setClearSSHPass(e.target.checked)}
                                                />
                                                Supprimer le mot de passe SSH enregistré
                                            </label>
                                        )}
                                    </div>

                                    <label className="field">
                                        Tags (virgules)
                                        <input
                                            placeholder="prod, web, proxmox"
                                            value={tagsInput}
                                            onChange={(e) => setTagsInput(e.target.value)}
                                        />
                                    </label>

                                    <label className="check-row">
                                        <input
                                            type="checkbox"
                                            checked={form.enabled !== false}
                                            onChange={(e) => setForm({...form, enabled: e.target.checked})}
                                        />
                                        Cible activée
                                    </label>

                                    <button type="submit" disabled={busy}>
                                        {editing ? 'Mettre à jour la cible' : 'Enregistrer dans le YAML'}
                                    </button>
                                </form>
                            </div>
                        </section>
                    )}

                    {tab === 'patch' && (
                        <section className="panel">
                            <div className="panel-head">
                                <div>
                                    <h1>Patch Management &amp; Correctifs CVE</h1>
                                    <p className="lead">
                                        Distinguez les correctifs de sécurité des mises à jour standard. Aucun
                                        redémarrage n&apos;est automatique : les machines marquées{' '}
                                        <strong>Reboot Requis</strong> se redémarrent à la demande après confirmation.
                                    </p>
                                </div>
                                <div className="btn-row">
                                    <button type="button" disabled={busy} onClick={runCheck}>
                                        Vérifier (Dry-Run)
                                    </button>
                                    <button
                                        type="button"
                                        className="emerald"
                                        disabled={busy}
                                        onClick={() => promptUpgrade(true)}
                                    >
                                        Patchs Sécurité uniquement…
                                    </button>
                                    <button
                                        type="button"
                                        className="warn"
                                        disabled={busy}
                                        onClick={() => promptUpgrade(false)}
                                    >
                                        Tout mettre à jour…
                                    </button>
                                    {rebootCount > 0 && (
                                        <button
                                            type="button"
                                            className="danger-solid"
                                            disabled={busy}
                                            onClick={() =>
                                                setConfirmDialog({
                                                    kind: 'reboot',
                                                    targetNames: checks
                                                        .filter((c) => c.reboot_required)
                                                        .map((c) => c.name),
                                                })
                                            }
                                        >
                                            Redémarrer requis ({rebootCount})…
                                        </button>
                                    )}
                                </div>
                            </div>

                            <TargetPicker
                                targets={targets}
                                selected={patchSel}
                                onChange={setPatchSel}
                                disabled={busy}
                            />

                            {checks.length > 0 && (
                                <div className="kpi-grid">
                                    <div className="kpi-card">
                                        <span className="kpi-label">Paquets totaux</span>
                                        <span className="kpi-value">{totalUpdatesCount}</span>
                                        <span className="kpi-sub">Sur {checks.length} cible(s)</span>
                                    </div>
                                    <div className={securityUpdatesCount > 0 ? 'kpi-card danger' : 'kpi-card emerald'}>
                                        <span className="kpi-label">Correctifs Sécurité</span>
                                        <span className="kpi-value">{securityUpdatesCount}</span>
                                        <span className="kpi-sub">Sources `-security` / advisories</span>
                                    </div>
                                    <div className={rebootCount > 0 ? 'kpi-card amber' : 'kpi-card emerald'}>
                                        <span className="kpi-label">Redémarrage requis</span>
                                        <span className="kpi-value">{rebootCount}</span>
                                        <span className="kpi-sub">Hôte(s) post-patching</span>
                                    </div>
                                    <div className={patchErrorCount > 0 ? 'kpi-card danger' : 'kpi-card emerald'}>
                                        <span className="kpi-label">Erreurs SSH / PM</span>
                                        <span className="kpi-value">{patchErrorCount}</span>
                                        <span className="kpi-sub">Flux filtrés &amp; journalisés</span>
                                    </div>
                                </div>
                            )}

                            <div className="patch-split">
                                <div className="table-card">
                                    <div className="table-card-head">
                                        <h2>État par hôte</h2>
                                        <span className="muted" style={{fontSize: '0.8rem'}}>
                                            Cliquez une ligne pour voir sa console SSH
                                        </span>
                                    </div>
                                    <div className="table-wrap">
                                        <table>
                                            <thead>
                                                <tr>
                                                    <th>Cible</th>
                                                    <th>Système</th>
                                                    <th>Updates</th>
                                                    <th>Reboot</th>
                                                    <th>Statut</th>
                                                </tr>
                                            </thead>
                                            <tbody>
                                                {checks.length === 0 ? (
                                                    <tr>
                                                        <td colSpan={5} className="empty-cell">
                                                            Lancez une vérification Dry-Run pour inspecter vos hôtes.
                                                        </td>
                                                    </tr>
                                                ) : (
                                                    checks.map((c) => {
                                                        const count = c.updates?.length ?? 0;
                                                        const secCount = (c.updates ?? []).filter(
                                                            (u) => u.severity === 'security',
                                                        ).length;
                                                        return (
                                                            <tr
                                                                key={c.name}
                                                                className={
                                                                    selectedPatchTarget === c.name
                                                                        ? 'row-selected'
                                                                        : 'row-clickable'
                                                                }
                                                                onClick={() => setSelectedPatchTarget(c.name)}
                                                            >
                                                                <td>
                                                                    <div className="host-cell">
                                                                        <span>{c.name}</span>
                                                                        <span
                                                                            className={
                                                                                c.kind === 'lxc'
                                                                                    ? 'badge badge-lxc'
                                                                                    : 'badge badge-vm'
                                                                            }
                                                                        >
                                                                            {c.kind}
                                                                        </span>
                                                                    </div>
                                                                </td>
                                                                <td>{c.os || '—'}</td>
                                                                <td>
                                                                    {c.error ? (
                                                                        <span className="muted">—</span>
                                                                    ) : count === 0 ? (
                                                                        <span className="badge badge-ok">À jour</span>
                                                                    ) : (
                                                                        <div className="tag-list" style={{marginTop: 0}}>
                                                                            <span className="badge badge-cyan">
                                                                                {count} total
                                                                            </span>
                                                                            {secCount > 0 && (
                                                                                <span className="badge badge-err">
                                                                                    {secCount} sécu
                                                                                </span>
                                                                            )}
                                                                        </div>
                                                                    )}
                                                                </td>
                                                                <td>
                                                                    {c.reboot_required ? (
                                                                        <div className="tag-list" style={{marginTop: 0}}>
                                                                            <span className="badge badge-warn">Requis</span>
                                                                            <button
                                                                                type="button"
                                                                                className="danger"
                                                                                disabled={busy}
                                                                                onClick={(ev) => {
                                                                                    ev.stopPropagation();
                                                                                    setConfirmDialog({
                                                                                        kind: 'reboot',
                                                                                        targetNames: [c.name],
                                                                                    });
                                                                                }}
                                                                            >
                                                                                Redémarrer…
                                                                            </button>
                                                                        </div>
                                                                    ) : (
                                                                        <span className="badge badge-neutral">Non</span>
                                                                    )}
                                                                </td>
                                                                <td>
                                                                    {c.error ? (
                                                                        <div>
                                                                            <div className="err">{c.error}</div>
                                                                            {isHostKeyError(c.error) && (
                                                                                <button
                                                                                    type="button"
                                                                                    className="ghost"
                                                                                    style={{marginTop: '0.3rem'}}
                                                                                    onClick={(ev) => {
                                                                                        ev.stopPropagation();
                                                                                        openHostKeyModal(c.name);
                                                                                    }}
                                                                                >
                                                                                    Vérifier l&apos;empreinte SSH…
                                                                                </button>
                                                                            )}
                                                                        </div>
                                                                    ) : (
                                                                        <span className="badge badge-ok">OK</span>
                                                                    )}
                                                                </td>
                                                            </tr>
                                                        );
                                                    })
                                                )}
                                            </tbody>
                                        </table>
                                    </div>
                                </div>

                                <aside className="console-panel" aria-label="Console SSH en direct">
                                    <div className="console-head">
                                        <div className="console-title">
                                            <span className="term-dots" aria-hidden="true">
                                                <span />
                                                <span />
                                                <span />
                                            </span>
                                            <span>Console SSH</span>
                                            <code>{selectedPatchTarget || 'aucune cible'}</code>
                                        </div>
                                        <div className="console-actions">
                                            <button
                                                type="button"
                                                className="term-btn"
                                                disabled={!activeConsoleText}
                                                onClick={copyConsole}
                                            >
                                                Copier
                                            </button>
                                            <button
                                                type="button"
                                                className="term-btn"
                                                disabled={!activeConsoleText || busy}
                                                onClick={clearConsole}
                                            >
                                                Vider
                                            </button>
                                        </div>
                                    </div>
                                    <pre className="console" ref={consoleRef}>
                                        {selectedPatchTarget ? (
                                            activeConsoleText ? (
                                                activeConsoleText.split('\n').map((line, idx) => (
                                                    <div key={idx} className={consoleLineClass(line)}>
                                                        {line}
                                                    </div>
                                                ))
                                            ) : (
                                                <span className="muted">
                                                    {busy
                                                        ? 'Connexion SSH et attente du flux distant…'
                                                        : 'Aucune sortie enregistrée pour cette cible.'}
                                                </span>
                                            )
                                        ) : (
                                            <span className="muted">
                                                Sélectionnez une cible dans le tableau pour afficher sa console.
                                            </span>
                                        )}
                                    </pre>
                                </aside>
                            </div>

                            {totalUpdatesCount > 0 && (
                                <div className="table-card">
                                    <div className="table-card-head">
                                        <div className="filter-group">
                                            <h2>Détail des paquets ({flatUpdates.length})</h2>
                                            <button
                                                type="button"
                                                className={!pkgOnlySecurity ? 'ghost active' : 'ghost'}
                                                onClick={() => setPkgOnlySecurity(false)}
                                            >
                                                Tous
                                            </button>
                                            <button
                                                type="button"
                                                className={pkgOnlySecurity ? 'ghost active' : 'ghost'}
                                                onClick={() => setPkgOnlySecurity(true)}
                                            >
                                                Sécurité ({securityUpdatesCount})
                                            </button>
                                        </div>
                                        <input
                                            className="search-input"
                                            type="search"
                                            placeholder="Filtrer par hôte ou paquet…"
                                            value={pkgSearch}
                                            onChange={(e) => setPkgSearch(e.target.value)}
                                        />
                                    </div>
                                    <div className="table-wrap">
                                        <table>
                                            <thead>
                                                <tr>
                                                    <th>Cible</th>
                                                    <th>Paquet</th>
                                                    <th>Sévérité</th>
                                                    <th>Installée</th>
                                                    <th>Disponible</th>
                                                </tr>
                                            </thead>
                                            <tbody>
                                                {flatUpdates.map((u) => (
                                                    <tr key={`${u.host}-${u.package}`}>
                                                        <td>
                                                            <strong>{u.host}</strong>
                                                        </td>
                                                        <td className="mono">{u.package}</td>
                                                        <td>
                                                            {u.severity === 'security' ? (
                                                                <span className="badge badge-err">Sécurité</span>
                                                            ) : (
                                                                <span className="badge badge-neutral">Standard</span>
                                                            )}
                                                        </td>
                                                        <td className="mono muted">{u.current_version || '—'}</td>
                                                        <td>
                                                            <span className="badge badge-cyan mono">
                                                                {u.available_version}
                                                            </span>
                                                        </td>
                                                    </tr>
                                                ))}
                                            </tbody>
                                        </table>
                                    </div>
                                </div>
                            )}
                        </section>
                    )}

                    {tab === 'inventory' && (
                        <section className="panel">
                            <div className="panel-head">
                                <div>
                                    <h1>Inventaire Technologique Multi-Stack</h1>
                                    <p className="lead">
                                        Scan SSH groupé ultra-rapide (2 requêtes par hôte) : Angular, React, Vue,
                                        Next.js, Nuxt, NestJS, Flask, Django, FastAPI, Blazor/.NET, Laravel, Symfony,
                                        Go et Docker / Compose.
                                    </p>
                                </div>
                                <button type="button" disabled={busy} onClick={runInventory}>
                                    Lancer le scan techno
                                </button>
                            </div>

                            <TargetPicker
                                targets={targets}
                                selected={invSel}
                                onChange={setInvSel}
                                disabled={busy}
                            />

                            <div className="table-card">
                                <div className="table-card-head">
                                    <h2>Composants détectés ({totalTechsCount})</h2>
                                    <input
                                        className="search-input"
                                        type="search"
                                        placeholder="Filtrer par hôte, techno, version, chemin…"
                                        value={invSearch}
                                        onChange={(e) => setInvSearch(e.target.value)}
                                    />
                                </div>
                                <div className="table-wrap">
                                    <table>
                                        <thead>
                                            <tr>
                                                <th>Hôte</th>
                                                <th>Type</th>
                                                <th>Technologie</th>
                                                <th>Version</th>
                                                <th>Source</th>
                                                <th>Chemin</th>
                                            </tr>
                                        </thead>
                                        <tbody>
                                            {filteredInventory.length === 0 ? (
                                                <tr>
                                                    <td colSpan={6} className="empty-cell">
                                                        {inventory.length === 0
                                                            ? 'Lancez un scan pour inventorier les technologies déployées.'
                                                            : 'Aucun résultat pour ce filtre.'}
                                                    </td>
                                                </tr>
                                            ) : (
                                                filteredInventory.flatMap((h) =>
                                                    h.error
                                                        ? [
                                                              <tr key={`${h.name}-err`}>
                                                                  <td>
                                                                      <strong>{h.name}</strong>
                                                                  </td>
                                                                  <td>
                                                                      <span
                                                                          className={
                                                                              h.kind === 'lxc'
                                                                                  ? 'badge badge-lxc'
                                                                                  : 'badge badge-vm'
                                                                          }
                                                                      >
                                                                          {h.kind}
                                                                      </span>
                                                                  </td>
                                                                  <td colSpan={4} className="err">
                                                                      {h.error}
                                                                  </td>
                                                              </tr>,
                                                          ]
                                                        : h.techs.length === 0
                                                          ? [
                                                                <tr key={`${h.name}-empty`}>
                                                                    <td>
                                                                        <strong>{h.name}</strong>
                                                                    </td>
                                                                    <td>
                                                                        <span
                                                                            className={
                                                                                h.kind === 'lxc'
                                                                                    ? 'badge badge-lxc'
                                                                                    : 'badge badge-vm'
                                                                            }
                                                                        >
                                                                            {h.kind}
                                                                        </span>
                                                                    </td>
                                                                    <td colSpan={4} className="muted">
                                                                        Aucune technologie cible détectée
                                                                    </td>
                                                                </tr>,
                                                            ]
                                                          : h.techs.map((t, i) => (
                                                                <tr key={`${h.name}-${t.name}-${t.path}-${i}`}>
                                                                    <td>
                                                                        <strong>{h.name}</strong>
                                                                    </td>
                                                                    <td>
                                                                        <span
                                                                            className={
                                                                                h.kind === 'lxc'
                                                                                    ? 'badge badge-lxc'
                                                                                    : 'badge badge-vm'
                                                                            }
                                                                        >
                                                                            {h.kind}
                                                                        </span>
                                                                    </td>
                                                                    <td>
                                                                        <span className={techBadgeClass(t.name)}>
                                                                            {t.name}
                                                                        </span>
                                                                    </td>
                                                                    <td className="mono">{t.version}</td>
                                                                    <td>
                                                                        <span className="badge badge-neutral">
                                                                            {t.source}
                                                                        </span>
                                                                    </td>
                                                                    <td className="mono muted">{t.path || '—'}</td>
                                                                </tr>
                                                            )),
                                                )
                                            )}
                                        </tbody>
                                    </table>
                                </div>
                            </div>
                        </section>
                    )}

                    {tab === 'export' && (
                        <section className="panel">
                            <div className="panel-head">
                                <div>
                                    <h1>Export Excel &amp; Journal d&apos;Audit</h1>
                                    <p className="lead">
                                        Générez un classeur `.xlsx` multi-feuilles (Hosts, Technologies, Updates avec
                                        sévérité) protégé contre l&apos;injection de formules et restreint en `0600`.
                                    </p>
                                </div>
                            </div>

                            <div className="export-card">
                                <div style={{display: 'flex', flexDirection: 'column', gap: '0.4rem'}}>
                                    <label className="check-row">
                                        <input
                                            type="checkbox"
                                            checked={exportWithCheck}
                                            disabled={busy}
                                            onChange={(e) => setExportWithCheck(e.target.checked)}
                                        />
                                        Inclure la feuille Updates (utilise le dernier check ou en exécute un nouveau)
                                    </label>
                                    {defaultExportsDir && (
                                        <div className="muted" style={{fontSize: '0.8rem'}}>
                                            Dossier par défaut : <code className="mono">{defaultExportsDir}</code>{' '}
                                            <button
                                                type="button"
                                                className="ghost"
                                                style={{marginLeft: '0.35rem'}}
                                                onClick={() => handleOpenExport(defaultExportsDir)}
                                            >
                                                Ouvrir ce dossier
                                            </button>
                                        </div>
                                    )}
                                </div>
                                <div className="btn-row">
                                    <button
                                        type="button"
                                        className="secondary"
                                        disabled={busy}
                                        onClick={() => runExport(true)}
                                    >
                                        Enregistrer sous…
                                    </button>
                                    <button type="button" disabled={busy} onClick={() => runExport(false)}>
                                        Export rapide (.xlsx)
                                    </button>
                                </div>
                            </div>

                            {exportPath ? (
                                <div className="export-result">
                                    <div>
                                        <strong>Dernier export : </strong>
                                        <code className="mono">{exportPath}</code>
                                    </div>
                                    <div className="btn-row">
                                        <button
                                            type="button"
                                            className="secondary sm"
                                            onClick={() => handleOpenExport(exportPath)}
                                        >
                                            Ouvrir le fichier
                                        </button>
                                        <button
                                            type="button"
                                            className="secondary sm"
                                            onClick={() => handleOpenExport(parentDir(exportPath))}
                                        >
                                            Ouvrir le dossier
                                        </button>
                                    </div>
                                </div>
                            ) : null}

                            <div className="table-card">
                                <div className="table-card-head">
                                    <h2>Journal d&apos;audit local ({filteredAudit.length})</h2>
                                    <div className="filter-group">
                                        {(
                                            [
                                                ['all', 'Tous'],
                                                ['failures', 'Échecs'],
                                                ['upgrade', 'Upgrades'],
                                                ['config', 'Config / Clés / PVE'],
                                            ] as const
                                        ).map(([key, label]) => (
                                            <button
                                                key={key}
                                                type="button"
                                                className={auditFilter === key ? 'ghost active' : 'ghost'}
                                                onClick={() => setAuditFilter(key)}
                                            >
                                                {label}
                                            </button>
                                        ))}
                                        <button
                                            type="button"
                                            className="ghost"
                                            disabled={busy}
                                            onClick={() => refresh().catch((e) => notify(String(e), 'error'))}
                                        >
                                            Actualiser
                                        </button>
                                    </div>
                                </div>
                                <div className="table-wrap">
                                    <table>
                                        <thead>
                                            <tr>
                                                <th>Horodatage</th>
                                                <th>Opérateur</th>
                                                <th>Action</th>
                                                <th>Cible</th>
                                                <th>Résultat</th>
                                                <th>Détail</th>
                                            </tr>
                                        </thead>
                                        <tbody>
                                            {filteredAudit.length === 0 ? (
                                                <tr>
                                                    <td colSpan={6} className="empty-cell">
                                                        Aucun événement d&apos;audit correspondant.
                                                    </td>
                                                </tr>
                                            ) : (
                                                filteredAudit.map((e, i) => (
                                                    <tr key={`${e.time}-${i}`}>
                                                        <td className="mono" title={e.time}>
                                                            {formatAuditTime(e.time)}
                                                        </td>
                                                        <td>{e.user}</td>
                                                        <td>
                                                            <span
                                                                className={
                                                                    e.action.startsWith('upgrade')
                                                                        ? 'badge badge-warn'
                                                                        : 'badge badge-neutral'
                                                                }
                                                            >
                                                                {e.action}
                                                            </span>
                                                        </td>
                                                        <td>
                                                            <strong>{e.target || '—'}</strong>
                                                        </td>
                                                        <td>
                                                            {e.success ? (
                                                                <span className="badge badge-ok">Succès</span>
                                                            ) : (
                                                                <span className="badge badge-err">Échec</span>
                                                            )}
                                                        </td>
                                                        <td className={e.success ? 'muted mono' : 'err'}>
                                                            {e.detail || '—'}
                                                        </td>
                                                    </tr>
                                                ))
                                            )}
                                        </tbody>
                                    </table>
                                </div>
                            </div>
                        </section>
                    )}
                </main>
            </div>

            {/* Modale Confirmation Delete / Upgrade */}
            {confirmDialog && (
                <div className="modal-backdrop" role="dialog" aria-modal="true" onClick={() => setConfirmDialog(null)}>
                    <div className="modal-card" onClick={(ev) => ev.stopPropagation()}>
                        {confirmDialog.kind === 'delete' ? (
                            <>
                                <h3>Supprimer la cible « {confirmDialog.targetName} » ?</h3>
                                <p className="modal-body">
                                    Cette entrée sera immédiatement retirée du fichier YAML actif.
                                </p>
                                <div className="modal-actions">
                                    <button type="button" className="secondary" onClick={() => setConfirmDialog(null)}>
                                        Annuler
                                    </button>
                                    <button
                                        type="button"
                                        className="danger-solid"
                                        onClick={() => executeDelete(confirmDialog.targetName)}
                                    >
                                        Supprimer définitivement
                                    </button>
                                </div>
                            </>
                        ) : confirmDialog.kind === 'reboot' ? (
                            <>
                                <h3>Redémarrer {confirmDialog.targetNames.length} machine(s) distante(s) ?</h3>
                                <p className="modal-body">
                                    PachinGo va envoyer un ordre de redémarrage système (`systemctl reboot` / `shutdown
                                    -r now`) via SSH. Les services hébergés sur ces machines seront brièvement
                                    interrompus :
                                </p>
                                <div className="modal-targets">
                                    {confirmDialog.targetNames.map((n) => (
                                        <span key={n} className="badge badge-warn mono">
                                            {n}
                                        </span>
                                    ))}
                                </div>
                                <div className="modal-actions">
                                    <button type="button" className="secondary" onClick={() => setConfirmDialog(null)}>
                                        Annuler
                                    </button>
                                    <button
                                        type="button"
                                        className="danger-solid"
                                        onClick={() => executeReboot(confirmDialog.targetNames)}
                                    >
                                        Confirmer le redémarrage
                                    </button>
                                </div>
                            </>
                        ) : (
                            <>
                                <h3>
                                    {confirmDialog.securityOnly
                                        ? `Appliquer les patchs de sécurité sur ${confirmDialog.targetNames.length} cible(s)`
                                        : `Confirmer l'upgrade complet sur ${confirmDialog.targetNames.length} cible(s)`}
                                </h3>
                                <p className="modal-body">
                                    {confirmDialog.securityOnly
                                        ? 'Seuls les paquets qualifiés sécurité (-security / dnf --security) seront mis à jour via SSH :'
                                        : 'Tous les paquets upgradables (apt / dnf / yum / apk) seront mis à jour via SSH :'}
                                </p>
                                <div className="modal-targets">
                                    {confirmDialog.targetNames.map((n) => (
                                        <span key={n} className="badge badge-cyan mono">
                                            {n}
                                        </span>
                                    ))}
                                </div>
                                <div className="modal-actions">
                                    <button type="button" className="secondary" onClick={() => setConfirmDialog(null)}>
                                        Annuler
                                    </button>
                                    <button
                                        type="button"
                                        className={confirmDialog.securityOnly ? 'emerald' : 'warn'}
                                        onClick={() =>
                                            executeUpgrade(confirmDialog.targetNames, confirmDialog.securityOnly)
                                        }
                                    >
                                        Confirmer et lancer
                                    </button>
                                </div>
                            </>
                        )}
                    </div>
                </div>
            )}

            {/* Modale TOFU Empreinte SSH known_hosts */}
            {hostKeyDialog && (
                <div className="modal-backdrop" role="dialog" aria-modal="true" onClick={() => setHostKeyDialog(null)}>
                    <div className="modal-card" onClick={(ev) => ev.stopPropagation()}>
                        <h3>Empreinte SSH — « {hostKeyDialog.targetName} »</h3>
                        {hostKeyDialog.loading ? (
                            <div className="status-content">
                                <span className="spinner" />
                                <span>Récupération de la clé publique du serveur (avant authentification)…</span>
                            </div>
                        ) : hostKeyDialog.error ? (
                            <p className="err">{hostKeyDialog.error}</p>
                        ) : hostKeyDialog.info ? (
                            <>
                                <div className="tag-list" style={{marginTop: 0}}>
                                    <span className="badge badge-neutral mono">
                                        {hostKeyDialog.info.host}:{hostKeyDialog.info.port}
                                    </span>
                                    <span className="badge badge-cyan mono">{hostKeyDialog.info.key_type}</span>
                                    {hostKeyDialog.info.status === 'trusted' ? (
                                        <span className="badge badge-ok">Déjà approuvée</span>
                                    ) : hostKeyDialog.info.status === 'mismatch' ? (
                                        <span className="badge badge-err">ALERTE : Clé modifiée (conflit)</span>
                                    ) : (
                                        <span className="badge badge-warn">Nouvelle clé (inconnue)</span>
                                    )}
                                </div>
                                <div className="field">
                                    <span>Empreinte cryptographique SHA-256 présentée</span>
                                    <div className="fp-box">{hostKeyDialog.info.fingerprint}</div>
                                </div>
                                <p className="field-hint" style={{margin: 0}}>
                                    Fichier : <code className="mono">{hostKeyDialog.info.known_hosts_path}</code>
                                </p>
                                {hostKeyDialog.info.status === 'mismatch' && (
                                    <label className="check-row" style={{color: 'var(--danger-text)'}}>
                                        <input
                                            type="checkbox"
                                            checked={hostKeyDialog.replaceMismatch}
                                            onChange={(e) =>
                                                setHostKeyDialog({
                                                    ...hostKeyDialog,
                                                    replaceMismatch: e.target.checked,
                                                })
                                            }
                                        />
                                        Je confirme que cette VM/LXC a été réinstallée — remplacer l&apos;ancienne clé
                                    </label>
                                )}
                            </>
                        ) : null}

                        <div className="modal-actions">
                            <button type="button" className="secondary" onClick={() => setHostKeyDialog(null)}>
                                Fermer
                            </button>
                            {hostKeyDialog.info && hostKeyDialog.info.status !== 'trusted' && (
                                <button
                                    type="button"
                                    className="emerald"
                                    disabled={
                                        hostKeyDialog.loading ||
                                        (hostKeyDialog.info.status === 'mismatch' && !hostKeyDialog.replaceMismatch)
                                    }
                                    onClick={approveHostKey}
                                >
                                    Approuver dans known_hosts
                                </button>
                            )}
                        </div>
                    </div>
                </div>
            )}

            {/* Modale Paramètres globaux SSH & Bastion */}
            {showSettingsModal && (
                <div
                    className="modal-backdrop"
                    role="dialog"
                    aria-modal="true"
                    onClick={() => setShowSettingsModal(false)}
                >
                    <form className="modal-card wide" onClick={(ev) => ev.stopPropagation()} onSubmit={onSaveGlobalSettings}>
                        <h3>Paramètres globaux SSH, Bastion &amp; Scan</h3>
                        <div className="form-grid-2">
                            <label className="field">
                                Parallélisme SSH (1..128)
                                <input
                                    type="number"
                                    min={1}
                                    max={128}
                                    value={globalSettings.concurrency}
                                    onChange={(e) =>
                                        setGlobalSettings({...globalSettings, concurrency: Number(e.target.value)})
                                    }
                                />
                            </label>
                            <label className="field">
                                Utilisateur SSH par défaut
                                <input
                                    value={globalSettings.default_user}
                                    onChange={(e) =>
                                        setGlobalSettings({...globalSettings, default_user: e.target.value})
                                    }
                                />
                            </label>
                            <label className="field">
                                Timeout connexion (ex. 10s)
                                <input
                                    value={globalSettings.connect_timeout}
                                    onChange={(e) =>
                                        setGlobalSettings({...globalSettings, connect_timeout: e.target.value})
                                    }
                                />
                            </label>
                            <label className="field">
                                Timeout commande (ex. 5m)
                                <input
                                    value={globalSettings.command_timeout}
                                    onChange={(e) =>
                                        setGlobalSettings({...globalSettings, command_timeout: e.target.value})
                                    }
                                />
                            </label>
                            <label className="field">
                                Fichier known_hosts
                                <input
                                    value={globalSettings.known_hosts}
                                    onChange={(e) =>
                                        setGlobalSettings({...globalSettings, known_hosts: e.target.value})
                                    }
                                />
                            </label>
                            <label className="field">
                                Clé privée par défaut
                                <input
                                    value={globalSettings.default_private_key}
                                    onChange={(e) =>
                                        setGlobalSettings({...globalSettings, default_private_key: e.target.value})
                                    }
                                />
                            </label>
                        </div>

                        <div className="secret-box">
                            <strong style={{fontSize: '0.84rem'}}>Bastion / ProxyJump global (optionnel)</strong>
                            <div className="form-grid-2">
                                <label className="field">
                                    Hôte Bastion (`[user@]host[:port]`)
                                    <input
                                        placeholder="ops@bastion.lan:22"
                                        value={globalSettings.jump_host}
                                        onChange={(e) =>
                                            setGlobalSettings({...globalSettings, jump_host: e.target.value})
                                        }
                                    />
                                </label>
                                <label className="field">
                                    Clé privée Bastion
                                    <input
                                        placeholder="Défaut : clé privée globale"
                                        value={globalSettings.jump_private_key}
                                        onChange={(e) =>
                                            setGlobalSettings({...globalSettings, jump_private_key: e.target.value})
                                        }
                                    />
                                </label>
                            </div>
                        </div>

                        <label className="field">
                            Racines de scan d&apos;inventaire (`scan_roots`, séparées par des virgules)
                            <input
                                value={scanRootsText}
                                onChange={(e) => setScanRootsText(e.target.value)}
                                placeholder="/var/www, /opt, /srv, /app, $HOME"
                            />
                        </label>

                        <div className="modal-actions">
                            <button type="button" className="secondary" onClick={() => setShowSettingsModal(false)}>
                                Annuler
                            </button>
                            <button type="submit" disabled={busy}>
                                Enregistrer dans le YAML
                            </button>
                        </div>
                    </form>
                </div>
            )}

            {/* Modale Découverte automatique Proxmox VE */}
            {showProxmoxModal && (
                <div
                    className="modal-backdrop"
                    role="dialog"
                    aria-modal="true"
                    onClick={() => setShowProxmoxModal(false)}
                >
                    <div className="modal-card wide" onClick={(ev) => ev.stopPropagation()}>
                        <h3>Découverte automatique Proxmox VE (VM &amp; LXC)</h3>
                        <p className="modal-body">
                            Utilise un <strong>API Token lecture seule</strong> (`PVEAuditor`). Le secret API n&apos;est
                            jamais enregistré sur disque.
                        </p>

                        <form className="secret-box" onSubmit={runProxmoxDiscover}>
                            <div className="form-grid-2">
                                <label className="field">
                                    URL HTTPS Proxmox
                                    <input
                                        required
                                        placeholder="https://pve.lan:8006"
                                        value={pveReq.base_url}
                                        onChange={(e) => setPveReq({...pveReq, base_url: e.target.value})}
                                    />
                                </label>
                                <label className="field">
                                    API Token ID (`user@realm!token`)
                                    <input
                                        required
                                        placeholder="audit@pve!pachingo"
                                        value={pveReq.token_id}
                                        onChange={(e) => setPveReq({...pveReq, token_id: e.target.value})}
                                    />
                                </label>
                            </div>
                            <label className="field">
                                API Token Secret (UUID)
                                <input
                                    required
                                    type="password"
                                    autoComplete="off"
                                    placeholder="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
                                    value={pveReq.token_secret}
                                    onChange={(e) => setPveReq({...pveReq, token_secret: e.target.value})}
                                />
                            </label>
                            <div className="picker-top">
                                <div className="filter-group">
                                    <label className="check-row">
                                        <input
                                            type="checkbox"
                                            checked={pveReq.only_running}
                                            onChange={(e) => setPveReq({...pveReq, only_running: e.target.checked})}
                                        />
                                        Machines démarrées uniquement
                                    </label>
                                    <label className="check-row">
                                        <input
                                            type="checkbox"
                                            checked={pveReq.insecure_skip_verify}
                                            onChange={(e) =>
                                                setPveReq({...pveReq, insecure_skip_verify: e.target.checked})
                                            }
                                        />
                                        Accepter certificat TLS auto-signé (homelab)
                                    </label>
                                </div>
                                <button type="submit" disabled={busy}>
                                    Scanner le cluster
                                </button>
                            </div>
                        </form>

                        {pveGuests.length > 0 && (
                            <>
                                <div className="form-grid-2">
                                    <label className="field">
                                        Utilisateur SSH à affecter aux cibles importées
                                        <input
                                            value={pveSSHUser}
                                            onChange={(e) => setPveSSHUser(e.target.value)}
                                        />
                                    </label>
                                    <label className="field">
                                        Clé privée SSH à affecter
                                        <input value={pveSSHKey} onChange={(e) => setPveSSHKey(e.target.value)} />
                                    </label>
                                </div>
                                <div className="table-card" style={{maxHeight: '240px', overflowY: 'auto'}}>
                                    <table>
                                        <thead>
                                            <tr>
                                                <th></th>
                                                <th>VMID</th>
                                                <th>Nom</th>
                                                <th>Type</th>
                                                <th>Nœud</th>
                                                <th>Adresse IP / Host</th>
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
                                                    <td className="mono">{g.vmid}</td>
                                                    <td>
                                                        <strong>{g.name}</strong>
                                                    </td>
                                                    <td>
                                                        <span
                                                            className={
                                                                g.kind === 'lxc' ? 'badge badge-lxc' : 'badge badge-vm'
                                                            }
                                                        >
                                                            {g.kind}
                                                        </span>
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

                        <div className="modal-actions">
                            <button type="button" className="secondary" onClick={() => setShowProxmoxModal(false)}>
                                Fermer
                            </button>
                            {pveGuests.length > 0 && (
                                <button type="button" className="emerald" disabled={busy} onClick={runProxmoxImport}>
                                    Importer la sélection ({pveGuests.filter((g) => g.selected && g.host.trim()).length})
                                </button>
                            )}
                        </div>
                    </div>
                </div>
            )}
        </div>
    );
}

export default App;
