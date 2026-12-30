import {FormEvent, MouseEvent, useCallback, useEffect, useMemo, useRef, useState} from 'react';
import './App.css';
import brandMark from './assets/brand-mark.png';
import {
    ApplySecurityUpdates,
    ApplyUpdates,
    CancelOperation,
    CheckUpdates,
    DeleteTarget,
    DeployHelper,
    DeployHelperViaProxmox,
    DiscoverProxmox,
    ExportExcel,
    ExportExcelAs,
    GetAuditTail,
    GetConfigPath,
    GetDefaultPublicKey,
    GetExportsDir,
    GetGlobalSettings,
    GetHelperInstallScript,
    GetProxmoxHelperScript,
    ImportProxmoxTargets,
    ListTargets,
    OpenPath,
    ProbeEndpointHostKey,
    ProbeTargetHostKey,
    RebootTargets,
    SaveGlobalSettings,
    ScanInventory,
    SelectConfigFile,
    SelectPrivateKeyFile,
    TrustEndpointHostKey,
    TrustTargetHostKey,
    UpsertTargetWithSecrets,
} from '../wailsjs/go/main/App';
import {executor, main, proxmox} from '../wailsjs/go/models';
import {EventsOn, WindowSetDarkTheme, WindowSetLightTheme} from '../wailsjs/runtime/runtime';
import {
    IconCloud,
    IconCopy,
    IconDownload,
    IconEdit,
    IconFileText,
    IconFolder,
    IconKey,
    IconLayers,
    IconMoon,
    IconPlus,
    IconPower,
    IconRefresh,
    IconSearch,
    IconServer,
    IconShield,
    IconSliders,
    IconSun,
    IconTerminal,
    IconTrash,
    IconX,
} from './components/Icons';
import {
    ConfirmModal,
    GlobalSettingsModal,
    HelperDeployFormState,
    HelperSetupModal,
    HostKeyModal,
    ProxmoxModal,
    ProxmoxSSHDeployFormState,
} from './components/Modals';
import {TargetDrawer} from './components/TargetDrawer';
import {
    AuditEvent,
    baseFileName,
    ConfirmDialogState,
    consoleLineClass,
    defaultGlobalSettings,
    emptyForm,
    formatAuditTime,
    HOST_VALID_RE,
    HostInventory,
    HostKeyDialogState,
    HostResult,
    isHostKeyError,
    parentDir,
    ProxmoxGuestItem,
    StatusTone,
    Tab,
    Target,
    TargetFormState,
    ThemeMode,
    USER_VALID_RE,
} from './types';

type PatchStateFilter = 'all' | 'updates' | 'security' | 'reboot' | 'error' | 'uptodate' | 'unchecked';
type InvStateFilter = 'all' | 'detected' | 'empty' | 'error' | 'unscanned';

function readInitialTheme(): ThemeMode {
    try {
        const saved = localStorage.getItem('pachingo-theme');
        if (saved === 'dark' || saved === 'light') return saved;
    } catch {
        // Ignore storage errors in restricted webviews
    }
    return 'light';
}

function IndeterminateCheckbox({
    checked,
    indeterminate,
    disabled,
    title,
    onChange,
}: {
    checked: boolean;
    indeterminate: boolean;
    disabled?: boolean;
    title?: string;
    onChange: () => void;
}) {
    const ref = useRef<HTMLInputElement | null>(null);
    useEffect(() => {
        if (ref.current) {
            ref.current.indeterminate = indeterminate;
        }
    }, [indeterminate]);

    return (
        <input
            ref={ref}
            type="checkbox"
            checked={checked}
            disabled={disabled}
            title={title}
            onChange={onChange}
        />
    );
}

function App() {
    const [theme, setTheme] = useState<ThemeMode>(readInitialTheme);
    const [tab, setTab] = useState<Tab>('targets');
    const [configPath, setConfigPath] = useState('');
    const [targets, setTargets] = useState<Target[]>([]);
    const [globalSettings, setGlobalSettings] = useState<main.GlobalSettings>(defaultGlobalSettings);
    const [scanRootsText, setScanRootsText] = useState('');
    const [showSettingsModal, setShowSettingsModal] = useState(false);

    // Slide-over Target Drawer state
    const [drawerOpen, setDrawerOpen] = useState(false);
    const [form, setForm] = useState<TargetFormState>(emptyForm);
    const [editing, setEditing] = useState(false);
    const [hasStoredSSHPass, setHasStoredSSHPass] = useState(false);
    const [hasStoredSudoPass, setHasStoredSudoPass] = useState(false);
    const [hasStoredKeyPass, setHasStoredKeyPass] = useState(false);
    const [clearSSHPass, setClearSSHPass] = useState(false);
    const [clearSudoPass, setClearSudoPass] = useState(false);
    const [clearKeyPass, setClearKeyPass] = useState(false);
    const [tagsInput, setTagsInput] = useState('');

    // Operations & Toast notifications
    const [busy, setBusy] = useState(false);
    const [status, setStatus] = useState('');
    const [statusTone, setStatusTone] = useState<StatusTone>('info');

    // Fleet results maps (preserves previous batch results across partial selections on 50+ hosts)
    const [checksByName, setChecksByName] = useState<Record<string, HostResult>>({});
    const [runningPatchNames, setRunningPatchNames] = useState<string[]>([]);
    const [invByName, setInvByName] = useState<Record<string, HostInventory>>({});
    const [runningInvNames, setRunningInvNames] = useState<string[]>([]);

    const [defaultExportsDir, setDefaultExportsDir] = useState('');
    const [exportPath, setExportPath] = useState('');
    const [exportWithCheck, setExportWithCheck] = useState(true);
    const [audit, setAudit] = useState<AuditEvent[]>([]);

    // Parc SSH filters
    const [targetFilter, setTargetFilter] = useState<'all' | 'enabled' | 'vm' | 'lxc'>('all');
    const [targetTagFilter, setTargetTagFilter] = useState('');
    const [targetSearch, setTargetSearch] = useState('');

    // Correctifs (Unified Fleet Table) filters & selection
    const [patchSel, setPatchSel] = useState<string[]>([]);
    const [patchKindFilter, setPatchKindFilter] = useState<'all' | 'vm' | 'lxc'>('all');
    const [patchTagFilter, setPatchTagFilter] = useState('');
    const [patchStateFilter, setPatchStateFilter] = useState<PatchStateFilter>('all');
    const [patchHostSearch, setPatchHostSearch] = useState('');
    const [pkgSearch, setPkgSearch] = useState('');
    const [pkgOnlySecurity, setPkgOnlySecurity] = useState(false);
    const [pkgOnlyFocusedHost, setPkgOnlyFocusedHost] = useState(false);

    // Inventaire (Unified Fleet Table) filters & selection
    const [invSel, setInvSel] = useState<string[]>([]);
    const [invViewMode, setInvViewMode] = useState<'hosts' | 'components'>('hosts');
    const [invKindFilter, setInvKindFilter] = useState<'all' | 'vm' | 'lxc'>('all');
    const [invTagFilter, setInvTagFilter] = useState('');
    const [invStateFilter, setInvStateFilter] = useState<InvStateFilter>('all');
    const [invSearch, setInvSearch] = useState('');

    // Audit filter
    const [auditFilter, setAuditFilter] = useState<'all' | 'failures' | 'upgrade' | 'config'>('all');

    // Live SSH Console
    const [selectedPatchTarget, setSelectedPatchTarget] = useState<string | null>(null);
    const [consoleByTarget, setConsoleByTarget] = useState<Record<string, string>>({});

    // Modals
    const [confirmDialog, setConfirmDialog] = useState<ConfirmDialogState>(null);
    const [hostKeyDialog, setHostKeyDialog] = useState<HostKeyDialogState>(null);
    const [showProxmoxModal, setShowProxmoxModal] = useState(false);
    const [showHelperModal, setShowHelperModal] = useState(false);
    const [helperPubKey, setHelperPubKey] = useState('');
    const [helperScript, setHelperScript] = useState('');
    const [helperProxmoxScript, setHelperProxmoxScript] = useState('');
    const [helperDeployResults, setHelperDeployResults] = useState<executor.DeployHelperResult[]>([]);
    const [pveDeployResults, setPveDeployResults] = useState<executor.ProxmoxLXCDeployResult[]>([]);
    const [pveDeployError, setPveDeployError] = useState('');
    const [pveReq, setPveReq] = useState({
        base_url: 'https://10.0.0.2:8006',
        token_id: 'root@pam!pachingo',
        token_secret: '',
        insecure_skip_verify: false,
        only_running: true,
    });
    const [pveSSHUser, setPveSSHUser] = useState('deploy');
    const [pveSSHKey, setPveSSHKey] = useState('~/.ssh/id_ed25519');
    const [pveGuests, setPveGuests] = useState<ProxmoxGuestItem[]>([]);

    const consoleRef = useRef<HTMLPreElement | null>(null);
    const selReady = useRef(false);
    const lastPatchCheckIdx = useRef<number | null>(null);
    const lastInvCheckIdx = useRef<number | null>(null);

    // Sync Light / Dark theme with DOM & native Wails window chrome
    useEffect(() => {
        document.documentElement.setAttribute('data-theme', theme);
        try {
            localStorage.setItem('pachingo-theme', theme);
        } catch {
            // Ignore storage errors
        }
        if ('runtime' in window) {
            try {
                if (theme === 'dark') {
                    WindowSetDarkTheme();
                } else {
                    WindowSetLightTheme();
                }
            } catch {
                // Ignore on non-Windows platforms
            }
        }
    }, [theme]);

    const notify = useCallback((msg: string, tone: StatusTone = 'info') => {
        setStatus(msg);
        setStatusTone(tone);
    }, []);

    useEffect(() => {
        if (!status || busy || statusTone === 'error') return;
        const timer = window.setTimeout(() => setStatus(''), 4500);
        return () => window.clearTimeout(timer);
    }, [status, busy, statusTone]);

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

    const enabledTargets = useMemo(() => targets.filter((t) => t.enabled !== false), [targets]);

    useEffect(() => {
        const enabledNames = enabledTargets.map((t) => t.name);
        if (!selReady.current) {
            if (targets.length === 0) return;
            setPatchSel(enabledNames);
            setInvSel(enabledNames);
            if (enabledNames[0]) setSelectedPatchTarget((cur) => cur ?? enabledNames[0]);
            selReady.current = true;
            return;
        }
        const allowed = new Set(enabledNames);
        setPatchSel((cur) => cur.filter((n) => allowed.has(n)));
        setInvSel((cur) => cur.filter((n) => allowed.has(n)));
    }, [targets, enabledTargets]);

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
                setShowHelperModal(false);
                setDrawerOpen(false);
            }
        };
        window.addEventListener('keydown', onKey);
        return () => window.removeEventListener('keydown', onKey);
    }, []);

    async function handleCancelOp() {
        try {
            const cancelled = await CancelOperation();
            if (cancelled) {
                notify('Opération interrompue.', 'info');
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
                setChecksByName({});
                setInvByName({});
                setConsoleByTarget({});
                await refresh();
                notify(`Configuration chargée : ${baseFileName(path)}`, 'success');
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
            notify('Paramètres SSH enregistrés.', 'success');
        } catch (err) {
            notify(String(err), 'error');
        } finally {
            setBusy(false);
        }
    }

    function openCreateDrawer() {
        setEditing(false);
        setHasStoredSSHPass(false);
        setHasStoredSudoPass(false);
        setHasStoredKeyPass(false);
        setClearSSHPass(false);
        setClearSudoPass(false);
        setClearKeyPass(false);
        setForm({...emptyForm});
        setTagsInput('');
        setDrawerOpen(true);
    }

    function openEditDrawer(t: Target) {
        setEditing(true);
        setHasStoredSSHPass(Boolean(t.password_enc));
        setHasStoredSudoPass(Boolean(t.sudo_password_enc));
        setHasStoredKeyPass(Boolean(t.key_passphrase_enc));
        setClearSSHPass(false);
        setClearSudoPass(false);
        setClearKeyPass(false);
        setForm({
            ...emptyForm,
            ...t,
            port: t.port || 22,
            jump_host: t.jump_host || '',
            mode: t.mode || '',
            ssh_password: '',
            sudo_password: '',
            key_passphrase: '',
        });
        setTagsInput((t.tags ?? []).join(', '));
        setDrawerOpen(true);
    }

    async function onSaveTarget(e: FormEvent) {
        e.preventDefault();
        const hostTrimmed = form.host.trim();
        const userTrimmed = (form.user ?? '').trim();
        const portNum = Number(form.port) || 22;

        if (!hostTrimmed || hostTrimmed.startsWith('-') || !HOST_VALID_RE.test(hostTrimmed)) {
            notify('Adresse IP ou nom d’hôte invalide.', 'error');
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
                    mode: form.mode?.trim() || undefined,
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
            setDrawerOpen(false);
            notify(
                editing ? `Cible « ${form.name.trim()} » mise à jour.` : `Cible « ${form.name.trim()} » ajoutée.`,
                'success',
            );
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
            if (editing && form.name === name) setDrawerOpen(false);
            setChecksByName((prev) => {
                const next = {...prev};
                delete next[name];
                return next;
            });
            setInvByName((prev) => {
                const next = {...prev};
                delete next[name];
                return next;
            });
            notify(`Cible « ${name} » supprimée.`, 'success');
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

    async function openEndpointHostKeyModal(host: string, port: number) {
        setHostKeyDialog({
            targetName: `Proxmox (${host})`,
            endpoint: {host, port},
            loading: true,
            info: null,
            error: '',
            replaceMismatch: false,
        });
        try {
            const info = await ProbeEndpointHostKey(host, port);
            setHostKeyDialog((cur) => (cur ? {...cur, loading: false, info} : null));
        } catch (err) {
            setHostKeyDialog((cur) => (cur ? {...cur, loading: false, error: String(err)} : null));
        }
    }

    async function approveHostKey() {
        if (!hostKeyDialog?.info) return;
        const {targetName, endpoint, info, replaceMismatch} = hostKeyDialog;
        setHostKeyDialog({...hostKeyDialog, loading: true, error: ''});
        try {
            const updated = endpoint
                ? await TrustEndpointHostKey(endpoint.host, endpoint.port, info.fingerprint, replaceMismatch)
                : await TrustTargetHostKey(targetName, info.fingerprint, replaceMismatch);
            setHostKeyDialog((cur) => (cur ? {...cur, loading: false, info: updated} : null));
            if (endpoint) setPveDeployError('');
            notify(`Empreinte SSH de « ${targetName} » approuvée.`, 'success');
            await refresh();
        } catch (err) {
            setHostKeyDialog((cur) => (cur ? {...cur, loading: false, error: String(err)} : null));
        }
    }

    async function runProxmoxDiscover(e: FormEvent) {
        e.preventDefault();
        setBusy(true);
        notify('Découverte du cluster Proxmox VE…', 'busy');
        try {
            const list = await DiscoverProxmox(new proxmox.DiscoverRequest(pveReq));
            const enriched = (list ?? []).map((g) => ({
                ...g,
                selected: Boolean(g.host),
            }));
            setPveGuests(enriched);
            notify(`${enriched.length} machine(s) détectée(s) sur Proxmox.`, 'success');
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
            notify('Sélectionnez au moins un hôte ayant une adresse IP.', 'error');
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
            notify(`${count} cible(s) Proxmox importée(s).`, 'success');
        } catch (err) {
            notify(String(err), 'error');
        } finally {
            setBusy(false);
        }
    }

    async function runCheck() {
        if (patchSel.length === 0) {
            notify('Cochez au moins une cible dans le tableau.', 'error');
            return;
        }
        const batch = [...patchSel];
        setBusy(true);
        setRunningPatchNames(batch);
        notify(`Vérification dry-run de ${batch.length} cible(s)…`, 'busy');
        setConsoleByTarget((prev) => {
            const next = {...prev};
            for (const name of batch) next[name] = '';
            return next;
        });
        if (batch[0] && (!selectedPatchTarget || !batch.includes(selectedPatchTarget))) {
            setSelectedPatchTarget(batch[0]);
        }
        try {
            const res = await CheckUpdates(batch);
            const list = res ?? [];
            setChecksByName((prev) => {
                const next = {...prev};
                for (const r of list) next[r.name] = r;
                return next;
            });
            const errCount = list.filter((r) => Boolean(r.error)).length;
            const totalUpd = list.reduce((acc, r) => acc + (r.updates?.length ?? 0), 0);
            const secUpd = list.reduce(
                (acc, r) => acc + (r.updates ?? []).filter((u) => u.severity === 'security').length,
                0,
            );
            notify(
                errCount > 0
                    ? `Vérification terminée avec ${errCount} erreur(s) (${totalUpd} paquets sur ce lot).`
                    : `Lot vérifié (${list.length}) : ${totalUpd} paquet(s) dont ${secUpd} de sécurité.`,
                errCount > 0 ? 'error' : 'success',
            );
            await refresh();
        } catch (err) {
            notify(String(err), 'error');
        } finally {
            setRunningPatchNames([]);
            setBusy(false);
        }
    }

    function promptUpgrade(securityOnly: boolean) {
        if (patchSel.length === 0) {
            notify('Cochez au moins une cible dans le tableau.', 'error');
            return;
        }
        setConfirmDialog({kind: 'upgrade', targetNames: [...patchSel], securityOnly});
    }

    async function executeUpgrade(targetNames: string[], securityOnly: boolean) {
        setConfirmDialog(null);
        setBusy(true);
        setRunningPatchNames(targetNames);
        notify(
            securityOnly
                ? `Application des correctifs sécurité sur ${targetNames.length} cible(s)…`
                : `Mise à jour complète de ${targetNames.length} cible(s)…`,
            'busy',
        );
        setConsoleByTarget((prev) => {
            const next = {...prev};
            for (const name of targetNames) next[name] = '';
            return next;
        });
        if (targetNames[0]) setSelectedPatchTarget(targetNames[0]);
        try {
            const fn = securityOnly ? ApplySecurityUpdates : ApplyUpdates;
            const res = await fn(true, targetNames);
            const list = res ?? [];
            setChecksByName((prev) => {
                const next = {...prev};
                for (const r of list) next[r.name] = r;
                return next;
            });
            const errCount = list.filter((r) => Boolean(r.error)).length;
            notify(
                errCount > 0
                    ? `Mise à jour terminée avec ${errCount} erreur(s).`
                    : `Mise à jour appliquée sur ${list.length} cible(s).`,
                errCount > 0 ? 'error' : 'success',
            );
            await refresh();
        } catch (err) {
            notify(String(err), 'error');
        } finally {
            setRunningPatchNames([]);
            setBusy(false);
        }
    }

    async function executeReboot(targetNames: string[]) {
        setConfirmDialog(null);
        setBusy(true);
        setRunningPatchNames(targetNames);
        notify(`Redémarrage de ${targetNames.length} cible(s)…`, 'busy');
        if (targetNames[0]) setSelectedPatchTarget(targetNames[0]);
        try {
            const res = await RebootTargets(true, targetNames);
            const list = res ?? [];
            setChecksByName((prev) => {
                const next = {...prev};
                for (const rb of list) {
                    const existing = next[rb.name];
                    if (existing) {
                        next[rb.name] = {
                            ...existing,
                            reboot_required: rb.error ? existing.reboot_required : false,
                            error: rb.error || existing.error,
                        };
                    } else {
                        next[rb.name] = rb;
                    }
                }
                return next;
            });
            const errCount = list.filter((r) => Boolean(r.error)).length;
            notify(
                errCount > 0
                    ? `Redémarrage terminé avec ${errCount} erreur(s).`
                    : `Ordre de redémarrage envoyé à ${list.length} machine(s).`,
                errCount > 0 ? 'error' : 'success',
            );
            await refresh();
        } catch (err) {
            notify(String(err), 'error');
        } finally {
            setRunningPatchNames([]);
            setBusy(false);
        }
    }

    async function runInventory() {
        if (invSel.length === 0) {
            notify('Cochez au moins une cible dans le tableau.', 'error');
            return;
        }
        const batch = [...invSel];
        setBusy(true);
        setRunningInvNames(batch);
        notify(`Scan technologique sur ${batch.length} cible(s)…`, 'busy');
        try {
            const res = await ScanInventory(batch);
            const list = res ?? [];
            setInvByName((prev) => {
                const next = {...prev};
                for (const h of list) next[h.name] = h;
                return next;
            });
            const detected = list.reduce((acc, h) => acc + (h.techs?.length ?? 0), 0);
            notify(`Scan terminé (${list.length} hôtes) : ${detected} composant(s) détecté(s).`, 'success');
            await refresh();
        } catch (err) {
            notify(String(err), 'error');
        } finally {
            setRunningInvNames([]);
            setBusy(false);
        }
    }

    async function runExport(pickLocation: boolean) {
        setBusy(true);
        notify(pickLocation ? "Choix de l'emplacement…" : 'Génération du rapport Excel…', 'busy');
        try {
            const path = pickLocation
                ? await ExportExcelAs(exportWithCheck)
                : await ExportExcel(exportWithCheck);
            if (!path) {
                setStatus('');
                return;
            }
            setExportPath(path);
            notify(`Rapport enregistré : ${baseFileName(path)}`, 'success');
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
            notify(`Console de « ${selectedPatchTarget} » copiée.`, 'success');
        } catch {
            notify('Impossible de copier dans le presse-papiers.', 'error');
        }
    }

    function clearConsole() {
        if (!selectedPatchTarget) return;
        setConsoleByTarget((prev) => ({...prev, [selectedPatchTarget]: ''}));
    }

    async function openHelperSetupModal() {
        let pub = helperPubKey;
        if (!pub) {
            pub = await GetDefaultPublicKey().catch(() => '');
            setHelperPubKey(pub);
        }
        const [script, pveScript] = await Promise.all([
            GetHelperInstallScript(pub).catch(() => ''),
            GetProxmoxHelperScript(pub).catch(() => ''),
        ]);
        setHelperScript(script);
        setHelperProxmoxScript(pveScript);
        setHelperDeployResults([]);
        setPveDeployResults([]);
        setPveDeployError('');
        setShowHelperModal(true);
    }

    useEffect(() => {
        if (!showHelperModal) return;
        Promise.all([
            GetHelperInstallScript(helperPubKey).catch(() => ''),
            GetProxmoxHelperScript(helperPubKey).catch(() => ''),
        ]).then(([s, pve]) => {
            setHelperScript(s);
            setHelperProxmoxScript(pve);
        });
    }, [showHelperModal, helperPubKey]);

    async function copyTextToClipboard(text: string, successMsg: string) {
        if (!text) return;
        try {
            await navigator.clipboard.writeText(text);
            notify(successMsg, 'success');
        } catch {
            notify('Impossible de copier dans le presse-papiers.', 'error');
        }
    }

    async function runProxmoxSSHHelperDeploy(pveForm: ProxmoxSSHDeployFormState) {
        setBusy(true);
        setPveDeployResults([]);
        setPveDeployError('');
        notify(`Connexion SSH au Proxmox ${pveForm.proxmoxHost} et déploiement LXC…`, 'busy');
        try {
            const res = await DeployHelperViaProxmox(
                new executor.ProxmoxDeployRequest({
                    proxmox_host: pveForm.proxmoxHost.trim(),
                    proxmox_port: Number(pveForm.proxmoxPort) || 22,
                    proxmox_user: pveForm.proxmoxUser.trim() || 'root',
                    proxmox_pass: pveForm.proxmoxPass,
                    proxmox_key: pveForm.proxmoxKey.trim(),
                    proxmox_key_pass: pveForm.proxmoxKeyPass,
                    public_key: helperPubKey.trim(),
                    exclude_vmids: pveForm.excludeVMIDs.trim(),
                    switch_mode: pveForm.switchMode,
                }),
            );
            const list = res ?? [];
            setPveDeployResults(list);
            const okCount = list.filter((r) => r.success).length;
            const errCount = list.length - okCount;
            await refresh();
            notify(
                errCount > 0
                    ? `Proxmox LXC : ${okCount} équipé(s), ${errCount} échec(s).`
                    : `${okCount} conteneur(s) LXC équipé(s) via Proxmox !`,
                errCount > 0 ? 'error' : 'success',
            );
        } catch (err) {
            const msg = String(err);
            setPveDeployError(msg);
            notify(msg, 'error');
        } finally {
            setBusy(false);
        }
    }

    async function runBulkHelperDeploy(targetNames: string[], deployForm: HelperDeployFormState) {
        if (targetNames.length === 0) {
            notify('Sélectionnez au moins une cible.', 'error');
            return;
        }
        setBusy(true);
        setHelperDeployResults([]);
        notify(`Déploiement SSH de pachingo-helper sur ${targetNames.length} cible(s)…`, 'busy');
        try {
            const res = await DeployHelper(
                new executor.DeployHelperRequest({
                    target_names: targetNames,
                    public_key: helperPubKey.trim(),
                    admin_user: deployForm.adminUser.trim(),
                    admin_key: '',
                    admin_pass: deployForm.adminPass,
                    switch_mode: deployForm.switchMode,
                }),
            );
            const list = res ?? [];
            setHelperDeployResults(list);
            const okCount = list.filter((r) => r.success).length;
            const errCount = list.length - okCount;
            await refresh();
            notify(
                errCount > 0
                    ? `Déploiement terminé : ${okCount} équipée(s), ${errCount} échec(s).`
                    : `Micro-sonde déployée et verrouillée sur ${okCount} cible(s).`,
                errCount > 0 ? 'error' : 'success',
            );
        } catch (err) {
            notify(String(err), 'error');
        } finally {
            setBusy(false);
        }
    }

    // Global tag catalog with active host counts
    const tagStats = useMemo(() => {
        const counts = new Map<string, number>();
        for (const t of targets) {
            for (const tag of t.tags ?? []) {
                if (tag) counts.set(tag, (counts.get(tag) ?? 0) + 1);
            }
        }
        return Array.from(counts.entries()).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
    }, [targets]);

    const enabledTagStats = useMemo(() => {
        const counts = new Map<string, number>();
        for (const t of enabledTargets) {
            for (const tag of t.tags ?? []) {
                if (tag) counts.set(tag, (counts.get(tag) ?? 0) + 1);
            }
        }
        return Array.from(counts.entries()).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
    }, [enabledTargets]);

    // Parc SSH derived metrics & rows
    const enabledCount = enabledTargets.length;
    const vmCount = useMemo(() => targets.filter((t) => t.kind === 'vm').length, [targets]);
    const lxcCount = useMemo(() => targets.filter((t) => t.kind === 'lxc').length, [targets]);
    const protectedSecretsCount = useMemo(
        () => targets.filter((t) => Boolean(t.password_enc || t.sudo_password_enc || t.key_passphrase_enc)).length,
        [targets],
    );

    const filteredTargets = useMemo(() => {
        const q = targetSearch.trim().toLowerCase();
        return targets.filter((t) => {
            if (targetFilter === 'enabled' && t.enabled === false) return false;
            if (targetFilter === 'vm' && t.kind !== 'vm') return false;
            if (targetFilter === 'lxc' && t.kind !== 'lxc') return false;
            if (targetTagFilter && !(t.tags ?? []).includes(targetTagFilter)) return false;
            if (!q) return true;
            const hay = `${t.name} ${t.host} ${t.user ?? ''} ${t.jump_host ?? ''} ${(t.tags ?? []).join(' ')}`.toLowerCase();
            return hay.includes(q);
        });
    }, [targets, targetFilter, targetTagFilter, targetSearch]);

    // Unified Patch Fleet Rows & Metrics
    const checksList = useMemo(
        () => enabledTargets.map((t) => checksByName[t.name]).filter((c): c is HostResult => Boolean(c)),
        [enabledTargets, checksByName],
    );

    const totalUpdatesCount = useMemo(
        () => checksList.reduce((acc, c) => acc + (c.updates?.length ?? 0), 0),
        [checksList],
    );
    const securityUpdatesCount = useMemo(
        () => checksList.reduce((acc, c) => acc + (c.updates ?? []).filter((u) => u.severity === 'security').length, 0),
        [checksList],
    );
    const rebootHosts = useMemo(
        () => checksList.filter((c) => c.reboot_required).map((c) => c.name),
        [checksList],
    );
    const patchErrorCount = useMemo(() => checksList.filter((c) => Boolean(c.error)).length, [checksList]);

    const patchSelSet = useMemo(() => new Set(patchSel), [patchSel]);
    const runningPatchSet = useMemo(() => new Set(runningPatchNames), [runningPatchNames]);

    const filteredPatchRows = useMemo(() => {
        const q = patchHostSearch.trim().toLowerCase();
        return enabledTargets
            .map((target) => {
                const check = checksByName[target.name];
                const updCount = check?.updates?.length ?? 0;
                const secCount = (check?.updates ?? []).filter((u) => u.severity === 'security').length;
                return {target, check, updCount, secCount};
            })
            .filter(({target, check, updCount, secCount}) => {
                if (patchKindFilter !== 'all' && target.kind !== patchKindFilter) return false;
                if (patchTagFilter && !(target.tags ?? []).includes(patchTagFilter)) return false;
                if (patchStateFilter === 'updates' && updCount === 0) return false;
                if (patchStateFilter === 'security' && secCount === 0) return false;
                if (patchStateFilter === 'reboot' && !check?.reboot_required) return false;
                if (patchStateFilter === 'error' && !check?.error) return false;
                if (patchStateFilter === 'uptodate' && (!check || Boolean(check.error) || updCount > 0)) return false;
                if (patchStateFilter === 'unchecked' && Boolean(check)) return false;
                if (!q) return true;
                const hay = `${target.name} ${target.host} ${check?.os ?? ''} ${(target.tags ?? []).join(' ')}`.toLowerCase();
                return hay.includes(q);
            });
    }, [enabledTargets, checksByName, patchKindFilter, patchTagFilter, patchStateFilter, patchHostSearch]);

    const patchVisibleNames = useMemo(() => filteredPatchRows.map((r) => r.target.name), [filteredPatchRows]);
    const patchVisibleSelectedCount = useMemo(
        () => patchVisibleNames.filter((n) => patchSelSet.has(n)).length,
        [patchVisibleNames, patchSelSet],
    );
    const patchAllVisibleSelected =
        patchVisibleNames.length > 0 && patchVisibleSelectedCount === patchVisibleNames.length;
    const patchSomeVisibleSelected = patchVisibleSelectedCount > 0 && !patchAllVisibleSelected;
    const patchHasActiveFilter =
        patchKindFilter !== 'all' || patchTagFilter !== '' || patchStateFilter !== 'all' || patchHostSearch.trim() !== '';
    const patchHiddenSelectedCount = patchSel.length - patchVisibleSelectedCount;

    // Reboot button targets: checked hosts needing reboot, or all hosts needing reboot if none checked
    const actionableRebootNames = useMemo(() => {
        const checkedReboots = rebootHosts.filter((n) => patchSelSet.has(n));
        return checkedReboots.length > 0 ? checkedReboots : rebootHosts;
    }, [rebootHosts, patchSelSet]);

    function toggleAllVisiblePatch() {
        const visibleSet = new Set(patchVisibleNames);
        if (patchAllVisibleSelected) {
            setPatchSel((cur) => cur.filter((n) => !visibleSet.has(n)));
        } else {
            setPatchSel((cur) => Array.from(new Set([...cur, ...patchVisibleNames])));
        }
    }

    function handlePatchRowCheck(idx: number, name: string, ev: MouseEvent<HTMLInputElement>) {
        ev.stopPropagation();
        const willSelect = !patchSelSet.has(name);
        if (ev.shiftKey && lastPatchCheckIdx.current !== null) {
            const start = Math.min(lastPatchCheckIdx.current, idx);
            const end = Math.max(lastPatchCheckIdx.current, idx);
            const rangeNames = filteredPatchRows.slice(start, end + 1).map((r) => r.target.name);
            const rangeSet = new Set(rangeNames);
            setPatchSel((cur) =>
                willSelect
                    ? Array.from(new Set([...cur, ...rangeNames]))
                    : cur.filter((n) => !rangeSet.has(n)),
            );
        } else {
            setPatchSel((cur) => (willSelect ? [...cur, name] : cur.filter((n) => n !== name)));
        }
        lastPatchCheckIdx.current = idx;
    }

    const flatUpdates = useMemo(() => {
        const q = pkgSearch.trim().toLowerCase();
        return checksList.flatMap((c) => {
            if (pkgOnlyFocusedHost && selectedPatchTarget && c.name !== selectedPatchTarget) return [];
            return (c.updates ?? [])
                .filter((u) => {
                    if (pkgOnlySecurity && u.severity !== 'security') return false;
                    if (!q) return true;
                    return (
                        c.name.toLowerCase().includes(q) ||
                        u.package.toLowerCase().includes(q) ||
                        u.available_version.toLowerCase().includes(q)
                    );
                })
                .map((u) => ({host: c.name, ...u}));
        });
    }, [checksList, pkgSearch, pkgOnlySecurity, pkgOnlyFocusedHost, selectedPatchTarget]);

    // Unified Inventory Fleet Rows & Metrics
    const invList = useMemo(
        () => enabledTargets.map((t) => invByName[t.name]).filter((h): h is HostInventory => Boolean(h)),
        [enabledTargets, invByName],
    );
    const totalTechsCount = useMemo(
        () => invList.reduce((acc, h) => acc + (h.techs?.length ?? 0), 0),
        [invList],
    );

    const invSelSet = useMemo(() => new Set(invSel), [invSel]);
    const runningInvSet = useMemo(() => new Set(runningInvNames), [runningInvNames]);

    const filteredInvHostRows = useMemo(() => {
        const q = invSearch.trim().toLowerCase();
        return enabledTargets
            .map((target) => {
                const inv = invByName[target.name];
                const techs = inv?.techs ?? [];
                return {target, inv, techs};
            })
            .filter(({target, inv, techs}) => {
                if (invKindFilter !== 'all' && target.kind !== invKindFilter) return false;
                if (invTagFilter && !(target.tags ?? []).includes(invTagFilter)) return false;
                if (invStateFilter === 'detected' && techs.length === 0) return false;
                if (invStateFilter === 'empty' && (!inv || Boolean(inv.error) || techs.length > 0)) return false;
                if (invStateFilter === 'error' && !inv?.error) return false;
                if (invStateFilter === 'unscanned' && Boolean(inv)) return false;
                if (!q) return true;
                const techText = techs.map((t) => `${t.name} ${t.version} ${t.path ?? ''}`).join(' ');
                const hay = `${target.name} ${target.host} ${(target.tags ?? []).join(' ')} ${techText}`.toLowerCase();
                return hay.includes(q);
            });
    }, [enabledTargets, invByName, invKindFilter, invTagFilter, invStateFilter, invSearch]);

    const invVisibleNames = useMemo(() => filteredInvHostRows.map((r) => r.target.name), [filteredInvHostRows]);
    const invVisibleSelectedCount = useMemo(
        () => invVisibleNames.filter((n) => invSelSet.has(n)).length,
        [invVisibleNames, invSelSet],
    );
    const invAllVisibleSelected = invVisibleNames.length > 0 && invVisibleSelectedCount === invVisibleNames.length;
    const invSomeVisibleSelected = invVisibleSelectedCount > 0 && !invAllVisibleSelected;
    const invHasActiveFilter =
        invKindFilter !== 'all' || invTagFilter !== '' || invStateFilter !== 'all' || invSearch.trim() !== '';
    const invHiddenSelectedCount = invSel.length - invVisibleSelectedCount;

    function toggleAllVisibleInv() {
        const visibleSet = new Set(invVisibleNames);
        if (invAllVisibleSelected) {
            setInvSel((cur) => cur.filter((n) => !visibleSet.has(n)));
        } else {
            setInvSel((cur) => Array.from(new Set([...cur, ...invVisibleNames])));
        }
    }

    function handleInvRowCheck(idx: number, name: string, ev: MouseEvent<HTMLInputElement>) {
        ev.stopPropagation();
        const willSelect = !invSelSet.has(name);
        if (ev.shiftKey && lastInvCheckIdx.current !== null) {
            const start = Math.min(lastInvCheckIdx.current, idx);
            const end = Math.max(lastInvCheckIdx.current, idx);
            const rangeNames = filteredInvHostRows.slice(start, end + 1).map((r) => r.target.name);
            const rangeSet = new Set(rangeNames);
            setInvSel((cur) =>
                willSelect
                    ? Array.from(new Set([...cur, ...rangeNames]))
                    : cur.filter((n) => !rangeSet.has(n)),
            );
        } else {
            setInvSel((cur) => (willSelect ? [...cur, name] : cur.filter((n) => n !== name)));
        }
        lastInvCheckIdx.current = idx;
    }

    const filteredInvComponents = useMemo(() => {
        const q = invSearch.trim().toLowerCase();
        return filteredInvHostRows.flatMap(({target, inv, techs}) => {
            if (!inv || inv.error) return [];
            return techs
                .filter((t) => {
                    if (!q) return true;
                    return `${target.name} ${t.name} ${t.version} ${t.source} ${t.path ?? ''}`
                        .toLowerCase()
                        .includes(q);
                })
                .map((t) => ({host: target.name, kind: target.kind, ...t}));
        });
    }, [filteredInvHostRows, invSearch]);

    const filteredAudit = useMemo(() => {
        return [...audit].reverse().filter((e) => {
            if (auditFilter === 'failures') return !e.success;
            if (auditFilter === 'upgrade') return e.action.startsWith('upgrade');
            if (auditFilter === 'config') {
                return (
                    e.action.startsWith('config') ||
                    e.action.startsWith('hostkey') ||
                    e.action.startsWith('proxmox')
                );
            }
            return true;
        });
    }, [audit, auditFilter]);

    const activeConsoleText = selectedPatchTarget ? consoleByTarget[selectedPatchTarget] ?? '' : '';

    return (
        <div className="app-layout">
            {busy && <div className="busy-line" aria-hidden="true" />}

            {/* Left Minimalist Sidebar */}
            <aside className="sidebar">
                <div className="sidebar-top">
                    <div className="brand-header">
                        <img className="brand-mark" src={brandMark} alt="PachinGo" />
                        <p className="brand-title">
                            Pachin<span className="brand-accent">Go</span>
                        </p>
                    </div>

                    <div>
                        <div className="nav-section-label">ESPACE</div>
                        <nav className="sidebar-nav" aria-label="Navigation principale">
                            <button
                                type="button"
                                className={tab === 'targets' ? 'nav-item active' : 'nav-item'}
                                onClick={() => setTab('targets')}
                            >
                                <span className="nav-item-left">
                                    <IconServer />
                                    <span>Parc SSH</span>
                                </span>
                                <span className="nav-pill">{targets.length}</span>
                            </button>

                            <button
                                type="button"
                                className={tab === 'patch' ? 'nav-item active' : 'nav-item'}
                                onClick={() => setTab('patch')}
                            >
                                <span className="nav-item-left">
                                    <IconShield />
                                    <span>Correctifs</span>
                                </span>
                                {totalUpdatesCount > 0 && (
                                    <span className={securityUpdatesCount > 0 ? 'nav-pill alert' : 'nav-pill'}>
                                        {totalUpdatesCount}
                                    </span>
                                )}
                            </button>

                            <button
                                type="button"
                                className={tab === 'inventory' ? 'nav-item active' : 'nav-item'}
                                onClick={() => setTab('inventory')}
                            >
                                <span className="nav-item-left">
                                    <IconLayers />
                                    <span>Inventaire</span>
                                </span>
                                {totalTechsCount > 0 && <span className="nav-pill">{totalTechsCount}</span>}
                            </button>

                            <button
                                type="button"
                                className={tab === 'export' ? 'nav-item active' : 'nav-item'}
                                onClick={() => setTab('export')}
                            >
                                <span className="nav-item-left">
                                    <IconFileText />
                                    <span>Rapports &amp; Audit</span>
                                </span>
                            </button>
                        </nav>
                    </div>
                </div>

                <div className="sidebar-footer">
                    <button
                        type="button"
                        className="config-switcher"
                        disabled={busy}
                        title={
                            configPath
                                ? `Fichier actif : ${configPath} (cliquer pour changer)`
                                : 'Choisir un fichier YAML'
                        }
                        onClick={pickConfig}
                    >
                        <IconFolder />
                        <span className="config-switcher-text">
                            <span className="config-switcher-label">Configuration YAML</span>
                            <span className="config-switcher-file">{baseFileName(configPath)}</span>
                        </span>
                    </button>

                    <div className="sidebar-util-row">
                        <button
                            type="button"
                            className="util-btn"
                            disabled={busy}
                            title={
                                globalSettings.jump_host
                                    ? `Bastion actif : ${globalSettings.jump_host}`
                                    : 'Paramètres SSH, Bastion & Scan'
                            }
                            onClick={() => setShowSettingsModal(true)}
                        >
                            <IconSliders />
                            <span>Paramètres SSH</span>
                            {globalSettings.jump_host && <span className="bastion-dot" />}
                        </button>

                        <button
                            type="button"
                            className="util-btn icon-only"
                            title={theme === 'dark' ? 'Passer en thème clair' : 'Passer en thème sombre'}
                            aria-label="Basculer le thème clair ou sombre"
                            onClick={() => setTheme((t) => (t === 'dark' ? 'light' : 'dark'))}
                        >
                            {theme === 'dark' ? <IconSun /> : <IconMoon />}
                        </button>
                    </div>
                </div>
            </aside>

            {/* Full-Width Main Workspace */}
            <main className="main-area">
                {tab === 'targets' && (
                    <div className="view-stack">
                        <header className="page-header">
                            <div className="page-title-group">
                                <h1 className="page-title">Parc SSH</h1>
                                <p className="page-subtitle">
                                    Machines virtuelles et conteneurs LXC déclarés dans{' '}
                                    <span className="mono">{baseFileName(configPath)}</span>
                                </p>
                            </div>
                            <div className="header-actions">
                                <button
                                    type="button"
                                    className="btn btn-secondary"
                                    onClick={openHelperSetupModal}
                                    title="Script d'installation Linux du compte verrouillé pachingo-helper"
                                >
                                    <IconShield />
                                    <span>Micro-sonde</span>
                                </button>
                                <button
                                    type="button"
                                    className="btn btn-secondary"
                                    disabled={busy}
                                    onClick={() => setShowProxmoxModal(true)}
                                >
                                    <IconCloud />
                                    <span>Proxmox VE</span>
                                </button>
                                <button type="button" className="btn btn-primary" onClick={openCreateDrawer}>
                                    <IconPlus />
                                    <span>Nouvelle cible</span>
                                </button>
                            </div>
                        </header>

                        {targets.length > 0 && (
                            <div className="stat-strip">
                                <div className="stat-cell">
                                    <span className="stat-label">Hôtes configurés</span>
                                    <span className="stat-value">{targets.length}</span>
                                </div>
                                <div className="stat-cell">
                                    <span className="stat-label">
                                        <span className="dot" /> Actives
                                    </span>
                                    <span className="stat-value">{enabledCount}</span>
                                </div>
                                <div className="stat-cell">
                                    <span className="stat-label">VM / LXC</span>
                                    <span className="stat-value">
                                        {vmCount}{' '}
                                        <span className="faint" style={{fontWeight: 400}}>
                                            /
                                        </span>{' '}
                                        {lxcCount}
                                    </span>
                                </div>
                                <div className="stat-cell">
                                    <span className="stat-label">Secrets chiffrés</span>
                                    <span className="stat-value">{protectedSecretsCount}</span>
                                </div>
                            </div>
                        )}

                        <div className="surface-card">
                            <div className="card-toolbar">
                                <div className="toolbar-group">
                                    <div className="segmented" role="tablist" aria-label="Filtrer par type">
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
                                                className={targetFilter === key ? 'seg-btn active' : 'seg-btn'}
                                                onClick={() => setTargetFilter(key)}
                                            >
                                                {label}
                                            </button>
                                        ))}
                                    </div>

                                    {tagStats.length > 0 && (
                                        <select
                                            className="filter-select"
                                            value={targetTagFilter}
                                            onChange={(e) => setTargetTagFilter(e.target.value)}
                                            aria-label="Filtrer par tag"
                                        >
                                            <option value="">Tous les tags</option>
                                            {tagStats.map(([tag, count]) => (
                                                <option key={tag} value={tag}>
                                                    #{tag} ({count})
                                                </option>
                                            ))}
                                        </select>
                                    )}
                                </div>

                                <div className="search-box">
                                    <IconSearch />
                                    <input
                                        className="search-input"
                                        type="search"
                                        placeholder="Rechercher un hôte, IP, tag…"
                                        value={targetSearch}
                                        onChange={(e) => setTargetSearch(e.target.value)}
                                    />
                                </div>
                            </div>

                            {filteredTargets.length === 0 ? (
                                <div className="empty-state">
                                    <div className="empty-icon">
                                        <IconServer />
                                    </div>
                                    <p className="empty-title">
                                        {targets.length === 0 ? 'Aucune cible SSH configurée' : 'Aucun résultat'}
                                    </p>
                                    <p className="empty-desc">
                                        {targets.length === 0
                                            ? 'Ajoutez manuellement votre première machine ou importez vos hôtes depuis un cluster Proxmox VE.'
                                            : 'Aucune cible ne correspond aux critères de recherche actuels.'}
                                    </p>
                                    {targets.length === 0 && (
                                        <div className="header-actions" style={{marginTop: '6px'}}>
                                            <button
                                                type="button"
                                                className="btn btn-secondary"
                                                onClick={() => setShowProxmoxModal(true)}
                                            >
                                                <IconCloud />
                                                <span>Importer Proxmox VE</span>
                                            </button>
                                            <button
                                                type="button"
                                                className="btn btn-primary"
                                                onClick={openCreateDrawer}
                                            >
                                                <IconPlus />
                                                <span>Nouvelle cible</span>
                                            </button>
                                        </div>
                                    )}
                                </div>
                            ) : (
                                <div className="table-scroll bounded">
                                    <table className="data-table">
                                        <thead>
                                            <tr>
                                                <th>Hôte ({filteredTargets.length})</th>
                                                <th>Type</th>
                                                <th>Point d&apos;accès SSH</th>
                                                <th>Authentification</th>
                                                <th className="col-right">Actions</th>
                                            </tr>
                                        </thead>
                                        <tbody>
                                            {filteredTargets.map((t) => {
                                                const isActive = t.enabled !== false;
                                                const hasKey = Boolean(t.private_key);
                                                const hasKeyPass = Boolean(t.key_passphrase_enc);
                                                const hasSudo = Boolean(t.sudo_password_enc);
                                                const hasSSHPass = Boolean(t.password_enc);
                                                const tags = t.tags ?? [];

                                                return (
                                                    <tr
                                                        key={t.name}
                                                        className={`clickable ${isActive ? '' : 'disabled-row'}`}
                                                        onClick={() => openEditDrawer(t)}
                                                    >
                                                        <td>
                                                            <div className="host-primary">
                                                                <span
                                                                    className={isActive ? 'dot' : 'dot off'}
                                                                    title={isActive ? 'Active' : 'Désactivée'}
                                                                />
                                                                <span className="host-name">{t.name}</span>
                                                                {tags.length > 0 && (
                                                                    <span className="inline-tags">
                                                                        {tags.slice(0, 3).map((tag) => (
                                                                            <span key={tag} className="tag-pill">
                                                                                {tag}
                                                                            </span>
                                                                        ))}
                                                                        {tags.length > 3 && (
                                                                            <span className="tag-pill">
                                                                                +{tags.length - 3}
                                                                            </span>
                                                                        )}
                                                                    </span>
                                                                )}
                                                            </div>
                                                        </td>
                                                        <td>
                                                            <span className="pill pill-upper">{t.kind}</span>
                                                            {t.package_manager && (
                                                                <span
                                                                    className="mono faint"
                                                                    style={{marginLeft: '6px'}}
                                                                >
                                                                    {t.package_manager}
                                                                </span>
                                                            )}
                                                        </td>
                                                        <td className="mono">
                                                            <span>
                                                                {t.user ? `${t.user}@` : ''}
                                                                {t.host}
                                                                {t.port && t.port !== 22 ? `:${t.port}` : ''}
                                                            </span>
                                                            {t.jump_host && (
                                                                <span
                                                                    className="faint"
                                                                    style={{marginLeft: '8px', fontSize: '11.5px'}}
                                                                >
                                                                    via {t.jump_host}
                                                                </span>
                                                            )}
                                                        </td>
                                                        <td>
                                                            <div style={{display: 'flex', gap: '5px', flexWrap: 'wrap'}}>
                                                                {(t.mode
                                                                    ? t.mode === 'helper'
                                                                    : globalSettings.default_mode === 'helper') && (
                                                                    <span
                                                                        className="pill pill-accent"
                                                                        title="Exécution verrouillée via /usr/local/sbin/pachingo-helper"
                                                                    >
                                                                        Micro-sonde
                                                                    </span>
                                                                )}
                                                                {hasKey && (
                                                                    <span className="pill">
                                                                        {hasKeyPass ? 'Clé + Passphrase' : 'Clé SSH'}
                                                                    </span>
                                                                )}
                                                                {hasSudo && <span className="pill">Sudo</span>}
                                                                {hasSSHPass && (
                                                                    <span className="pill pill-warn">Mot de passe</span>
                                                                )}
                                                                {!hasKey && !hasSudo && !hasSSHPass && (
                                                                    <span className="faint" style={{fontSize: '12px'}}>
                                                                        Agent / Défaut
                                                                    </span>
                                                                )}
                                                            </div>
                                                        </td>
                                                        <td
                                                            className="col-right"
                                                            onClick={(ev) => ev.stopPropagation()}
                                                        >
                                                            <div className="row-actions">
                                                                <button
                                                                    type="button"
                                                                    className="btn btn-ghost btn-icon"
                                                                    title="Empreinte SSH SHA-256 (known_hosts)"
                                                                    onClick={() => openHostKeyModal(t.name)}
                                                                >
                                                                    <IconKey />
                                                                </button>
                                                                <button
                                                                    type="button"
                                                                    className="btn btn-ghost btn-icon"
                                                                    title="Modifier la cible"
                                                                    onClick={() => openEditDrawer(t)}
                                                                >
                                                                    <IconEdit />
                                                                </button>
                                                                <button
                                                                    type="button"
                                                                    className="btn btn-danger-ghost btn-icon"
                                                                    title="Supprimer la cible"
                                                                    onClick={() =>
                                                                        setConfirmDialog({
                                                                            kind: 'delete',
                                                                            targetName: t.name,
                                                                        })
                                                                    }
                                                                >
                                                                    <IconTrash />
                                                                </button>
                                                            </div>
                                                        </td>
                                                    </tr>
                                                );
                                            })}
                                        </tbody>
                                    </table>
                                </div>
                            )}
                        </div>
                    </div>
                )}

                {tab === 'patch' && (
                    <div className="view-stack">
                        <header className="page-header">
                            <div className="page-title-group">
                                <h1 className="page-title">Correctifs &amp; Mises à jour</h1>
                                <p className="page-subtitle">
                                    Cochez ou filtrez vos machines directement dans le tableau, puis lancez l&apos;action sur la sélection
                                </p>
                            </div>
                            <div className="header-actions">
                                <button
                                    type="button"
                                    className="btn btn-secondary"
                                    disabled={busy || patchSel.length === 0}
                                    onClick={runCheck}
                                >
                                    <IconRefresh />
                                    <span>Vérifier ({patchSel.length})</span>
                                </button>
                                <button
                                    type="button"
                                    className="btn btn-primary"
                                    disabled={busy || patchSel.length === 0}
                                    onClick={() => promptUpgrade(true)}
                                >
                                    <IconShield />
                                    <span>Patchs Sécurité ({patchSel.length})</span>
                                </button>
                                <button
                                    type="button"
                                    className="btn btn-secondary"
                                    disabled={busy || patchSel.length === 0}
                                    onClick={() => promptUpgrade(false)}
                                >
                                    <span>Tout mettre à jour ({patchSel.length})…</span>
                                </button>
                                {actionableRebootNames.length > 0 && (
                                    <button
                                        type="button"
                                        className="btn btn-danger"
                                        disabled={busy}
                                        onClick={() =>
                                            setConfirmDialog({
                                                kind: 'reboot',
                                                targetNames: actionableRebootNames,
                                            })
                                        }
                                    >
                                        <IconPower />
                                        <span>Redémarrer ({actionableRebootNames.length})</span>
                                    </button>
                                )}
                            </div>
                        </header>

                        {checksList.length > 0 && (
                            <div className="stat-strip">
                                <div className="stat-cell">
                                    <span className="stat-label">
                                        Hôtes vérifiés ({checksList.length}/{enabledCount})
                                    </span>
                                    <span className="stat-value">{totalUpdatesCount} paquets</span>
                                </div>
                                <div className="stat-cell">
                                    <span className="stat-label">Correctifs sécurité</span>
                                    <span className={securityUpdatesCount > 0 ? 'stat-value danger' : 'stat-value ok'}>
                                        {securityUpdatesCount}
                                    </span>
                                </div>
                                <div className="stat-cell">
                                    <span className="stat-label">Redémarrage requis</span>
                                    <span className={rebootHosts.length > 0 ? 'stat-value warn' : 'stat-value'}>
                                        {rebootHosts.length}
                                    </span>
                                </div>
                                <div className="stat-cell">
                                    <span className="stat-label">Erreurs SSH / PM</span>
                                    <span className={patchErrorCount > 0 ? 'stat-value danger' : 'stat-value'}>
                                        {patchErrorCount}
                                    </span>
                                </div>
                            </div>
                        )}

                        <div className="patch-grid">
                            <div className="surface-card">
                                {/* Unified Multi-Criteria Filter Bar */}
                                <div className="card-toolbar">
                                    <div className="toolbar-group">
                                        <div className="segmented" role="tablist" aria-label="Type de cible">
                                            {(
                                                [
                                                    ['all', 'Tous'],
                                                    ['vm', 'VM'],
                                                    ['lxc', 'LXC'],
                                                ] as const
                                            ).map(([key, label]) => (
                                                <button
                                                    key={key}
                                                    type="button"
                                                    className={patchKindFilter === key ? 'seg-btn active' : 'seg-btn'}
                                                    onClick={() => setPatchKindFilter(key)}
                                                >
                                                    {label}
                                                </button>
                                            ))}
                                        </div>

                                        {enabledTagStats.length > 0 && (
                                            <select
                                                className="filter-select"
                                                value={patchTagFilter}
                                                onChange={(e) => setPatchTagFilter(e.target.value)}
                                                aria-label="Filtrer par tag"
                                            >
                                                <option value="">Tous les tags</option>
                                                {enabledTagStats.map(([tag, count]) => (
                                                    <option key={tag} value={tag}>
                                                        #{tag} ({count})
                                                    </option>
                                                ))}
                                            </select>
                                        )}

                                        <select
                                            className="filter-select"
                                            value={patchStateFilter}
                                            onChange={(e) => setPatchStateFilter(e.target.value as PatchStateFilter)}
                                            aria-label="Filtrer par état"
                                        >
                                            <option value="all">Tous les états</option>
                                            <option value="updates">MAJ disponibles</option>
                                            <option value="security">Sécurité critique</option>
                                            <option value="reboot">Reboot requis</option>
                                            <option value="error">En erreur</option>
                                            <option value="uptodate">À jour</option>
                                            <option value="unchecked">Non vérifiés</option>
                                        </select>
                                    </div>

                                    <div className="search-box">
                                        <IconSearch />
                                        <input
                                            className="search-input"
                                            style={{minWidth: '185px'}}
                                            type="search"
                                            placeholder="Filtrer nom, IP, OS, tag…"
                                            value={patchHostSearch}
                                            onChange={(e) => setPatchHostSearch(e.target.value)}
                                        />
                                    </div>
                                </div>

                                {/* Compact Selection Context Bar */}
                                {enabledTargets.length > 0 && (
                                    <div className="selection-bar">
                                        <div className="selection-bar-left">
                                            <span>
                                                <span className="selection-count">{patchSel.length}</span> sur{' '}
                                                {enabledTargets.length} cochée{patchSel.length > 1 ? 's' : ''}
                                            </span>
                                            {patchHasActiveFilter && (
                                                <span className="faint">
                                                    · {filteredPatchRows.length} affichée
                                                    {filteredPatchRows.length > 1 ? 's' : ''}
                                                </span>
                                            )}
                                            {patchHasActiveFilter &&
                                                filteredPatchRows.length > 0 &&
                                                (patchHiddenSelectedCount > 0 || !patchAllVisibleSelected) && (
                                                    <button
                                                        type="button"
                                                        className="link-btn"
                                                        disabled={busy}
                                                        onClick={() => setPatchSel([...patchVisibleNames])}
                                                    >
                                                        Cibler uniquement ces {filteredPatchRows.length} filtrées
                                                    </button>
                                                )}
                                        </div>

                                        <div className="toolbar-group" style={{gap: '10px'}}>
                                            {patchHasActiveFilter && (
                                                <button
                                                    type="button"
                                                    className="link-btn"
                                                    onClick={() => {
                                                        setPatchKindFilter('all');
                                                        setPatchTagFilter('');
                                                        setPatchStateFilter('all');
                                                        setPatchHostSearch('');
                                                    }}
                                                >
                                                    Réinitialiser filtres
                                                </button>
                                            )}
                                            {patchSel.length > 0 ? (
                                                <button
                                                    type="button"
                                                    className="link-btn"
                                                    disabled={busy}
                                                    onClick={() => setPatchSel([])}
                                                >
                                                    Tout décocher
                                                </button>
                                            ) : (
                                                <button
                                                    type="button"
                                                    className="link-btn"
                                                    disabled={busy}
                                                    onClick={() => setPatchSel(enabledTargets.map((t) => t.name))}
                                                >
                                                    Tout cocher ({enabledTargets.length})
                                                </button>
                                            )}
                                        </div>
                                    </div>
                                )}

                                {enabledTargets.length === 0 ? (
                                    <div className="empty-state">
                                        <div className="empty-icon">
                                            <IconShield />
                                        </div>
                                        <p className="empty-title">Aucune cible active</p>
                                        <p className="empty-desc">
                                            Activez ou ajoutez des hôtes dans l&apos;onglet Parc SSH pour gérer leurs
                                            mises à jour.
                                        </p>
                                    </div>
                                ) : filteredPatchRows.length === 0 ? (
                                    <div className="empty-state">
                                        <p className="empty-title">Aucun hôte ne correspond aux filtres</p>
                                        <button
                                            type="button"
                                            className="btn btn-secondary btn-sm"
                                            onClick={() => {
                                                setPatchKindFilter('all');
                                                setPatchTagFilter('');
                                                setPatchStateFilter('all');
                                                setPatchHostSearch('');
                                            }}
                                        >
                                            Afficher les {enabledTargets.length} cibles
                                        </button>
                                    </div>
                                ) : (
                                    <div className="table-scroll bounded">
                                        <table className="data-table">
                                            <thead>
                                                <tr>
                                                    <th className="col-check">
                                                        <IndeterminateCheckbox
                                                            checked={patchAllVisibleSelected}
                                                            indeterminate={patchSomeVisibleSelected}
                                                            disabled={busy}
                                                            title="Cocher ou décocher les lignes affichées"
                                                            onChange={toggleAllVisiblePatch}
                                                        />
                                                    </th>
                                                    <th>Hôte</th>
                                                    <th>Système</th>
                                                    <th>Mises à jour</th>
                                                    <th>Reboot</th>
                                                    <th>État</th>
                                                </tr>
                                            </thead>
                                            <tbody>
                                                {filteredPatchRows.map(({target, check, updCount, secCount}, idx) => {
                                                    const isChecked = patchSelSet.has(target.name);
                                                    const isFocused = selectedPatchTarget === target.name;
                                                    const isRunning = runningPatchSet.has(target.name);

                                                    return (
                                                        <tr
                                                            key={target.name}
                                                            className={
                                                                isFocused ? 'clickable selected' : 'clickable'
                                                            }
                                                            onClick={() => setSelectedPatchTarget(target.name)}
                                                        >
                                                            <td
                                                                className="col-check"
                                                                onClick={(ev) => ev.stopPropagation()}
                                                            >
                                                                <input
                                                                    type="checkbox"
                                                                    checked={isChecked}
                                                                    disabled={busy}
                                                                    title="Maj + Clic pour sélectionner une plage"
                                                                    onClick={(ev) =>
                                                                        handlePatchRowCheck(idx, target.name, ev)
                                                                    }
                                                                    onChange={() => {}}
                                                                />
                                                            </td>
                                                            <td>
                                                                <div className="host-primary">
                                                                    <span className="host-name">{target.name}</span>
                                                                    <span className="pill pill-upper">
                                                                        {target.kind}
                                                                    </span>
                                                                </div>
                                                                <div
                                                                    className="mono faint"
                                                                    style={{fontSize: '11px', marginTop: '1px'}}
                                                                >
                                                                    {target.host}
                                                                    {(target.tags?.length ?? 0) > 0 &&
                                                                        ` · ${(target.tags ?? [])
                                                                            .slice(0, 2)
                                                                            .map((tg) => `#${tg}`)
                                                                            .join(' ')}`}
                                                                </div>
                                                            </td>
                                                            <td className="muted">{check?.os || '—'}</td>
                                                            <td>
                                                                {!check || check.error ? (
                                                                    <span className="faint">—</span>
                                                                ) : updCount === 0 ? (
                                                                    <span className="pill pill-ok">À jour</span>
                                                                ) : (
                                                                    <div style={{display: 'flex', gap: '5px'}}>
                                                                        <span className="pill">
                                                                            {updCount} paquet{updCount > 1 ? 's' : ''}
                                                                        </span>
                                                                        {secCount > 0 && (
                                                                            <span className="pill pill-danger">
                                                                                {secCount} sécu
                                                                            </span>
                                                                        )}
                                                                    </div>
                                                                )}
                                                            </td>
                                                            <td>
                                                                {check?.reboot_required ? (
                                                                    <div
                                                                        style={{
                                                                            display: 'inline-flex',
                                                                            alignItems: 'center',
                                                                            gap: '6px',
                                                                        }}
                                                                    >
                                                                        <span className="pill pill-warn">Requis</span>
                                                                        <button
                                                                            type="button"
                                                                            className="btn btn-danger-ghost btn-sm"
                                                                            disabled={busy}
                                                                            onClick={(ev) => {
                                                                                ev.stopPropagation();
                                                                                setConfirmDialog({
                                                                                    kind: 'reboot',
                                                                                    targetNames: [target.name],
                                                                                });
                                                                            }}
                                                                        >
                                                                            Reboot
                                                                        </button>
                                                                    </div>
                                                                ) : (
                                                                    <span className="faint" style={{fontSize: '12px'}}>
                                                                        {check ? 'Non' : '—'}
                                                                    </span>
                                                                )}
                                                            </td>
                                                            <td>
                                                                {isRunning ? (
                                                                    <span className="pill pill-accent">
                                                                        <span
                                                                            className="spinner"
                                                                            style={{width: '10px', height: '10px'}}
                                                                        />
                                                                        <span>En cours</span>
                                                                    </span>
                                                                ) : !check ? (
                                                                    <span className="faint" style={{fontSize: '12px'}}>
                                                                        Non vérifié
                                                                    </span>
                                                                ) : check.error ? (
                                                                    <div>
                                                                        <div className="err-text">{check.error}</div>
                                                                        {isHostKeyError(check.error) && (
                                                                            <button
                                                                                type="button"
                                                                                className="btn btn-secondary btn-sm"
                                                                                style={{marginTop: '5px'}}
                                                                                onClick={(ev) => {
                                                                                    ev.stopPropagation();
                                                                                    openHostKeyModal(target.name);
                                                                                }}
                                                                            >
                                                                                <IconKey />
                                                                                <span>Approuver la clé SSH</span>
                                                                            </button>
                                                                        )}
                                                                    </div>
                                                                ) : (
                                                                    <span className="pill pill-ok">OK</span>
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

                            <aside className="terminal-card" aria-label="Console SSH en direct">
                                <div className="terminal-head">
                                    <div className="terminal-title">
                                        <IconTerminal />
                                        <span>Console SSH</span>
                                        {selectedPatchTarget && (
                                            <span className="terminal-target">{selectedPatchTarget}</span>
                                        )}
                                    </div>
                                    <div className="terminal-actions">
                                        <button
                                            type="button"
                                            className="term-action-btn"
                                            disabled={!activeConsoleText}
                                            onClick={copyConsole}
                                        >
                                            <IconCopy />
                                            <span>Copier</span>
                                        </button>
                                        <button
                                            type="button"
                                            className="term-action-btn"
                                            disabled={!activeConsoleText || busy}
                                            onClick={clearConsole}
                                        >
                                            <span>Vider</span>
                                        </button>
                                    </div>
                                </div>
                                <pre className="terminal-body" ref={consoleRef}>
                                    {selectedPatchTarget ? (
                                        activeConsoleText ? (
                                            activeConsoleText.split('\n').map((line, idx) => (
                                                <div key={idx} className={consoleLineClass(line)}>
                                                    {line}
                                                </div>
                                            ))
                                        ) : (
                                            <span style={{color: '#64748b'}}>
                                                {runningPatchSet.has(selectedPatchTarget)
                                                    ? 'Connexion SSH en cours…'
                                                    : 'Cliquez sur une ligne du tableau puis lancez une opération pour suivre sa sortie SSH.'}
                                            </span>
                                        )
                                    ) : (
                                        <span style={{color: '#64748b'}}>
                                            Sélectionnez un hôte pour afficher sa sortie console.
                                        </span>
                                    )}
                                </pre>
                            </aside>
                        </div>

                        {totalUpdatesCount > 0 && (
                            <div className="surface-card">
                                <div className="card-toolbar">
                                    <div className="toolbar-group" style={{gap: '12px'}}>
                                        <h2 className="card-title">Paquets détectés ({flatUpdates.length})</h2>
                                        <div className="segmented">
                                            <button
                                                type="button"
                                                className={!pkgOnlySecurity ? 'seg-btn active' : 'seg-btn'}
                                                onClick={() => setPkgOnlySecurity(false)}
                                            >
                                                Tous
                                            </button>
                                            <button
                                                type="button"
                                                className={pkgOnlySecurity ? 'seg-btn active' : 'seg-btn'}
                                                onClick={() => setPkgOnlySecurity(true)}
                                            >
                                                Sécurité ({securityUpdatesCount})
                                            </button>
                                        </div>
                                        {selectedPatchTarget && (
                                            <label className="checkbox-label" style={{fontSize: '12px'}}>
                                                <input
                                                    type="checkbox"
                                                    checked={pkgOnlyFocusedHost}
                                                    onChange={(e) => setPkgOnlyFocusedHost(e.target.checked)}
                                                />
                                                <span>Uniquement {selectedPatchTarget}</span>
                                            </label>
                                        )}
                                    </div>

                                    <div className="search-box">
                                        <IconSearch />
                                        <input
                                            className="search-input"
                                            type="search"
                                            placeholder="Filtrer par hôte ou paquet…"
                                            value={pkgSearch}
                                            onChange={(e) => setPkgSearch(e.target.value)}
                                        />
                                    </div>
                                </div>

                                <div className="table-scroll bounded-sm">
                                    <table className="data-table">
                                        <thead>
                                            <tr>
                                                <th>Hôte</th>
                                                <th>Paquet</th>
                                                <th>Catégorie</th>
                                                <th>Version actuelle</th>
                                                <th>Version disponible</th>
                                            </tr>
                                        </thead>
                                        <tbody>
                                            {flatUpdates.map((u) => (
                                                <tr key={`${u.host}-${u.package}`}>
                                                    <td className="host-name">{u.host}</td>
                                                    <td className="mono">{u.package}</td>
                                                    <td>
                                                        {u.severity === 'security' ? (
                                                            <span className="pill pill-danger">Sécurité</span>
                                                        ) : (
                                                            <span className="pill">Standard</span>
                                                        )}
                                                    </td>
                                                    <td className="mono muted">{u.current_version || '—'}</td>
                                                    <td>
                                                        <span className="pill pill-accent mono">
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
                    </div>
                )}

                {tab === 'inventory' && (
                    <div className="view-stack">
                        <header className="page-header">
                            <div className="page-title-group">
                                <h1 className="page-title">Inventaire Technologique</h1>
                                <p className="page-subtitle">
                                    Filtrez et cochez les machines à auditer, puis consultez les stacks par hôte ou par composant
                                </p>
                            </div>
                            <div className="header-actions">
                                <button
                                    type="button"
                                    className="btn btn-primary"
                                    disabled={busy || invSel.length === 0}
                                    onClick={runInventory}
                                >
                                    <IconLayers />
                                    <span>Lancer le scan ({invSel.length})</span>
                                </button>
                            </div>
                        </header>

                        <div className="surface-card">
                            <div className="card-toolbar">
                                <div className="toolbar-group">
                                    <div className="segmented" role="tablist" aria-label="Mode d'affichage">
                                        <button
                                            type="button"
                                            className={invViewMode === 'hosts' ? 'seg-btn active' : 'seg-btn'}
                                            onClick={() => setInvViewMode('hosts')}
                                        >
                                            Par hôte ({filteredInvHostRows.length})
                                        </button>
                                        <button
                                            type="button"
                                            className={invViewMode === 'components' ? 'seg-btn active' : 'seg-btn'}
                                            onClick={() => setInvViewMode('components')}
                                        >
                                            Composants ({totalTechsCount})
                                        </button>
                                    </div>

                                    <div className="segmented" role="tablist" aria-label="Type de machine">
                                        {(
                                            [
                                                ['all', 'Tous'],
                                                ['vm', 'VM'],
                                                ['lxc', 'LXC'],
                                            ] as const
                                        ).map(([key, label]) => (
                                            <button
                                                key={key}
                                                type="button"
                                                className={invKindFilter === key ? 'seg-btn active' : 'seg-btn'}
                                                onClick={() => setInvKindFilter(key)}
                                            >
                                                {label}
                                            </button>
                                        ))}
                                    </div>

                                    {enabledTagStats.length > 0 && (
                                        <select
                                            className="filter-select"
                                            value={invTagFilter}
                                            onChange={(e) => setInvTagFilter(e.target.value)}
                                            aria-label="Filtrer par tag"
                                        >
                                            <option value="">Tous les tags</option>
                                            {enabledTagStats.map(([tag, count]) => (
                                                <option key={tag} value={tag}>
                                                    #{tag} ({count})
                                                </option>
                                            ))}
                                        </select>
                                    )}

                                    {invViewMode === 'hosts' && (
                                        <select
                                            className="filter-select"
                                            value={invStateFilter}
                                            onChange={(e) => setInvStateFilter(e.target.value as InvStateFilter)}
                                            aria-label="Filtrer par état de scan"
                                        >
                                            <option value="all">Tous les états</option>
                                            <option value="detected">Stacks détectées</option>
                                            <option value="empty">Aucune stack</option>
                                            <option value="error">En erreur</option>
                                            <option value="unscanned">Non scannés</option>
                                        </select>
                                    )}
                                </div>

                                <div className="search-box">
                                    <IconSearch />
                                    <input
                                        className="search-input"
                                        type="search"
                                        placeholder="Filtrer hôte, stack, version, chemin…"
                                        value={invSearch}
                                        onChange={(e) => setInvSearch(e.target.value)}
                                    />
                                </div>
                            </div>

                            {invViewMode === 'hosts' && enabledTargets.length > 0 && (
                                <div className="selection-bar">
                                    <div className="selection-bar-left">
                                        <span>
                                            <span className="selection-count">{invSel.length}</span> sur{' '}
                                            {enabledTargets.length} cochée{invSel.length > 1 ? 's' : ''}
                                        </span>
                                        {invHasActiveFilter && (
                                            <span className="faint">
                                                · {filteredInvHostRows.length} affichée
                                                {filteredInvHostRows.length > 1 ? 's' : ''}
                                            </span>
                                        )}
                                        {invHasActiveFilter &&
                                            filteredInvHostRows.length > 0 &&
                                            (invHiddenSelectedCount > 0 || !invAllVisibleSelected) && (
                                                <button
                                                    type="button"
                                                    className="link-btn"
                                                    disabled={busy}
                                                    onClick={() => setInvSel([...invVisibleNames])}
                                                >
                                                    Cibler uniquement ces {filteredInvHostRows.length} filtrées
                                                </button>
                                            )}
                                    </div>

                                    <div className="toolbar-group" style={{gap: '10px'}}>
                                        {invHasActiveFilter && (
                                            <button
                                                type="button"
                                                className="link-btn"
                                                onClick={() => {
                                                    setInvKindFilter('all');
                                                    setInvTagFilter('');
                                                    setInvStateFilter('all');
                                                    setInvSearch('');
                                                }}
                                            >
                                                Réinitialiser filtres
                                            </button>
                                        )}
                                        {invSel.length > 0 ? (
                                            <button
                                                type="button"
                                                className="link-btn"
                                                disabled={busy}
                                                onClick={() => setInvSel([])}
                                            >
                                                Tout décocher
                                            </button>
                                        ) : (
                                            <button
                                                type="button"
                                                className="link-btn"
                                                disabled={busy}
                                                onClick={() => setInvSel(enabledTargets.map((t) => t.name))}
                                            >
                                                Tout cocher ({enabledTargets.length})
                                            </button>
                                        )}
                                    </div>
                                </div>
                            )}

                            {invViewMode === 'hosts' ? (
                                enabledTargets.length === 0 ? (
                                    <div className="empty-state">
                                        <div className="empty-icon">
                                            <IconLayers />
                                        </div>
                                        <p className="empty-title">Aucune cible active</p>
                                        <p className="empty-desc">
                                            Ajoutez ou activez des machines dans Parc SSH pour lancer un inventaire.
                                        </p>
                                    </div>
                                ) : filteredInvHostRows.length === 0 ? (
                                    <div className="empty-state">
                                        <p className="empty-title">Aucun hôte ne correspond aux filtres</p>
                                        <button
                                            type="button"
                                            className="btn btn-secondary btn-sm"
                                            onClick={() => {
                                                setInvKindFilter('all');
                                                setInvTagFilter('');
                                                setInvStateFilter('all');
                                                setInvSearch('');
                                            }}
                                        >
                                            Réinitialiser les filtres
                                        </button>
                                    </div>
                                ) : (
                                    <div className="table-scroll bounded">
                                        <table className="data-table">
                                            <thead>
                                                <tr>
                                                    <th className="col-check">
                                                        <IndeterminateCheckbox
                                                            checked={invAllVisibleSelected}
                                                            indeterminate={invSomeVisibleSelected}
                                                            disabled={busy}
                                                            title="Cocher ou décocher les lignes affichées"
                                                            onChange={toggleAllVisibleInv}
                                                        />
                                                    </th>
                                                    <th>Hôte</th>
                                                    <th>Type</th>
                                                    <th>Technologies détectées</th>
                                                    <th>État</th>
                                                </tr>
                                            </thead>
                                            <tbody>
                                                {filteredInvHostRows.map(({target, inv, techs}, idx) => {
                                                    const isChecked = invSelSet.has(target.name);
                                                    const isRunning = runningInvSet.has(target.name);

                                                    return (
                                                        <tr
                                                            key={target.name}
                                                            className={techs.length > 0 ? 'clickable' : ''}
                                                            onClick={() => {
                                                                if (techs.length > 0) {
                                                                    setInvSearch(target.name);
                                                                    setInvViewMode('components');
                                                                }
                                                            }}
                                                        >
                                                            <td
                                                                className="col-check"
                                                                onClick={(ev) => ev.stopPropagation()}
                                                            >
                                                                <input
                                                                    type="checkbox"
                                                                    checked={isChecked}
                                                                    disabled={busy}
                                                                    title="Maj + Clic pour sélectionner une plage"
                                                                    onClick={(ev) =>
                                                                        handleInvRowCheck(idx, target.name, ev)
                                                                    }
                                                                    onChange={() => {}}
                                                                />
                                                            </td>
                                                            <td>
                                                                <div className="host-primary">
                                                                    <span className="host-name">{target.name}</span>
                                                                    {(target.tags ?? []).slice(0, 2).map((tag) => (
                                                                        <span key={tag} className="tag-pill">
                                                                            {tag}
                                                                        </span>
                                                                    ))}
                                                                </div>
                                                                <div
                                                                    className="mono faint"
                                                                    style={{fontSize: '11px', marginTop: '1px'}}
                                                                >
                                                                    {target.host}
                                                                </div>
                                                            </td>
                                                            <td>
                                                                <span className="pill pill-upper">{target.kind}</span>
                                                            </td>
                                                            <td>
                                                                {!inv || inv.error ? (
                                                                    <span className="faint">—</span>
                                                                ) : techs.length === 0 ? (
                                                                    <span className="faint" style={{fontSize: '12px'}}>
                                                                        Aucune stack cible détectée
                                                                    </span>
                                                                ) : (
                                                                    <div className="stack-pills">
                                                                        {techs.slice(0, 4).map((t, i) => (
                                                                            <span
                                                                                key={`${t.name}-${i}`}
                                                                                className="pill pill-accent"
                                                                                title={t.path || t.source}
                                                                            >
                                                                                {t.name}{' '}
                                                                                <span className="mono">{t.version}</span>
                                                                            </span>
                                                                        ))}
                                                                        {techs.length > 4 && (
                                                                            <span className="pill">
                                                                                +{techs.length - 4}
                                                                            </span>
                                                                        )}
                                                                    </div>
                                                                )}
                                                            </td>
                                                            <td>
                                                                {isRunning ? (
                                                                    <span className="pill pill-accent">
                                                                        <span
                                                                            className="spinner"
                                                                            style={{width: '10px', height: '10px'}}
                                                                        />
                                                                        <span>Scan…</span>
                                                                    </span>
                                                                ) : !inv ? (
                                                                    <span className="faint" style={{fontSize: '12px'}}>
                                                                        Non scanné
                                                                    </span>
                                                                ) : inv.error ? (
                                                                    <span className="err-text">{inv.error}</span>
                                                                ) : (
                                                                    <span className="pill pill-ok">
                                                                        {techs.length} stack{techs.length > 1 ? 's' : ''}
                                                                    </span>
                                                                )}
                                                            </td>
                                                        </tr>
                                                    );
                                                })}
                                            </tbody>
                                        </table>
                                    </div>
                                )
                            ) : filteredInvComponents.length === 0 ? (
                                <div className="empty-state">
                                    <div className="empty-icon">
                                        <IconLayers />
                                    </div>
                                    <p className="empty-title">
                                        {invList.length === 0 ? 'Aucun scan effectué' : 'Aucun composant correspondant'}
                                    </p>
                                    <p className="empty-desc">
                                        {invList.length === 0
                                            ? 'Cochez vos hôtes dans la vue « Par hôte » puis cliquez sur Lancer le scan.'
                                            : 'Ajustez votre recherche ou revenez à la vue Par hôte.'}
                                    </p>
                                </div>
                            ) : (
                                <div className="table-scroll bounded">
                                    <table className="data-table">
                                        <thead>
                                            <tr>
                                                <th>Hôte</th>
                                                <th>Type</th>
                                                <th>Technologie</th>
                                                <th>Version</th>
                                                <th>Source</th>
                                                <th>Emplacement</th>
                                            </tr>
                                        </thead>
                                        <tbody>
                                            {filteredInvComponents.map((c, i) => (
                                                <tr key={`${c.host}-${c.name}-${c.path}-${i}`}>
                                                    <td className="host-name">{c.host}</td>
                                                    <td>
                                                        <span className="pill pill-upper">{c.kind}</span>
                                                    </td>
                                                    <td>
                                                        <span className="pill pill-accent">{c.name}</span>
                                                    </td>
                                                    <td className="mono">{c.version}</td>
                                                    <td>
                                                        <span className="pill">{c.source}</span>
                                                    </td>
                                                    <td className="mono muted">{c.path || '—'}</td>
                                                </tr>
                                            ))}
                                        </tbody>
                                    </table>
                                </div>
                            )}
                        </div>
                    </div>
                )}

                {tab === 'export' && (
                    <div className="view-stack">
                        <header className="page-header">
                            <div className="page-title-group">
                                <h1 className="page-title">Rapports &amp; Audit</h1>
                                <p className="page-subtitle">
                                    Export Excel multi-feuilles et traçabilité locale des opérations SSH
                                </p>
                            </div>
                            <div className="header-actions">
                                <button
                                    type="button"
                                    className="btn btn-secondary"
                                    disabled={busy}
                                    onClick={() => runExport(true)}
                                >
                                    <span>Enregistrer sous…</span>
                                </button>
                                <button
                                    type="button"
                                    className="btn btn-primary"
                                    disabled={busy}
                                    onClick={() => runExport(false)}
                                >
                                    <IconDownload />
                                    <span>Exporter (.xlsx)</span>
                                </button>
                            </div>
                        </header>

                        <div className="export-strip">
                            <div className="export-options">
                                <label className="checkbox-label">
                                    <input
                                        type="checkbox"
                                        checked={exportWithCheck}
                                        disabled={busy}
                                        onChange={(e) => setExportWithCheck(e.target.checked)}
                                    />
                                    <span>Inclure la feuille des mises à jour disponibles (Updates)</span>
                                </label>
                                {defaultExportsDir && (
                                    <span className="muted" style={{fontSize: '12px'}}>
                                        Dossier d&apos;export : <code className="mono">{defaultExportsDir}</code>
                                    </span>
                                )}
                            </div>
                            {defaultExportsDir && (
                                <button
                                    type="button"
                                    className="btn btn-ghost btn-sm"
                                    onClick={() => handleOpenExport(defaultExportsDir)}
                                >
                                    <IconFolder />
                                    <span>Ouvrir le dossier</span>
                                </button>
                            )}
                        </div>

                        {exportPath && (
                            <div className="export-saved-bar">
                                <span>
                                    Dernier classeur généré : <strong className="mono">{exportPath}</strong>
                                </span>
                                <div className="header-actions">
                                    <button
                                        type="button"
                                        className="btn btn-secondary btn-sm"
                                        onClick={() => handleOpenExport(exportPath)}
                                    >
                                        Ouvrir le fichier
                                    </button>
                                    <button
                                        type="button"
                                        className="btn btn-secondary btn-sm"
                                        onClick={() => handleOpenExport(parentDir(exportPath))}
                                    >
                                        Afficher le dossier
                                    </button>
                                </div>
                            </div>
                        )}

                        <div className="surface-card">
                            <div className="card-toolbar">
                                <h2 className="card-title">Journal d&apos;audit ({filteredAudit.length})</h2>
                                <div className="toolbar-group">
                                    <div className="segmented">
                                        {(
                                            [
                                                ['all', 'Tous'],
                                                ['failures', 'Échecs'],
                                                ['upgrade', 'Mises à jour'],
                                                ['config', 'Configuration'],
                                            ] as const
                                        ).map(([key, label]) => (
                                            <button
                                                key={key}
                                                type="button"
                                                className={auditFilter === key ? 'seg-btn active' : 'seg-btn'}
                                                onClick={() => setAuditFilter(key)}
                                            >
                                                {label}
                                            </button>
                                        ))}
                                    </div>
                                    <button
                                        type="button"
                                        className="btn btn-ghost btn-icon"
                                        disabled={busy}
                                        title="Actualiser le journal"
                                        onClick={() => refresh().catch((e) => notify(String(e), 'error'))}
                                    >
                                        <IconRefresh />
                                    </button>
                                </div>
                            </div>

                            {filteredAudit.length === 0 ? (
                                <div className="empty-state">
                                    <div className="empty-icon">
                                        <IconFileText />
                                    </div>
                                    <p className="empty-title">Aucun événement d&apos;audit</p>
                                    <p className="empty-desc">
                                        Les opérations exécutées depuis cette station apparaîtront automatiquement ici.
                                    </p>
                                </div>
                            ) : (
                                <div className="table-scroll bounded">
                                    <table className="data-table">
                                        <thead>
                                            <tr>
                                                <th>Date &amp; heure</th>
                                                <th>Opérateur</th>
                                                <th>Action</th>
                                                <th>Cible</th>
                                                <th>Statut</th>
                                                <th>Détail</th>
                                            </tr>
                                        </thead>
                                        <tbody>
                                            {filteredAudit.map((e, i) => (
                                                <tr key={`${e.time}-${i}`}>
                                                    <td className="mono muted" title={e.time}>
                                                        {formatAuditTime(e.time)}
                                                    </td>
                                                    <td>{e.user}</td>
                                                    <td>
                                                        <span
                                                            className={
                                                                e.action.startsWith('upgrade') || e.action === 'reboot'
                                                                    ? 'pill pill-warn'
                                                                    : 'pill'
                                                            }
                                                        >
                                                            {e.action}
                                                        </span>
                                                    </td>
                                                    <td className="host-name">{e.target || '—'}</td>
                                                    <td>
                                                        {e.success ? (
                                                            <span className="pill pill-ok">Succès</span>
                                                        ) : (
                                                            <span className="pill pill-danger">Échec</span>
                                                        )}
                                                    </td>
                                                    <td className={e.success ? 'mono muted' : 'err-text'}>
                                                        {e.detail || '—'}
                                                    </td>
                                                </tr>
                                            ))}
                                        </tbody>
                                    </table>
                                </div>
                            )}
                        </div>
                    </div>
                )}
            </main>

            {/* Non-Intrusive Floating Toast */}
            {status && (
                <div className={`toast-floating ${statusTone}`} role="status">
                    <div className="toast-left">
                        {busy && <span className="spinner" aria-hidden="true" />}
                        <span>{status}</span>
                    </div>
                    {busy ? (
                        <button type="button" className="btn btn-danger-ghost btn-sm" onClick={handleCancelOp}>
                            Annuler
                        </button>
                    ) : (
                        <button
                            type="button"
                            className="btn btn-ghost btn-icon"
                            aria-label="Fermer la notification"
                            onClick={() => setStatus('')}
                        >
                            <IconX />
                        </button>
                    )}
                </div>
            )}

            {/* Slide-Over Target Create / Edit Drawer */}
            <TargetDrawer
                open={drawerOpen}
                editing={editing}
                busy={busy}
                form={form}
                setForm={setForm}
                tagsInput={tagsInput}
                setTagsInput={setTagsInput}
                hasStoredSSHPass={hasStoredSSHPass}
                hasStoredSudoPass={hasStoredSudoPass}
                hasStoredKeyPass={hasStoredKeyPass}
                clearSSHPass={clearSSHPass}
                setClearSSHPass={setClearSSHPass}
                clearSudoPass={clearSudoPass}
                setClearSudoPass={setClearSudoPass}
                clearKeyPass={clearKeyPass}
                setClearKeyPass={setClearKeyPass}
                onClose={() => setDrawerOpen(false)}
                onSubmit={onSaveTarget}
            />

            {/* Modals */}
            <ConfirmModal
                dialog={confirmDialog}
                busy={busy}
                onClose={() => setConfirmDialog(null)}
                onDelete={executeDelete}
                onUpgrade={executeUpgrade}
                onReboot={executeReboot}
            />

            <HostKeyModal
                state={hostKeyDialog}
                onClose={() => setHostKeyDialog(null)}
                onToggleReplace={(replaceMismatch) =>
                    setHostKeyDialog((cur) => (cur ? {...cur, replaceMismatch} : null))
                }
                onApprove={approveHostKey}
            />

            <GlobalSettingsModal
                open={showSettingsModal}
                busy={busy}
                settings={globalSettings}
                setSettings={setGlobalSettings}
                scanRootsText={scanRootsText}
                setScanRootsText={setScanRootsText}
                onOpenHelperGuide={() => {
                    setShowSettingsModal(false);
                    openHelperSetupModal();
                }}
                onClose={() => setShowSettingsModal(false)}
                onSubmit={onSaveGlobalSettings}
            />

            <HelperSetupModal
                open={showHelperModal}
                busy={busy}
                targets={targets}
                defaultMode={globalSettings.default_mode || 'standard'}
                defaultPrivateKey={globalSettings.default_private_key || '~/.ssh/id_ed25519'}
                publicKey={helperPubKey}
                setPublicKey={setHelperPubKey}
                installScript={helperScript}
                proxmoxScript={helperProxmoxScript}
                deployResults={helperDeployResults}
                pveDeployResults={pveDeployResults}
                pveDeployError={pveDeployError}
                onPickPrivateKey={() => SelectPrivateKeyFile().catch(() => '')}
                onRunProxmoxSSHDeploy={runProxmoxSSHHelperDeploy}
                onProbeProxmoxHostKey={openEndpointHostKeyModal}
                onRunBulkDeploy={runBulkHelperDeploy}
                onCopyText={copyTextToClipboard}
                onClose={() => setShowHelperModal(false)}
            />

            <ProxmoxModal
                open={showProxmoxModal}
                busy={busy}
                pveReq={pveReq}
                setPveReq={setPveReq}
                pveSSHUser={pveSSHUser}
                setPveSSHUser={setPveSSHUser}
                pveSSHKey={pveSSHKey}
                setPveSSHKey={setPveSSHKey}
                pveGuests={pveGuests}
                setPveGuests={setPveGuests}
                onClose={() => setShowProxmoxModal(false)}
                onDiscover={runProxmoxDiscover}
                onImport={runProxmoxImport}
            />
        </div>
    );
}

export default App;
