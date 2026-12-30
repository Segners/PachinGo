import {main, proxmox, sshx} from '../wailsjs/go/models';

export type Target = {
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
    mode?: string;
    package_manager?: string;
    tags?: string[];
    enabled?: boolean;
};

export type HostResult = {
    name: string;
    kind: string;
    host: string;
    os?: string;
    updates?: { package: string; current_version: string; available_version: string; severity?: string }[];
    reboot_required: boolean;
    error?: string;
};

export type HostInventory = {
    name: string;
    kind: string;
    host: string;
    os?: string;
    techs: { name: string; version: string; source: string; path?: string }[];
    error?: string;
};

export type AuditEvent = {
    time: string;
    user: string;
    action: string;
    target?: string;
    success: boolean;
    detail?: string;
};

export type Tab = 'targets' | 'patch' | 'inventory' | 'export';
export type ThemeMode = 'light' | 'dark';
export type StatusTone = 'info' | 'success' | 'error' | 'busy';

export type ConfirmDialogState =
    | { kind: 'delete'; targetName: string }
    | { kind: 'upgrade'; targetNames: string[]; securityOnly: boolean }
    | { kind: 'reboot'; targetNames: string[] }
    | null;

export type HostKeyDialogState = {
    targetName: string;
    endpoint?: { host: string; port: number };
    loading: boolean;
    info: sshx.HostKeyInfo | null;
    error: string;
    replaceMismatch: boolean;
} | null;

export type TargetFormState = Target & {
    ssh_password?: string;
    sudo_password?: string;
    key_passphrase?: string;
};

export type ProxmoxGuestItem = proxmox.Guest & { selected: boolean };

export const emptyForm: TargetFormState = {
    name: '',
    kind: 'vm',
    host: '',
    user: '',
    port: 22,
    private_key: '~/.ssh/id_ed25519',
    jump_host: '',
    mode: '',
    package_manager: '',
    tags: [],
    enabled: true,
    ssh_password: '',
    sudo_password: '',
    key_passphrase: '',
};

export const defaultGlobalSettings: main.GlobalSettings = {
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
    default_mode: 'standard',
    scan_roots: ['/var/www', '/opt', '/srv', '/app', '$HOME'],
};

export const HOST_VALID_RE = /^[a-zA-Z0-9.:-]+$/;
export const USER_VALID_RE = /^[a-zA-Z_][a-zA-Z0-9._-]{0,62}\$?$/;

export function formatAuditTime(iso: string): string {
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

export function baseFileName(filePath: string): string {
    if (!filePath) return 'config.yml';
    const idx = Math.max(filePath.lastIndexOf('/'), filePath.lastIndexOf('\\'));
    return idx >= 0 ? filePath.slice(idx + 1) : filePath;
}

export function parentDir(filePath: string): string {
    const idx = Math.max(filePath.lastIndexOf('/'), filePath.lastIndexOf('\\'));
    return idx > 0 ? filePath.slice(0, idx) : filePath;
}

export function isHostKeyError(errText?: string): boolean {
    if (!errText) return false;
    const low = errText.toLowerCase();
    return (
        low.includes('known_hosts') ||
        low.includes('knownhosts') ||
        low.includes('key is unknown') ||
        low.includes('key mismatch')
    );
}

export function consoleLineClass(line: string): string {
    const trimmed = line.trimStart();
    if (trimmed.startsWith('✓')) return 'console-line ok';
    if (trimmed.startsWith('✗')) return 'console-line err';
    if (trimmed.startsWith('⚠')) return 'console-line warn';
    if (trimmed.startsWith('→')) return 'console-line step';
    return 'console-line';
}
