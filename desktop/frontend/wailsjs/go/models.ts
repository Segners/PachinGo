export namespace audit {
	export class Event {
	    time: any;
	    user: string;
	    action: string;
	    target?: string;
	    success: boolean;
	    detail?: string;

	    static createFrom(source: any = {}) {
	        return new Event(source);
	    }

	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.time = source["time"];
	        this.user = source["user"];
	        this.action = source["action"];
	        this.target = source["target"];
	        this.success = source["success"];
	        this.detail = source["detail"];
	    }
	}
}

export namespace config {
	export class Target {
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

	    static createFrom(source: any = {}) {
	        return new Target(source);
	    }

	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.name = source["name"];
	        this.kind = source["kind"];
	        this.host = source["host"];
	        this.user = source["user"];
	        this.port = source["port"];
	        this.private_key = source["private_key"];
	        this.key_passphrase_enc = source["key_passphrase_enc"];
	        this.password_enc = source["password_enc"];
	        this.sudo_password_enc = source["sudo_password_enc"];
	        this.jump_host = source["jump_host"];
	        this.mode = source["mode"];
	        this.package_manager = source["package_manager"];
	        this.tags = source["tags"];
	        this.enabled = source["enabled"];
	    }
	}
}

export namespace patch {
	export class Update {
	    package: string;
	    current_version: string;
	    available_version: string;
	    severity: string;

	    static createFrom(source: any = {}) {
	        return new Update(source);
	    }

	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.package = source["package"];
	        this.current_version = source["current_version"];
	        this.available_version = source["available_version"];
	        this.severity = source["severity"];
	    }
	}
}

export namespace executor {
	export class HostResult {
	    name: string;
	    kind: string;
	    host: string;
	    os?: string;
	    updates?: patch.Update[];
	    reboot_required: boolean;
	    error?: string;

	    static createFrom(source: any = {}) {
	        return new HostResult(source);
	    }

	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.name = source["name"];
	        this.kind = source["kind"];
	        this.host = source["host"];
	        this.os = source["os"];
	        this.updates = Array.isArray(source["updates"])
	            ? source["updates"].map((u: any) => new patch.Update(u))
	            : source["updates"];
	        this.reboot_required = source["reboot_required"];
	        this.error = source["error"];
	    }
	}

	export class DeployHelperRequest {
	    target_names: string[];
	    public_key: string;
	    admin_user: string;
	    admin_key: string;
	    admin_pass: string;
	    switch_mode: boolean;

	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.target_names = source["target_names"] ?? [];
	        this.public_key = source["public_key"] ?? "";
	        this.admin_user = source["admin_user"] ?? "";
	        this.admin_key = source["admin_key"] ?? "";
	        this.admin_pass = source["admin_pass"] ?? "";
	        this.switch_mode = source["switch_mode"] !== false;
	    }
	}

	export class DeployHelperResult {
	    name: string;
	    host: string;
	    arch?: string;
	    success: boolean;
	    detail?: string;
	    error?: string;

	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.name = source["name"] ?? "";
	        this.host = source["host"] ?? "";
	        this.arch = source["arch"];
	        this.success = Boolean(source["success"]);
	        this.detail = source["detail"];
	        this.error = source["error"];
	    }
	}

	export class ProxmoxDeployRequest {
	    proxmox_host: string;
	    proxmox_port: number;
	    proxmox_user: string;
	    proxmox_pass: string;
	    proxmox_key: string;
	    proxmox_key_pass: string;
	    public_key: string;
	    exclude_vmids: string;
	    switch_mode: boolean;

	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.proxmox_host = source["proxmox_host"] ?? "";
	        this.proxmox_port = source["proxmox_port"] ?? 22;
	        this.proxmox_user = source["proxmox_user"] ?? "root";
	        this.proxmox_pass = source["proxmox_pass"] ?? "";
	        this.proxmox_key = source["proxmox_key"] ?? "";
	        this.proxmox_key_pass = source["proxmox_key_pass"] ?? "";
	        this.public_key = source["public_key"] ?? "";
	        this.exclude_vmids = source["exclude_vmids"] ?? "";
	        this.switch_mode = source["switch_mode"] !== false;
	    }
	}

	export class ProxmoxLXCDeployResult {
	    vmid: number;
	    name: string;
	    ips?: string[];
	    arch?: string;
	    success: boolean;
	    detail?: string;
	    error?: string;

	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.vmid = source["vmid"] ?? 0;
	        this.name = source["name"] ?? "";
	        this.ips = source["ips"] ?? [];
	        this.arch = source["arch"];
	        this.success = Boolean(source["success"]);
	        this.detail = source["detail"];
	        this.error = source["error"];
	    }
	}
}

export namespace inventory {
	export class Tech {
	    name: string;
	    version: string;
	    source: string;
	    path?: string;

	    static createFrom(source: any = {}) {
	        return new Tech(source);
	    }

	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.name = source["name"];
	        this.version = source["version"];
	        this.source = source["source"];
	        this.path = source["path"];
	    }
	}

	export class HostInventory {
	    name: string;
	    kind: string;
	    host: string;
	    os?: string;
	    techs: Tech[];
	    error?: string;

	    static createFrom(source: any = {}) {
	        return new HostInventory(source);
	    }

	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.name = source["name"];
	        this.kind = source["kind"];
	        this.host = source["host"];
	        this.os = source["os"];
	        this.techs = Array.isArray(source["techs"])
	            ? source["techs"].map((t: any) => new Tech(t))
	            : [];
	        this.error = source["error"];
	    }
	}
}

export namespace main {
	export class TargetSecrets {
	    ssh_password: string;
	    sudo_password: string;
	    key_passphrase: string;
	    clear_ssh_password: boolean;
	    clear_sudo_password: boolean;
	    clear_key_passphrase: boolean;

	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.ssh_password = source["ssh_password"] ?? "";
	        this.sudo_password = source["sudo_password"] ?? "";
	        this.key_passphrase = source["key_passphrase"] ?? "";
	        this.clear_ssh_password = Boolean(source["clear_ssh_password"]);
	        this.clear_sudo_password = Boolean(source["clear_sudo_password"]);
	        this.clear_key_passphrase = Boolean(source["clear_key_passphrase"]);
	    }
	}

	export class GlobalSettings {
	    concurrency: number;
	    default_user: string;
	    default_port: number;
	    connect_timeout: string;
	    command_timeout: string;
	    known_hosts: string;
	    default_private_key: string;
	    jump_host: string;
	    jump_user: string;
	    jump_private_key: string;
	    default_mode: string;
	    scan_roots: string[];

	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.concurrency = source["concurrency"] ?? 8;
	        this.default_user = source["default_user"] ?? "root";
	        this.default_port = source["default_port"] ?? 22;
	        this.connect_timeout = source["connect_timeout"] ?? "10s";
	        this.command_timeout = source["command_timeout"] ?? "5m";
	        this.known_hosts = source["known_hosts"] ?? "~/.ssh/known_hosts";
	        this.default_private_key = source["default_private_key"] ?? "";
	        this.jump_host = source["jump_host"] ?? "";
	        this.jump_user = source["jump_user"] ?? "";
	        this.jump_private_key = source["jump_private_key"] ?? "";
	        this.default_mode = source["default_mode"] ?? "standard";
	        this.scan_roots = source["scan_roots"] ?? [];
	    }
	}
}

export namespace proxmox {
	export class DiscoverRequest {
	    base_url: string;
	    token_id: string;
	    token_secret: string;
	    insecure_skip_verify: boolean;
	    only_running: boolean;

	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.base_url = source["base_url"] ?? "";
	        this.token_id = source["token_id"] ?? "";
	        this.token_secret = source["token_secret"] ?? "";
	        this.insecure_skip_verify = Boolean(source["insecure_skip_verify"]);
	        this.only_running = Boolean(source["only_running"]);
	    }
	}

	export class Guest {
	    node: string;
	    vmid: number;
	    name: string;
	    kind: string;
	    status: string;
	    host: string;
	    tags?: string[];

	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.node = source["node"] ?? "";
	        this.vmid = source["vmid"] ?? 0;
	        this.name = source["name"] ?? "";
	        this.kind = source["kind"] ?? "vm";
	        this.status = source["status"] ?? "";
	        this.host = source["host"] ?? "";
	        this.tags = source["tags"] ?? [];
	    }
	}
}

export namespace sshx {
	export class HostKeyInfo {
	    host: string;
	    port: number;
	    key_type: string;
	    fingerprint: string;
	    known_hosts_path: string;
	    status: string;
	    line: string;

	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.host = source["host"] ?? "";
	        this.port = source["port"] ?? 22;
	        this.key_type = source["key_type"] ?? "";
	        this.fingerprint = source["fingerprint"] ?? "";
	        this.known_hosts_path = source["known_hosts_path"] ?? "";
	        this.status = source["status"] ?? "unknown";
	        this.line = source["line"] ?? "";
	    }
	}
}
