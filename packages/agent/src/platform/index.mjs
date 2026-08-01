/**
 * Cross-platform host abstraction.
 *
 * The agent runs the same code on Windows, Linux and macOS. Everything that
 * differs per OS is isolated behind this interface, so the control plane and
 * job loop never branch on platform.
 */
import os from 'node:os';
import fs from 'node:fs';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

const run = promisify(execFile);

export function detectPlatform() {
  const p = process.platform;
  if (p === 'win32')  return 'windows';
  if (p === 'darwin') return 'macos';
  return 'linux';
}

/* ────────────────────────────────────────────────────────── Windows ─────── */
const windows = {
  family: 'windows',
  shell: 'powershell.exe',
  shellArgs: (cmd) => ['-NoProfile', '-NonInteractive', '-Command', cmd],

  async osInfo() {
    let version = os.release();
    try {
      const { stdout } = await run('powershell.exe',
        ['-NoProfile', '-Command', '(Get-CimInstance Win32_OperatingSystem).Caption']);
      version = stdout.trim() || version;
    } catch {}
    return { os_family: 'windows', os_version: version, kernel: `NT ${os.release()}`,
             arch: os.arch() === 'x64' ? 'x86_64' : os.arch(), distro: null };
  },

  async capabilities() {
    return { vcpu: os.cpus().length, ram_mb: Math.round(os.totalmem() / 1048576),
             gpu: false, rdp: true, session_shadow: true, universal_print: true };
  },

  serviceInstall: `
# Register as a Windows service (run elevated)
New-Service -Name citadel-agent -BinaryPathName "C:\\Program Files\\Citadel\\agent.exe" \`
  -DisplayName "Citadel Host Agent" -StartupType Automatic
Set-Service -Name citadel-agent -Status Running`,

  // Local-user primitives (mirrors the server-side planner)
  localUser: {
    create: (u, o) => [
      `$p = ConvertTo-SecureString '${o.password}' -AsPlainText -Force`,
      `New-LocalUser -Name '${u}' -FullName '${o.full_name ?? u}' -Password $p`,
      `Add-LocalGroupMember -Group '${o.primary_group ?? 'Remote Desktop Users'}' -Member '${u}'`
    ],
    delete:  (u) => [`Remove-LocalUser -Name '${u}'`],
    enable:  (u) => [`Enable-LocalUser -Name '${u}'`],
    disable: (u) => [`Disable-LocalUser -Name '${u}'`],
    setPassword: (u, pw) =>
      [`Set-LocalUser -Name '${u}' -Password (ConvertTo-SecureString '${pw}' -AsPlainText -Force)`],
    exists: async (u) => {
      try { await run('powershell.exe',
        ['-NoProfile','-Command',`Get-LocalUser -Name '${u}'`]); return true; }
      catch { return false; }
    }
  },

  async sessions() {
    try {
      const { stdout } = await run('query', ['user']);
      return stdout.trim().split('\n').slice(1).map(l => ({ raw: l.trim() }));
    } catch { return []; }
  },

  securityChecks: [
    { id: 'W-01', name: 'RDP NLA enabled',
      cmd: `(Get-ItemProperty 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp').UserAuthentication` },
    { id: 'W-02', name: 'SMBv1 disabled',
      cmd: `(Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol).State` },
    { id: 'W-03', name: 'Defender real-time protection',
      cmd: `(Get-MpComputerStatus).RealTimeProtectionEnabled` },
    { id: 'W-04', name: 'LSASS protected process',
      cmd: `(Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa').RunAsPPL` }
  ]
};

/* ──────────────────────────────────────────────────────────── Linux ─────── */
const linux = {
  family: 'linux',
  shell: '/bin/sh',
  shellArgs: (cmd) => ['-c', cmd],

  async osInfo() {
    let distro = null, version = os.release();
    try {
      const rel = fs.readFileSync('/etc/os-release', 'utf8');
      distro  = /^NAME="?([^"\n]+)/m.exec(rel)?.[1] ?? null;
      version = /^VERSION_ID="?([^"\n]+)/m.exec(rel)?.[1] ?? version;
    } catch {}
    return { os_family: 'linux', os_version: version, kernel: os.release(),
             arch: os.arch() === 'x64' ? 'x86_64' : os.arch(), distro };
  },

  async capabilities() {
    let gpu = false;
    try { gpu = fs.existsSync('/dev/dri') || fs.existsSync('/dev/nvidia0'); } catch {}
    const display = !!(process.env.WAYLAND_DISPLAY || process.env.DISPLAY)
      || fs.existsSync('/tmp/.X11-unix');
    return { vcpu: os.cpus().length, ram_mb: Math.round(os.totalmem() / 1048576),
             gpu, x11: display, wayland: !!process.env.WAYLAND_DISPLAY,
             systemd: fs.existsSync('/run/systemd/system') };
  },

  serviceInstall: `
# /etc/systemd/system/citadel-agent.service
[Unit]
Description=Citadel Host Agent
After=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/citadel-agent
Restart=always
RestartSec=5
User=root
Environment=CITADEL_API=https://api.citadel.example
EnvironmentFile=-/etc/citadel/agent.env
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/etc /home /var/lib/citadel

[Install]
WantedBy=multi-user.target`,

  localUser: {
    create: (u, o) => {
      const flags = ['--create-home', `--shell ${o.login_shell ?? '/bin/bash'}`,
        `--comment '${(o.full_name ?? u).replace(/'/g, "")}'`];
      if (o.primary_group) flags.push(`--gid ${o.primary_group}`);
      if (o.home_dir)      flags.push(`--home-dir ${o.home_dir}`);
      if (o.expires_on)    flags.push(`--expiredate ${o.expires_on}`);
      return [
        `useradd ${flags.join(' ')} ${u}`,
        `echo '${u}:${o.password}' | chpasswd`,
        `chage --maxdays ${o.rotate_days ?? 90} ${u}`
      ];
    },
    delete:  (u) => [`userdel --remove ${u}`],
    enable:  (u) => [`usermod --unlock --expiredate '' ${u}`],
    disable: (u) => [`usermod --lock --expiredate 1 ${u}`],
    setPassword: (u, pw) => [`echo '${u}:${pw}' | chpasswd`],
    exists: async (u) => { try { await run('id', [u]); return true; } catch { return false; } }
  },

  async sessions() {
    try {
      const { stdout } = await run('who', []);
      return stdout.trim().split('\n').filter(Boolean).map(l => ({ raw: l.trim() }));
    } catch { return []; }
  },

  securityChecks: [
    { id: 'L-01', name: 'SSH root login disabled',
      cmd: `grep -E '^PermitRootLogin' /etc/ssh/sshd_config || echo 'default'` },
    { id: 'L-02', name: 'Password auth over SSH',
      cmd: `grep -E '^PasswordAuthentication' /etc/ssh/sshd_config || echo 'default'` },
    { id: 'L-03', name: 'Unowned world-writable files in /etc',
      cmd: `find /etc -xdev -type f -perm -0002 2>/dev/null | head -5` },
    { id: 'L-04', name: 'Firewall active',
      cmd: `(command -v ufw >/dev/null && ufw status) || (command -v firewall-cmd >/dev/null && firewall-cmd --state) || echo none` },
    { id: 'L-05', name: 'Unexpected cron entries',
      cmd: `ls -la /etc/cron.d/ 2>/dev/null | tail -n +4 | head -5` }
  ]
};

/* ──────────────────────────────────────────────────────────── macOS ─────── */
const macos = {
  family: 'macos',
  shell: '/bin/sh',
  shellArgs: (cmd) => ['-c', cmd],

  async osInfo() {
    let version = os.release();
    try { const { stdout } = await run('sw_vers', ['-productVersion']);
      version = stdout.trim(); } catch {}
    return { os_family: 'macos', os_version: version, kernel: `Darwin ${os.release()}`,
             arch: os.arch() === 'arm64' ? 'arm64' : 'x86_64', distro: 'macOS' };
  },

  async capabilities() {
    let appleSilicon = os.arch() === 'arm64';
    return { vcpu: os.cpus().length, ram_mb: Math.round(os.totalmem() / 1048576),
             gpu: true, apple_silicon: appleSilicon,
             screen_recording_requires_tcc: true, full_disk_access_required: true };
  },

  serviceInstall: `
<!-- /Library/LaunchDaemons/dev.citadel.agent.plist -->
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>Label</key><string>dev.citadel.agent</string>
  <key>ProgramArguments</key>
  <array><string>/usr/local/bin/citadel-agent</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardErrorPath</key><string>/var/log/citadel-agent.err</string>
</dict></plist>
<!-- Requires Full Disk Access + Screen Recording grants in TCC.
     Deploy the PPPC profile via MDM; the agent will not prompt interactively. -->`,

  localUser: {
    create: (u, o) => [
      `dscl . -create /Users/${u}`,
      `dscl . -create /Users/${u} UserShell ${o.login_shell ?? '/bin/zsh'}`,
      `dscl . -create /Users/${u} RealName '${(o.full_name ?? u).replace(/'/g, '')}'`,
      `dscl . -create /Users/${u} UniqueID ${o.uid_number ?? '$(dscl . -list /Users UniqueID | awk \'{print $2}\' | sort -n | tail -1 | xargs -I{} expr {} + 1)'}`,
      `dscl . -create /Users/${u} PrimaryGroupID ${o.gid_number ?? 20}`,
      `dscl . -create /Users/${u} NFSHomeDirectory /Users/${u}`,
      `dscl . -passwd /Users/${u} '${o.password}'`,
      `createhomedir -c -u ${u}`,
      ...(o.primary_group ? [`dseditgroup -o edit -a ${u} -t user ${o.primary_group}`] : [])
    ],
    delete:  (u) => [`sysadminctl -deleteUser ${u}`],
    enable:  (u) => [`dscl . -delete /Users/${u} AuthenticationAuthority ";DisabledUser;"`],
    disable: (u) => [`dscl . -create /Users/${u} AuthenticationAuthority ";DisabledUser;"`],
    setPassword: (u, pw) => [`dscl . -passwd /Users/${u} '${pw}'`],
    exists: async (u) => { try { await run('id', [u]); return true; } catch { return false; } }
  },

  async sessions() {
    try {
      const { stdout } = await run('who', []);
      return stdout.trim().split('\n').filter(Boolean).map(l => ({ raw: l.trim() }));
    } catch { return []; }
  },

  securityChecks: [
    { id: 'M-01', name: 'System Integrity Protection', cmd: `csrutil status` },
    { id: 'M-02', name: 'FileVault enabled',           cmd: `fdesetup status` },
    { id: 'M-03', name: 'Gatekeeper enabled',          cmd: `spctl --status` },
    { id: 'M-04', name: 'Application firewall',
      cmd: `/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate` },
    { id: 'M-05', name: 'Unsigned LaunchDaemons',
      cmd: `ls /Library/LaunchDaemons/ 2>/dev/null | head -5` }
  ]
};

const TABLE = { windows, linux, macos };

export function platform(family = detectPlatform()) {
  const p = TABLE[family];
  if (!p) throw new Error(`unsupported platform: ${family}`);
  return p;
}

/**
 * Commands that remove the agent service on each platform, in order.
 *
 * Rendered host-side for the same reason provisioning plans are rendered
 * server-side: exactly one place in the codebase knows how each OS unregisters
 * a service, and the job loop stays platform-free.
 */
export function uninstallPlan(family = detectPlatform()) {
  switch (family) {
    case 'windows': return [
      'Stop-Service -Name "CitadelAgent" -Force -ErrorAction SilentlyContinue',
      'Set-Service -Name "CitadelAgent" -StartupType Disabled',
      'sc.exe delete CitadelAgent'
    ];
    case 'linux': return [
      'systemctl stop citadel-agent.service',
      'systemctl disable citadel-agent.service',
      'rm -f /etc/systemd/system/citadel-agent.service',
      'systemctl daemon-reload'
    ];
    case 'macos': return [
      'launchctl bootout system /Library/LaunchDaemons/com.citadel.agent.plist || true',
      'rm -f /Library/LaunchDaemons/com.citadel.agent.plist'
    ];
    default: throw new Error(`unsupported platform: ${family}`);
  }
}

/** Execute one shell step on the current platform. */
export async function execStep(cmd, { dryRun = false, family = detectPlatform() } = {}) {
  const p = platform(family);
  if (dryRun) return { cmd, dry_run: true, would_run: `${p.shell} ${p.shellArgs(cmd).join(' ')}` };
  try {
    const { stdout, stderr } = await run(p.shell, p.shellArgs(cmd), { timeout: 60_000 });
    return { cmd, ok: true, stdout: stdout.trim().slice(0, 4000), stderr: stderr.trim().slice(0, 2000) };
  } catch (e) {
    return { cmd, ok: false, error: e.message, code: e.code ?? null };
  }
}
