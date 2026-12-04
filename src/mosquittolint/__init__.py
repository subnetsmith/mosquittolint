"""Check a Mosquitto MQTT broker config for risky settings.

Reads mosquitto.conf (and any include_dir files), works out what each
listener really allows, then reads the password and ACL files it points at.
Assumes Mosquitto 2.x defaults (anonymous off, local-only with no listener).
"""
import argparse
import os
import sys
from dataclasses import dataclass, field
from pathlib import Path

SEVERITIES = ["HIGH", "MEDIUM", "LOW", "INFO"]

# Options that per_listener_settings moves from "whole broker" to "this listener".
SECURITY_KEYS = {"allow_anonymous", "password_file", "acl_file", "plugin",
                 "auth_plugin", "psk_file"}
LOOPBACK = {"127.0.0.1", "::1", "localhost"}
OLD_TLS = {"tlsv1", "tlsv1.1"}
WRITE_ACCESS = {"write", "readwrite"}


@dataclass
class Line:
    path: str
    lineno: int
    key: str
    args: list

    @property
    def where(self):
        return f"{self.path}:{self.lineno}"


@dataclass
class Finding:
    severity: str
    check: str
    where: str
    message: str


@dataclass
class Listener:
    port: str
    bind: str  # "" means all interfaces
    where: str
    settings: dict = field(default_factory=dict)  # key -> Line

    def is_network(self):
        # port 0 with a path is a Unix socket: only local processes can reach it.
        if self.port == "0":
            return False
        iface = self.settings.get("bind_interface")
        if iface and iface.args and iface.args[0] == "lo":
            return False
        return self.bind not in LOOPBACK

    def name(self):
        return f"listener {self.port}" + (f" {self.bind}" if self.bind else "")


def read_config(path, allow_include=True):
    """Return the config as a list of Lines, following include_dir once."""
    lines = []
    with open(path, encoding="utf-8", errors="replace") as fh:
        for n, raw in enumerate(fh, 1):
            text = raw.strip()
            # Mosquitto only treats # as a comment at the start of a line.
            if not text or text.startswith("#"):
                continue
            key, *args = text.split()
            if key == "include_dir" and args and allow_include:
                inc = resolve(args[0], path)
                # Mosquitto reads *.conf files in sorted order; nested include_dir is not allowed.
                for conf in sorted(Path(inc).glob("*.conf")):
                    lines += read_config(str(conf), allow_include=False)
                continue
            lines.append(Line(Path(path).as_posix(), n, key, args))
    return lines


def resolve(name, config_path):
    """Find a file named in the config: as given, else beside the config file."""
    p = Path(name)
    if not (p.is_absolute() or p.exists()):
        p = Path(config_path).parent / p
    return p


def build_listeners(lines):
    """Group options under the listener they apply to.

    Returns (listeners, global_settings). Options before the first `listener`
    line belong to the default listener (made by `port`/`bind_address`).
    """
    per_listener = any(l.key == "per_listener_settings" and l.args[:1] == ["true"] for l in lines)
    glob = {}
    default = Listener("1883", "", "", {})
    has_default = False
    listeners = []
    current = default
    for l in lines:
        if l.key == "listener":
            port = l.args[0] if l.args else "1883"
            bind = l.args[1] if len(l.args) > 1 else ""
            current = Listener(port, bind, l.where, {})
            listeners.append(current)
            continue
        if l.key == "port":
            default.port, default.where, has_default = (l.args or ["1883"])[0], l.where, True
        elif l.key == "bind_address":
            default.bind, has_default = (l.args or [""])[0], True
            default.where = default.where or l.where
        if l.key in SECURITY_KEYS and not per_listener:
            glob[l.key] = l
        else:
            current.settings[l.key] = l
    if has_default:
        listeners.insert(0, default)
    elif not listeners:
        # Mosquitto 2.x with no listener at all only listens on localhost:1883.
        implicit = Listener("1883", "localhost", "(none)", default.settings)
        listeners.append(implicit)
    if not per_listener:
        for lst in listeners:
            lst.settings = {**lst.settings, **glob}
    return listeners, glob


def flag(settings, key):
    l = settings.get(key)
    return bool(l and l.args and l.args[0].lower() == "true")


def check_listener(lst):
    s = lst.settings
    out = []
    anon = flag(s, "allow_anonymous")
    if lst.where == "(none)" and "allow_anonymous" not in s:
        anon = True  # 2.x "local only mode" lets anonymous clients in from this machine
    plugin = "plugin" in s or "auth_plugin" in s
    acl = "acl_file" in s or plugin
    cert_login = flag(s, "use_identity_as_username") or flag(s, "use_subject_as_username")
    login = "password_file" in s or plugin or "psk_file" in s or cert_login
    tls = "certfile" in s or "psk_hint" in s
    net = lst.is_network()
    name = lst.name()
    where = lst.where

    if net and anon and not acl:
        out.append(Finding("HIGH", "anonymous-open", s["allow_anonymous"].where,
                           f"{name}: anyone who can reach this port can read and write every topic "
                           "(allow_anonymous true, no acl_file)"))
    elif net and anon:
        out.append(Finding("MEDIUM", "anonymous-allowed", s["allow_anonymous"].where,
                           f"{name}: anonymous clients are allowed; only the ACL limits them"))
    # PSK logins need psk_hint, which is itself TLS, so only passwords can leak here.
    if net and ("password_file" in s or plugin) and not tls:
        kind = "websockets" if s.get("protocol") and s["protocol"].args[:1] == ["websockets"] else "MQTT"
        out.append(Finding("MEDIUM", "cleartext-login", where,
                           f"{name}: usernames and passwords cross the network in clear {kind} "
                           "(no certfile); add TLS or bind to localhost"))
    if net and login and not anon and not acl:
        out.append(Finding("LOW", "no-acl", where,
                           f"{name}: no acl_file, so every logged-in user can read and write every topic"))
    if not anon and not login:
        out.append(Finding("INFO", "no-way-in", where,
                           f"{name}: anonymous is off and there is no password_file, plugin or "
                           "certificate login, so every client gets 'not authorised'"))
    ver = s.get("tls_version")
    if tls and ver and ver.args and ver.args[0].lower() in OLD_TLS:
        out.append(Finding("MEDIUM", "old-tls", ver.where,
                           f"{name}: tls_version {ver.args[0]} is broken; use tlsv1.2 or tlsv1.3"))
    if net and "allow_anonymous" not in s and login:
        out.append(Finding("INFO", "anonymous-unset", where,
                           f"{name}: allow_anonymous not set: off on Mosquitto 2.x, ON on 1.x; "
                           "set it to false explicitly"))
    return out


def check_password_file(line, config_path):
    path = resolve(line.args[0], config_path)
    out = []
    try:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return [Finding("INFO", "unreadable", line.where, f"could not read password_file {path.as_posix()}")]
    out += check_file_mode(path, line, "password_file")
    for n, raw in enumerate(text.splitlines(), 1):
        if not raw.strip() or ":" not in raw:
            continue
        user, secret = raw.strip().split(":", 1)
        # Never print the secret itself, only the user and the line.
        if secret.startswith("$7$"):
            continue
        if secret.startswith("$6$"):
            out.append(Finding("LOW", "old-hash", f"{path.as_posix()}:{n}",
                               f"user '{user}' uses the old SHA-512 hash; re-add it with mosquitto_passwd 2.x (PBKDF2)"))
        else:
            out.append(Finding("HIGH", "plaintext-password", f"{path.as_posix()}:{n}",
                               f"user '{user}' has a plain-text password; hash the file with mosquitto_passwd -U"))
    return out


def check_file_mode(path, line, what):
    # Windows has no Unix permission bits worth reading here.
    if os.name != "posix":
        return []
    mode = os.stat(path).st_mode
    if mode & 0o004:
        return [Finding("MEDIUM", "readable-secrets", line.where,
                        f"{what} {path.as_posix()} is world-readable (mode {mode & 0o777:o}); chmod 600 or 640")]
    return []


def check_psk_file(line, config_path):
    path = resolve(line.args[0], config_path)
    return check_file_mode(path, line, "psk_file") if path.exists() else []


def check_acl_file(line, config_path):
    path = resolve(line.args[0], config_path)
    try:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return [Finding("INFO", "unreadable", line.where, f"could not read acl_file {path.as_posix()}")]
    out = []
    user = None  # lines before the first `user` line apply to anonymous clients
    for n, raw in enumerate(text.splitlines(), 1):
        parts = raw.split()
        if not parts or parts[0].startswith("#"):
            continue
        if parts[0] == "user":
            user = " ".join(parts[1:])
            continue
        if parts[0] not in ("topic", "pattern") or len(parts) < 2:
            continue
        # `topic #` with no access word means readwrite.
        access, topic = (parts[1], parts[2]) if len(parts) > 2 else ("readwrite", parts[1])
        if topic != "#" or access not in WRITE_ACCESS:
            continue
        if parts[0] == "pattern":
            who = "every user (pattern line)"
        else:
            who = f"user '{user}'" if user else "anonymous clients"
        sev = "LOW" if user and parts[0] == "topic" else "HIGH"
        out.append(Finding(sev, "acl-write-all", f"{path.as_posix()}:{n}",
                           f"{who} can {access} every topic (#), including other devices' command topics"))
    return out


def lint(config_path):
    lines = read_config(config_path)
    listeners, glob = build_listeners(lines)
    findings = []
    if all(l.where == "(none)" for l in listeners):
        findings.append(Finding("INFO", "local-only", str(config_path),
                                "no listener line: Mosquitto 2.x only accepts clients on this machine"))
    for l in lines:
        if l.key in ("port", "bind_address"):
            findings.append(Finding("INFO", "deprecated", l.where,
                                    f"'{l.key}' is deprecated; use 'listener <port> [address]'"))
    seen = set()  # several listeners often share one password or ACL file: check it once
    for lst in listeners:
        findings += check_listener(lst)
        for key, fn in (("password_file", check_password_file), ("acl_file", check_acl_file),
                        ("psk_file", check_psk_file)):
            line = lst.settings.get(key)
            if line and line.args and resolve(line.args[0], line.path) not in seen:
                seen.add(resolve(line.args[0], line.path))
                findings += fn(line, line.path)
    findings.sort(key=lambda f: SEVERITIES.index(f.severity))
    return findings, listeners


def main(argv=None):
    ap = argparse.ArgumentParser(prog="mosquittolint",
                                 description="Check a Mosquitto config for risky settings.")
    ap.add_argument("config", help="path to mosquitto.conf")
    ap.add_argument("--min", choices=SEVERITIES, default="INFO",
                    help="hide findings below this severity (default: show all)")
    args = ap.parse_args(argv)
    if not Path(args.config).is_file():
        print(f"mosquittolint: {args.config}: not a file", file=sys.stderr)
        return 2
    try:
        findings, listeners = lint(args.config)
    except (OSError, UnicodeError) as e:
        print(f"mosquittolint: {e}", file=sys.stderr)
        return 2
    limit = SEVERITIES.index(args.min)
    shown = [f for f in findings if SEVERITIES.index(f.severity) <= limit]
    nets = sum(l.is_network() for l in listeners)
    print(f"{args.config}: {len(listeners)} listener(s), {nets} reachable from the network")
    for f in shown:
        print(f"  {f.severity:<6} {f.check:<19} {f.where}\n         {f.message}")
    if not shown:
        print("  no findings")
    # Exit 1 when something MEDIUM or worse was found, so it can gate a CI job or a cron alert.
    return 1 if any(f.severity in ("HIGH", "MEDIUM") for f in findings) else 0
