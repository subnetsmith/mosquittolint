"""Check a Mosquitto MQTT broker config for risky settings.

Reads mosquitto.conf (and any include_dir files), works out what each
listener really allows, then reads the password and ACL files it points at.
Follows the parsing rules in Mosquitto's own src/conf.c for 2.0 and 2.1.
"""
import argparse
import ipaddress
import json
import os
import shlex
import sys
from dataclasses import dataclass, field
from pathlib import Path

SEVERITIES = ["HIGH", "MEDIUM", "LOW", "INFO"]
COLOURS = {"HIGH": "31", "MEDIUM": "33", "LOW": "34", "INFO": "34"}

# Where the config lives: here, Linux packages, the Docker image, Homebrew, snap, Windows.
USUAL_PLACES = [
    "mosquitto.conf",
    "/etc/mosquitto/mosquitto.conf",
    "/mosquitto/config/mosquitto.conf",
    "/usr/local/etc/mosquitto/mosquitto.conf",
    "/opt/homebrew/etc/mosquitto/mosquitto.conf",
    "/var/snap/mosquitto/common/mosquitto.conf",
    "C:/Program Files/mosquitto/mosquitto.conf",
]

# Options that per_listener_settings moves from "whole broker" to "this listener".
SECURITY_KEYS = {"allow_anonymous", "password_file", "acl_file", "psk_file"}
PLUGIN_KEYS = {"plugin", "auth_plugin", "global_plugin", "plugin_load"}
BRIDGE_KEYS = {"address", "addresses", "username", "password"}

# Written before the first `listener` line, these make Mosquitto open one more
# listener, on 1883. The value is the default, which 2.0 does not count.
EXTRA_LISTENER_KEYS = {
    "bind_interface": None, "cafile": None, "capath": None, "certfile": None,
    "keyfile": None, "ciphers": None, "crlfile": None, "psk_hint": None,
    "socket_domain": None, "max_connections": "-1", "max_qos": "2", "protocol": "mqtt",
    "require_certificate": "false", "use_identity_as_username": "false",
    "use_subject_as_username": "false", "use_username_as_clientid": "false",
    "password_file": None, "psk_file": None,  # only reach a listener with per_listener_settings
}


@dataclass
class Line:
    path: str
    lineno: int
    key: str
    value: str  # everything after the key: file names may contain spaces

    @property
    def args(self):
        return self.value.split()

    @property
    def first(self):
        return self.args[0] if self.args else ""

    @property
    def where(self):
        return f"{self.path}:{self.lineno}"


@dataclass
class Finding:
    severity: str
    check: str
    where: str
    message: str
    fix: str


@dataclass
class Plugin:
    line: Line
    opts: dict = field(default_factory=dict)  # plugin_opt_* key -> Line

    def file(self):
        # `plugin_load <name> <path>` has a name first; the others are just the path.
        value = self.line.value
        if self.line.key == "plugin_load":
            value = value.partition(" ")[2]
        return value.replace("\\", "/").rsplit("/", 1)[-1]

    # Two plugins shipped with Mosquitto store or tag messages: they never check a login.
    # Any plugin this tool does not know is assumed to check both logins and topics.
    def checks_logins(self):
        return not any(n in self.file() for n in ("persist", "sparkplug", "acl_file"))

    def checks_topics(self):
        return not any(n in self.file() for n in ("persist", "sparkplug", "password_file"))


@dataclass
class Listener:
    port: str
    bind: str  # "" means all interfaces
    where: str
    settings: dict = field(default_factory=dict)  # key -> Line
    plugins: list = field(default_factory=list)

    def is_network(self):
        # port 0 with a path is a Unix socket: only local processes can reach it.
        if self.port == "0":
            return False
        iface = self.settings.get("bind_interface")
        return not (iface and iface.first == "lo") and not is_loopback(self.bind)

    def name(self):
        return f"listener {self.port}" + (f" {self.bind}" if self.bind else "")

    def on(self, key):
        return is_true(self.settings.get(key))

    def tls(self):
        return "certfile" in self.settings or "psk_hint" in self.settings

    def cert_login(self):
        return self.tls() and (self.on("use_identity_as_username") or self.on("use_subject_as_username"))

    def gated(self):
        """A stranger cannot connect: the TLS handshake needs a client certificate or key."""
        return self.tls() and ("psk_hint" in self.settings or self.on("require_certificate")
                               or self.cert_login())

    def anonymous(self):
        if self.cert_login():
            return False  # the name always comes from the certificate or key
        for key in ("listener_allow_anonymous", "allow_anonymous"):  # 2.1's per-listener one wins
            if key in self.settings:
                return self.on(key)
        # With no listener line at all, 2.x lets anonymous clients in from this machine only.
        return self.where == "(none)"

    def file_line(self, key):
        """The line naming the password or ACL file, also when 2.1's plugin for it is used."""
        if key in self.settings:
            return self.settings[key]
        for p in self.plugins:
            if key in p.file() and "plugin_opt_" + key in p.opts:
                return p.opts["plugin_opt_" + key]
        return None


@dataclass
class Bridge:
    name: str
    where: str
    settings: dict = field(default_factory=dict)


def is_true(line):
    # Mosquitto accepts exactly true/1 and false/0, and will not start on anything else.
    return bool(line) and line.first in ("true", "1")


def is_loopback(host):
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host == "localhost"


def include_order(path):
    # Same order as Mosquitto: letters without case first, upper case before lower.
    return [(c.upper(), c) for c in path.name]


def read_config(path, included=False):
    """Return the config as a list of Lines, following include_dir once."""
    lines = []
    with open(path, encoding="utf-8-sig", errors="replace") as fh:
        for n, raw in enumerate(fh, 1):
            text = raw.strip()
            # Mosquitto only treats # as a comment at the start of a line.
            if not text or text.startswith("#"):
                continue
            key, _, value = text.partition(" ")
            line = Line(Path(path).as_posix(), n, key, value.strip())
            if key == "include_dir" and line.value and not included:
                folder = resolve(line.value, path)
                if os.path.isdir(folder) and os.access(folder, os.R_OK):
                    for conf in sorted(Path(folder).glob("*.conf"), key=include_order):
                        lines += read_config(str(conf), included=True)
                    continue
            lines.append(line)  # an include_dir that stays in the list could not be read
    return lines


def resolve(name, config_path):
    """Find a file named in the config.

    A relative name is looked up beside the config. So is the last part of a path
    that does not exist here: a config for Docker says /mosquitto/config/passwd,
    but on the host that file sits next to mosquitto.conf.
    """
    p = Path(name)
    here = Path(config_path).parent
    for candidate in ([p] if p.is_absolute() else [here / p, p]) + [here / p.name]:
        if os.path.exists(candidate):
            return candidate
    return p


def build(lines):
    """Group options under the listener or bridge they apply to."""
    per_listener = any(l.key == "per_listener_settings" and is_true(l) for l in lines)
    default = Listener("1883", "", "")  # collects options written before any listener line
    shared = Listener("", "", "")       # security options that apply to every listener
    listeners, bridges, loaded = [], [], {}
    # Each file starts again at the default listener, and the main file carries on
    # where it was after include_dir, so the current section is kept per file.
    listener_in, bridge_in, plugin_in = {}, {}, {}
    explicit_default = False
    for l in lines:
        current = listener_in.get(l.path, default)
        if l.key == "listener":
            port, _, bind = l.value.partition(" ")
            current = listener_in[l.path] = Listener(port or "1883", bind.strip(), l.where)
            listeners.append(current)
        elif l.key == "port":
            default.port, default.where, explicit_default = l.first or "1883", l.where, True
        elif l.key == "bind_address":
            default.bind, default.where, explicit_default = l.first, default.where or l.where, True
        elif l.key == "connection":
            bridge_in[l.path] = Bridge(l.value, l.where)
            bridges.append(bridge_in[l.path])
        elif l.key.startswith(("bridge_", "remote_")) or l.key in BRIDGE_KEYS:
            if l.path in bridge_in:
                bridge_in[l.path].settings[l.key] = l
        elif l.key in PLUGIN_KEYS:
            plugin = plugin_in[l.path] = Plugin(l)
            if l.key == "plugin_load":  # 2.1: loaded here, attached later by plugin_use
                loaded[l.first] = plugin
            else:
                (current if per_listener and l.key != "global_plugin" else shared).plugins.append(plugin)
        elif l.key == "plugin_use":
            if l.value in loaded:
                current.plugins.append(loaded[l.value])
        elif l.key.startswith(("plugin_opt_", "auth_opt_")):
            if l.path in plugin_in:
                plugin_in[l.path].opts[l.key] = l
        elif l.key in SECURITY_KEYS and not per_listener:
            shared.settings[l.key] = l
        else:
            current.settings[l.key] = l

    extra = None
    if explicit_default:
        listeners.insert(0, default)
    elif not listeners:
        # Mosquitto 2.x with no listener at all only listens on localhost:1883.
        default.bind, default.where = "localhost", "(none)"
        listeners.append(default)
    else:
        extra = next((l for k, l in default.settings.items()
                      if k in EXTRA_LISTENER_KEYS and l.first != EXTRA_LISTENER_KEYS[k]), None)
        if extra:
            default.where = extra.where
            listeners.insert(0, default)
    for lst in listeners:
        lst.settings = {**shared.settings, **lst.settings}
        lst.plugins = shared.plugins + lst.plugins
    return listeners, bridges, extra


def check_listener(lst):
    s = lst.settings
    name, net, anon = lst.name(), lst.is_network(), lst.anonymous()
    passwords = "password_file" in s or any(p.checks_logins() for p in lst.plugins)
    acl = "acl_file" in s or any(p.checks_topics() for p in lst.plugins)
    out = []

    if net and anon and not lst.gated():
        line = s.get("listener_allow_anonymous") or s["allow_anonymous"]
        if acl:
            out.append(Finding("MEDIUM", "anonymous-allowed", line.where,
                               f"{name}: anonymous clients are allowed; only the ACL or plugin limits them",
                               f"{line.key} false, if every client can log in"))
        else:
            fix = f"{line.key} false" + ("" if passwords else
                                         "   and   password_file /etc/mosquitto/passwd   "
                                         "(no such file yet? mosquitto_passwd -c /etc/mosquitto/passwd <user>)")
            out.append(Finding("HIGH", "anonymous-open", line.where,
                               f"{name}: anyone who can reach this port can read and write every topic "
                               f"({line.key} {line.first}, no acl_file)", fix))
    if net and passwords and not lst.tls():
        kind = "websockets" if "protocol" in s and s["protocol"].first == "websockets" else "MQTT"
        out.append(Finding("MEDIUM", "cleartext-login", lst.where,
                           f"{name}: usernames and passwords cross the network in clear {kind} (no certfile)",
                           "add certfile and keyfile under this listener, or, if only this machine uses it: "
                           f"listener {lst.port} 127.0.0.1"))
    if net and not acl and (lst.gated() or (passwords and not anon)):
        who = "logged-in user" if not anon else "client with a certificate or key"
        out.append(Finding("LOW", "no-acl", lst.where,
                           f"{name}: no acl_file, so every {who} can read and write every topic",
                           "acl_file /etc/mosquitto/acl   with, per device: user <name>, then topic readwrite <its topic>/#"))
    if not anon and not passwords and not lst.cert_login():
        out.append(Finding("INFO", "no-way-in", lst.where,
                           f"{name}: anonymous is off and there is no password_file, plugin or "
                           "certificate login, so every client gets 'not authorised'",
                           "password_file /etc/mosquitto/passwd   "
                           "(no such file yet? mosquitto_passwd -c /etc/mosquitto/passwd <user>)"))
    ver = s.get("tls_version")
    if lst.tls() and ver and ver.first in ("tlsv1", "tlsv1.1"):
        out.append(Finding("MEDIUM", "old-tls", ver.where,
                           f"{name}: {ver.first} is insecure, and Mosquitto 2.1 will not start with it",
                           "tls_version tlsv1.2"))
    return out


def check_bridge(bridge):
    s = bridge.settings
    out = []
    addresses = [a for k in ("address", "addresses") if k in s for a in s[k].args]
    hosts = [a.rsplit(":", 1)[0].strip("[]") if a.count(":") == 1 or a.startswith("[") else a
             for a in addresses]
    remote = not all(is_loopback(h) for h in hosts)
    # Mosquitto only turns TLS on for a bridge when one of these is set, whatever the port is.
    tls = any(k in s for k in ("bridge_cafile", "bridge_capath", "bridge_psk")) \
        or is_true(s.get("bridge_tls_use_os_certs"))
    password = s.get("remote_password") or s.get("password")
    if password and remote and not tls:
        out.append(Finding("MEDIUM", "cleartext-bridge", password.where,
                           f"connection {bridge.name}: the bridge logs in without TLS, so its password "
                           "crosses the network in clear",
                           "bridge_cafile /etc/ssl/certs/ca-certificates.crt   and the TLS port, usually 8883"))
    elif is_true(s.get("bridge_insecure")) and remote and tls:
        out.append(Finding("MEDIUM", "bridge-insecure", s["bridge_insecure"].where,
                           f"connection {bridge.name}: the name in the remote certificate is not checked, so "
                           "another server can pose as the remote broker",
                           "delete this line; the address must then match the name in the certificate"))
    return out


def unreadable(line, path):
    return Finding("INFO", "unreadable", line.where, f"could not read {line.key} {path.as_posix()}",
                   "run this with sudo, or copy the file next to mosquitto.conf")


def check_password_file(line, path, _users):
    out = []
    entries = []
    for n, raw in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        if ":" in raw and not raw.startswith("#"):
            user, secret = raw.split(":", 2)[:2]
            entries.append((n, user.strip(), secret.strip()))
    file = shlex.quote(path.as_posix())
    any_hashed = any(secret.startswith("$") for _, _, secret in entries)
    for n, user, secret in entries:
        # Never print the secret itself, only the user and the line.
        where = f"{path.as_posix()}:{n}"
        again = f"mosquitto_passwd {file} {shlex.quote(user)}"
        if secret.startswith(("$7$", "$argon2id$")) or not secret:
            continue
        if secret.startswith("$6$"):
            out.append(Finding("LOW", "old-hash", where,
                               f"user '{user}' uses the old SHA-512 hash, which is fast to guess", again))
        elif secret.startswith("$") and secret.count("$") >= 3:
            out.append(Finding("LOW", "unknown-hash", where,
                               f"user '{user}' has a hash Mosquitto does not know: 2.0 skips this user, 2.1 does not start", again))
        else:
            # -U hashes every line again, so in a mixed file it breaks the users already hashed.
            fix = f"{again}   (not -U: it would break the users that are already hashed)" if any_hashed \
                else f"mosquitto_passwd -U {file}"
            out.append(Finding("HIGH", "plaintext-password", where,
                               f"user '{user}' has a plain-text password; Mosquitto 2.0 skips this user, "
                               "and 2.1 does not start", fix))
    return out


def check_acl_file(_line, path, users):
    """`users` are the listeners that use this file: they decide how much a wide line matters."""
    net = any(lst.is_network() for lst in users)
    anon = [lst for lst in users if lst.anonymous()]
    open_anon = any(lst.is_network() and not lst.gated() for lst in anon)
    out = []
    user = None  # lines before the first `user` line apply to anonymous clients
    for n, raw in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        kind, _, rest = raw.strip().partition(" ")
        rest = rest.strip()
        if kind == "user":
            user = rest
            continue
        if kind not in ("topic", "pattern"):
            continue
        # `topic #` with no access word means readwrite.
        access, _, topic = rest.partition(" ")
        if not topic:
            access, topic = "readwrite", access
        if topic.strip() not in ("#", "+/#") or access not in ("write", "readwrite"):
            continue
        what = f"can {access} every topic, including other devices' command topics"
        if kind == "pattern":
            sev = "HIGH" if open_anon else "MEDIUM" if net else "INFO"
            message = f"every client (pattern line) {what}"
            fix = f"pattern {access} devices/%u/#   (%u is the username, so each user gets its own topics)"
        elif user is None and not anon:
            sev = "INFO"
            message = "this line is for anonymous clients, which are off now; it opens every topic if they are turned on"
            fix = "delete this line, or move it under a user line"
        elif user is None:
            sev = "HIGH" if open_anon else "MEDIUM" if net else "INFO"
            message = f"anonymous clients {what}"
            fix = "topic read <topic>/#   with only the topics they need"
        else:
            sev = "LOW"
            message = f"user '{user}' {what}"
            fix = "fine for a hub like Home Assistant; for a single device: topic readwrite <its topic>/#"
        out.append(Finding(sev, "acl-write-all", f"{path.as_posix()}:{n}", message, fix))
    return out


def check_file_mode(line, path):
    # Windows has no Unix permission bits worth reading here.
    if os.name != "posix" or not os.path.isfile(path):
        return []
    mode = os.stat(path).st_mode
    if not mode & 0o004:
        return []
    file = shlex.quote(path.as_posix())
    return [Finding("MEDIUM", "readable-secrets", line.where,
                    f"every user on this machine can read {path.as_posix()} (mode {mode & 0o777:o}), "
                    f"which holds a secret ({line.key})",
                    f"sudo chown root:mosquitto {file} && sudo chmod 640 {file}")]


def lint(config_path):
    lines = read_config(config_path)
    listeners, bridges, extra = build(lines)
    findings = []
    for l in lines:
        if l.key == "include_dir":
            findings.append(Finding("MEDIUM", "include-missing", l.where,
                                    f"could not read include_dir {l.value}, so part of the config was not checked",
                                    "run this with sudo, or copy that folder next to mosquitto.conf"))
        elif l.key in ("port", "bind_address"):
            findings.append(Finding("INFO", "deprecated", l.where, f"'{l.key}' is deprecated",
                                    "listener <port> [address]"))
    if listeners[0].where == "(none)":
        findings.append(Finding("INFO", "local-only", Path(config_path).as_posix(),
                                "no listener line: Mosquitto 2.x only accepts clients on this machine",
                                "nothing to fix, unless other devices must connect: listener 1883"))
    if extra:
        findings.append(Finding("MEDIUM", "extra-listener", extra.where,
                                f"'{extra.key}' comes before the first listener line, so Mosquitto also opens "
                                "port 1883", "move this line below the listener line it is meant for"))
    for lst in listeners:
        findings += check_listener(lst)
    for bridge in bridges:
        findings += check_bridge(bridge)

    # Several listeners often share one password or ACL file: check each file once.
    files, secrets = {}, {}
    for lst in listeners:
        for key, check in (("password_file", check_password_file), ("acl_file", check_acl_file)):
            line = lst.file_line(key)
            if line and line.value:
                path = resolve(line.value, line.path)
                files.setdefault((path, check), (line, []))[1].append(lst)
                if key == "password_file":
                    secrets.setdefault(path, line)
        for key in ("psk_file", "keyfile"):
            if key in lst.settings:
                line = lst.settings[key]
                secrets.setdefault(resolve(line.value, line.path), line)
    for bridge in bridges:
        for key in ("remote_password", "password", "bridge_psk"):  # written in the config itself
            if key in bridge.settings:
                secrets.setdefault(Path(bridge.settings[key].path), bridge.settings[key])
    for (path, check), (line, users) in files.items():
        try:
            findings += check(line, path, users)
        except OSError:
            findings.append(unreadable(line, path))
    for path, line in secrets.items():
        findings += check_file_mode(line, path)
    findings.sort(key=lambda f: SEVERITIES.index(f.severity))
    return findings, listeners


def find_config(given):
    """Return the config to read: the file or folder given, or the first usual place that has one."""
    if given:
        path = os.path.join(given, "mosquitto.conf") if os.path.isdir(given) else given
        return path if os.path.isfile(path) else None
    return next((p for p in USUAL_PLACES if os.path.isfile(p)), None)


def use_colour(stream):
    # Colour only for a person at a terminal; https://no-color.org asks tools to respect NO_COLOR.
    if os.environ.get("NO_COLOR") or not stream.isatty():
        return False
    if os.name == "nt":
        os.system("")  # fixed empty command: the usual way to switch on ANSI colours in the Windows console
    return True


def main(argv=None):
    ap = argparse.ArgumentParser(prog="mosquittolint",
                                 description="Check a Mosquitto config for risky settings.")
    ap.add_argument("config", nargs="?",
                    help="mosquitto.conf or its folder (default: look in the usual places)")
    ap.add_argument("--min", choices=SEVERITIES, default="INFO",
                    help="hide findings below this severity (default: show all)")
    ap.add_argument("--json", action="store_true", help="print the findings as JSON")
    args = ap.parse_args(argv)
    config = find_config(args.config)
    if config is None:
        if args.config:
            print(f"mosquittolint: {args.config}: no such config file", file=sys.stderr)
        else:
            print("mosquittolint: found no config. Looked for:\n  " + "\n  ".join(USUAL_PLACES)
                  + "\nGive the path: mosquittolint /path/to/mosquitto.conf", file=sys.stderr)
        return 2
    try:
        findings, listeners = lint(config)
    except OSError as e:
        print(f"mosquittolint: {e}\nTry it with sudo.", file=sys.stderr)
        return 2
    limit = SEVERITIES.index(args.min)
    shown = [f for f in findings if SEVERITIES.index(f.severity) <= limit]
    nets = sum(l.is_network() for l in listeners)
    if args.json:
        print(json.dumps({"config": config, "listeners": len(listeners), "network_listeners": nets,
                          "findings": [vars(f) for f in shown]}, indent=2))
    else:
        colour = use_colour(sys.stdout)
        print(f"{config}: {len(listeners)} listener(s), {nets} reachable from the network")
        for f in shown:
            sev = f"{f.severity:<6}"
            if colour:
                sev = f"\033[{COLOURS[f.severity]}m{sev}\033[0m"
            print(f"  {sev} {f.check:<19} {f.where}\n         {f.message}\n         fix: {f.fix}")
        if not shown:
            print("  no findings")
    # Exit 1 when something MEDIUM or worse was found, so it can gate a CI job or a cron alert.
    return 1 if any(f.severity in ("HIGH", "MEDIUM") for f in findings) else 0
