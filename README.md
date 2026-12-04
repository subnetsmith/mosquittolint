# mosquittolint

[![tests](https://github.com/subnetsmith/mosquittolint/actions/workflows/ci.yml/badge.svg)](https://github.com/subnetsmith/mosquittolint/actions/workflows/ci.yml)

Reads a Mosquitto MQTT broker config, plus the password and ACL files it points at, and flags open listeners, passwords sent in clear text and ACLs that let anyone write to every topic.

```
$ mosquittolint sample/mosquitto.conf --min HIGH
sample/mosquitto.conf: 4 listener(s), 3 reachable from the network
  HIGH   plaintext-password  sample/passwd:3
         user 'phone' has a plain-text password; hash the file with mosquitto_passwd -U
  HIGH   acl-write-all       sample/acl:7
         every user (pattern line) can readwrite every topic (#), including other devices' command topics
  HIGH   anonymous-open      sample/mosquitto.conf:17
         listener 9001: anyone who can reach this port can read and write every topic (allow_anonymous true, no acl_file)
```

## Install

```
pipx install git+https://github.com/subnetsmith/mosquittolint
```

Python 3.9 or newer. No other dependencies.

## Use

The files in `sample/` are made up. Check a whole config (on a real broker this is usually `/etc/mosquitto/mosquitto.conf`):

```
$ mosquittolint sample/mosquitto.conf
sample/mosquitto.conf: 4 listener(s), 3 reachable from the network
  HIGH   plaintext-password  sample/passwd:3
         user 'phone' has a plain-text password; hash the file with mosquitto_passwd -U
  HIGH   acl-write-all       sample/acl:7
         every user (pattern line) can readwrite every topic (#), including other devices' command topics
  HIGH   anonymous-open      sample/mosquitto.conf:17
         listener 9001: anyone who can reach this port can read and write every topic (allow_anonymous true, no acl_file)
  MEDIUM cleartext-login     sample/mosquitto.conf:9
         listener 1884: usernames and passwords cross the network in clear MQTT (no certfile); add TLS or bind to localhost
  MEDIUM old-tls             sample/mosquitto.conf:23
         listener 8883: tls_version tlsv1.1 is broken; use tlsv1.2 or tlsv1.3
  LOW    old-hash            sample/passwd:2
         user 'dashboard' uses the old SHA-512 hash; re-add it with mosquitto_passwd 2.x (PBKDF2)
  INFO   anonymous-unset     sample/mosquitto.conf:20
         listener 8883: allow_anonymous not set: off on Mosquitto 2.x, ON on 1.x; set it to false explicitly
```

A config carried over from Mosquitto 1.x, where clients now get "not authorised":

```
$ mosquittolint sample/upgraded.conf
sample/upgraded.conf: 1 listener(s), 1 reachable from the network
  INFO   no-way-in           sample/upgraded.conf:2
         listener 1883: anonymous is off and there is no password_file, plugin or certificate login, so every client gets 'not authorised'
```

These outputs are from Windows. On Linux and macOS a fresh clone leaves `sample/passwd` world-readable, so you also get a `readable-secrets` finding for it.

A locked-down config:

```
$ mosquittolint sample/good.conf
sample/good.conf: 1 listener(s), 1 reachable from the network
  no findings
```

`--min HIGH|MEDIUM|LOW|INFO` hides findings below that level. Exit code is 1 if anything MEDIUM or worse was found, 2 if the config could not be read, so it can run from cron or CI.

## Why it's useful

An MQTT broker often controls lights, locks and heating (Home Assistant, Zigbee2MQTT, Tasmota). One open listener lets anyone on the network read every sensor and send commands to every device. Mosquitto's rules on which setting applies to which listener are easy to get wrong, and this shows the result per listener.

## How it works

- Reads `mosquitto.conf` line by line and follows `include_dir`, the same way Mosquitto does (`*.conf`, sorted).
- Groups options under the `listener` they follow. Without `per_listener_settings true`, security options like `allow_anonymous` apply to every listener wherever they are written, so the tool copies them to all.
- A listener counts as reachable from the network unless it is bound to `127.0.0.1`, `::1` or `localhost`, or is a Unix socket (`listener 0 /path`). With no listener at all, Mosquitto 2.x listens on localhost only.
- Reads the password file and flags lines that are not hashed (`$7$` is current, `$6$` is the old SHA-512). It never prints a password.
- Reads the ACL file: lines before the first `user` apply to anonymous clients, `pattern` lines apply to everyone, and `topic #` with no access word means read and write.

## Limits

- Assumes Mosquitto 2.x defaults. On 1.x, `allow_anonymous` defaults to true.
- Does not check that certificate files exist or are valid, or what an auth plugin allows.
- Does not connect to the broker; it only reads files.
- File permission checks only run on Linux and macOS.
- Unknown options are not reported, because Mosquitto itself refuses to start on them.
