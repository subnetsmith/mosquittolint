# mosquittolint

[![tests](https://github.com/subnetsmith/mosquittolint/actions/workflows/ci.yml/badge.svg)](https://github.com/subnetsmith/mosquittolint/actions/workflows/ci.yml)

Reads a Mosquitto MQTT broker config, plus the password and ACL files it points at, and says who can get in on each port, what they can do there, and how to fix it.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/demo-dark.svg">
  <img alt="Terminal: mosquittolint sample/mosquitto.conf, with its real output on the included sample: an open websockets listener, a plain-text password, logins without TLS, old TLS, and an ACL line that opens every topic" src="docs/demo-light.svg">
</picture>

## Install

```
pipx install git+https://github.com/subnetsmith/mosquittolint
```

Python 3.9 or newer. No other dependencies.

## Use

On the machine that runs the broker, no arguments are needed. It reads the first `mosquitto.conf` it finds in the current folder, `/etc/mosquitto`, `/mosquitto/config` (Docker image), or the Homebrew, snap and Windows folders:

```
sudo mosquittolint
```

`sudo` is there because the password file should not be readable by everyone. If `sudo` cannot find the command, use `sudo $(which mosquittolint)`. For Docker, point it at the folder you mount: `mosquittolint ./mosquitto/config`.

The files in `sample/` are made up. The picture above is `sample/mosquitto.conf`. This one looks safe, because it asks for a client certificate, but one line is in the wrong place:

```
$ cat sample/extra-listener.conf
# meant for the TLS listener
max_connections 50

listener 8883
certfile /etc/mosquitto/certs/broker.crt
keyfile /etc/mosquitto/certs/broker.key
require_certificate true
allow_anonymous true
$ mosquittolint sample/extra-listener.conf
sample/extra-listener.conf: 2 listener(s), 2 reachable from the network
  HIGH   anonymous-open      sample/extra-listener.conf:8
         listener 1883: anyone who can reach this port can read and write every topic (allow_anonymous true, no acl_file)
         fix: allow_anonymous false   and   password_file /etc/mosquitto/passwd   (no such file yet? mosquitto_passwd -c /etc/mosquitto/passwd <user>)
  MEDIUM extra-listener      sample/extra-listener.conf:2
         'max_connections' comes before the first listener line, so Mosquitto also opens port 1883
         fix: move this line below the listener line it is meant for
  LOW    no-acl              sample/extra-listener.conf:4
         listener 8883: no acl_file, so every client with a certificate or key can read and write every topic
         fix: acl_file /etc/mosquitto/acl   with, per device: user <name>, then topic readwrite <its topic>/#
```

A config carried over from Mosquitto 1.x, where clients now get "not authorised":

```
$ mosquittolint sample/upgraded.conf
sample/upgraded.conf: 1 listener(s), 1 reachable from the network
  INFO   no-way-in           sample/upgraded.conf:2
         listener 1883: anonymous is off and there is no password_file, plugin or certificate login, so every client gets 'not authorised'
         fix: password_file /etc/mosquitto/passwd   (no such file yet? mosquitto_passwd -c /etc/mosquitto/passwd <user>)
```

For scripts, `--json` prints the same findings (start of the real output):

```
$ mosquittolint --json --min HIGH sample
{
  "config": "sample/mosquitto.conf",
  "listeners": 4,
  "network_listeners": 3,
  "findings": [
    {
      "severity": "HIGH",
      "check": "anonymous-open",
      "where": "sample/mosquitto.conf:17",
      "message": "listener 9001: anyone who can reach this port can read and write every topic (allow_anonymous true, no acl_file)",
      "fix": "allow_anonymous false   and   password_file /etc/mosquitto/passwd   (no such file yet? mosquitto_passwd -c /etc/mosquitto/passwd <user>)"
    },
    {
      "severity": "HIGH",
```

`--min HIGH|MEDIUM|LOW|INFO` hides findings below that level. Exit code is 1 if anything MEDIUM or worse was found, 2 if the config could not be read, so it can run from cron or CI. Colours only show in a terminal, and `NO_COLOR=1` turns them off.

On Linux and macOS a fresh clone leaves `sample/passwd` readable by everyone, so there you also get a `readable-secrets` finding for it.

## Why it's useful

An MQTT broker often controls lights, locks and heating (Home Assistant, Zigbee2MQTT, Tasmota). One open listener lets anyone on the network read every sensor and send commands to every device. Mosquitto's rules on which setting applies to which listener are easy to get wrong, and this shows the result per listener.

## How it works

- Reads `mosquitto.conf` line by line and follows `include_dir` in the order Mosquitto uses. Each included file starts outside any listener.
- Groups options under the `listener` they follow. Without `per_listener_settings true`, security options like `allow_anonymous` apply to every listener wherever they are written.
- Options such as `certfile` or `max_connections` written before the first `listener` line make Mosquitto open one more listener on port 1883. The tool adds that listener and checks it like the others.
- A listener counts as reachable from the network unless it is bound to a loopback address or is a Unix socket. A listener that asks for a client certificate or key is not counted as open to strangers.
- Reads the password file and flags lines that are not hashed: Mosquitto 2.0 skips those users and 2.1 refuses to start. It never prints a password. The fix is `mosquitto_passwd -U` only when no line is hashed yet: on a mixed file, `-U` hashes the hashes again and locks those users out.
- Reads the ACL file: lines before the first `user` apply to anonymous clients, `pattern` lines apply to everyone, and `topic #` with no access word means read and write.
- For bridges, checks that the login uses TLS and that the remote name is checked.
- The rules come from Mosquitto's source and manual. `tests/real-broker.sh` starts real 2.0 and 2.1 brokers in CI and checks that they behave the way this tool says.

## Limits

- Assumes Mosquitto 2.x. On 1.x, anonymous clients are allowed unless another security option is set.
- `$argon2id$` hashes need Mosquitto 2.1; the tool does not know which version you run.
- On 2.1, an option set to its default value before the first `listener` line may also open port 1883; this is not reported.
- It cannot see what a login plugin allows. That includes the dynamic security plugin.
- Does not check that certificate files exist or are valid, and does not see a port given on the command line (`mosquitto -p`).
- The `chown` fix uses the `mosquitto` group; in the Docker image, use `1883` instead. With these permissions `mosquitto_passwd` on 2.1 may warn about the group of the file. 2.0 and 2.1 both still load it.
- Does not connect to the broker or change any file. File permission checks only run on Linux and macOS.
- Unknown options are not reported, because Mosquitto itself refuses to start on them.
