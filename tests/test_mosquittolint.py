import json
import os
from pathlib import Path

import pytest

from mosquittolint import lint, main

SAMPLE = Path(__file__).resolve().parent.parent / "sample"


def checks(tmp_path, conf, **files):
    for name, text in files.items():
        (tmp_path / name).write_text(text)
        os.chmod(tmp_path / name, 0o600)  # a real broker's files; 644 would add readable-secrets on Linux
    path = tmp_path / "mosquitto.conf"
    path.write_text(conf)
    findings, _ = lint(str(path))
    return {(f.severity, f.check) for f in findings}, findings


def test_anonymous_on_all_interfaces_is_high(tmp_path):
    got, _ = checks(tmp_path, "listener 1883\nallow_anonymous true\n")
    assert ("HIGH", "anonymous-open") in got


def test_anonymous_on_localhost_is_fine(tmp_path):
    got, _ = checks(tmp_path, "listener 1883 127.0.0.1\nallow_anonymous true\n")
    assert got == set()


def test_unix_socket_is_not_network(tmp_path):
    got, _ = checks(tmp_path, "listener 0 /run/mosquitto.sock\nallow_anonymous true\n")
    assert got == set()


def test_no_listener_means_local_only(tmp_path):
    got, findings = checks(tmp_path, "log_type all\n")
    assert got == {("INFO", "local-only")}


def test_global_settings_reach_every_listener(tmp_path):
    # Without per_listener_settings, allow_anonymous anywhere applies to all listeners.
    got, findings = checks(tmp_path, "listener 1883 127.0.0.1\nlistener 1884\nallow_anonymous true\n"
                                     "listener 1885 ::1\n")
    opened = [f for f in findings if f.check == "anonymous-open"]
    assert len(opened) == 1 and "listener 1884" in opened[0].message


def test_per_listener_settings_keeps_them_apart(tmp_path):
    got, _ = checks(tmp_path, "per_listener_settings true\nlistener 1883 127.0.0.1\nallow_anonymous true\n"
                              "listener 1884\nallow_anonymous false\npassword_file pw\nacl_file acl\n",
                    pw="a:$7$101$x$y\n", acl="user a\ntopic read x\n")
    assert ("MEDIUM", "cleartext-login") in got
    assert not any(c == "anonymous-open" for _, c in got)


def test_tls_listener_with_hashed_passwords_is_clean(tmp_path):
    got, _ = checks(tmp_path, "listener 8883\ncertfile c.crt\nkeyfile c.key\nallow_anonymous false\n"
                              "password_file pw\nacl_file acl\n",
                    pw="a:$7$101$x$y\n", acl="user a\ntopic readwrite home/a/#\n")
    assert got == set()


def test_old_tls_version(tmp_path):
    got, _ = checks(tmp_path, "listener 8883\ncertfile c.crt\ntls_version tlsv1\npassword_file pw\n"
                              "allow_anonymous false\n", pw="a:$7$1$x$y\n")
    assert ("MEDIUM", "old-tls") in got
    assert ("LOW", "no-acl") in got


def test_no_way_in(tmp_path):
    got, _ = checks(tmp_path, "listener 1883\n")
    assert ("INFO", "no-way-in") in got


def test_plaintext_password_is_flagged_but_never_printed(tmp_path):
    got, findings = checks(tmp_path, "listener 8883\ncertfile c\nallow_anonymous false\npassword_file pw\n",
                           pw="cam:hunter2\nold:$6$salt$hash\n")
    assert ("HIGH", "plaintext-password") in got and ("LOW", "old-hash") in got
    assert not any("hunter2" in f.message for f in findings)


def test_acl_write_all(tmp_path):
    acl = "topic #\nuser bob\ntopic readwrite #\ntopic read #\npattern write +/#\n"

    def hits(anonymous):
        _, findings = checks(tmp_path, f"listener 8883\ncertfile c\nallow_anonymous {anonymous}\n"
                                       "password_file pw\nacl_file acl\n", pw="bob:$7$1$x$y\n", acl=acl)
        return sorted((f.severity, f.where.rsplit(":", 1)[1]) for f in findings if f.check == "acl-write-all")
    # anonymous `topic #` (line 1), pattern (line 5) are HIGH; one named user (line 3) is LOW; read-only is fine.
    assert hits("true") == [("HIGH", "1"), ("HIGH", "5"), ("LOW", "3")]
    # With anonymous off, line 1 does nothing and only real users get the pattern.
    assert hits("false") == [("INFO", "1"), ("LOW", "3"), ("MEDIUM", "5")]


def test_include_dir_is_followed(tmp_path):
    (tmp_path / "conf.d").mkdir()
    (tmp_path / "conf.d" / "lan.conf").write_text("listener 1883\nallow_anonymous true\n")
    _, findings = checks(tmp_path, "include_dir conf.d\n")
    assert any(f.check == "anonymous-open" and "lan.conf:2" in f.where for f in findings)


def test_missing_password_file_is_reported_not_crashed(tmp_path):
    got, _ = checks(tmp_path, "listener 1883 127.0.0.1\npassword_file nope\n")
    assert ("INFO", "unreadable") in got


@pytest.mark.skipif(os.name != "posix", reason="Unix permission bits")
def test_world_readable_password_file(tmp_path):
    (tmp_path / "pw").write_text("a:$7$1$x$y\n")
    os.chmod(tmp_path / "pw", 0o644)
    got, _ = checks(tmp_path, "listener 1883 127.0.0.1\npassword_file pw\n")
    assert ("MEDIUM", "readable-secrets") in got


def test_cli_exit_codes(capsys, tmp_path):
    assert main([str(SAMPLE / "mosquitto.conf")]) == 1
    # Copy the good sample so its password file can be chmod 600 (git checks files out as 644).
    for name in ("good.conf", "good-passwd", "good-acl"):
        (tmp_path / name).write_text((SAMPLE / name).read_text())
    os.chmod(tmp_path / "good-passwd", 0o600)
    assert main([str(tmp_path / "good.conf")]) == 0
    assert main(["no/such/file.conf"]) == 2
    assert "no such config file" in capsys.readouterr().err


def test_cli_min_filter(capsys):
    main([str(SAMPLE / "mosquitto.conf"), "--min", "HIGH"])
    out = capsys.readouterr().out
    assert "HIGH" in out and "MEDIUM" not in out


def test_one_means_true(tmp_path):
    # Mosquitto accepts 1 and 0 as well as true and false.
    got, _ = checks(tmp_path, "listener 1883\nallow_anonymous 1\n")
    assert got == {("HIGH", "anonymous-open")}


def test_client_certificates_keep_strangers_out(tmp_path):
    tls = "listener 8883\ncertfile c\nkeyfile k\nallow_anonymous true\n"
    for gate in ("require_certificate true\n", "use_identity_as_username true\n"):
        got, _ = checks(tmp_path, tls + gate)
        assert got == {("LOW", "no-acl")}
    # Without certfile there is no TLS, so the same option protects nothing.
    got, _ = checks(tmp_path, "listener 1883\nallow_anonymous true\nrequire_certificate true\n")
    assert ("HIGH", "anonymous-open") in got


def test_option_before_first_listener_opens_1883(tmp_path):
    got, findings = checks(tmp_path, "max_connections 50\nlistener 1884 127.0.0.1\nallow_anonymous true\n")
    assert got == {("MEDIUM", "extra-listener"), ("HIGH", "anonymous-open")}
    assert any("listener 1883" in f.message for f in findings)
    # Broker-wide options and default values do not open one.
    got, _ = checks(tmp_path, "log_type all\nprotocol mqtt\nlistener 1884 127.0.0.1\nallow_anonymous true\n")
    assert got == set()


def test_each_file_starts_outside_any_listener(tmp_path):
    (tmp_path / "conf.d").mkdir()
    (tmp_path / "conf.d" / "a.conf").write_text("listener 1883 127.0.0.1\n")
    (tmp_path / "conf.d" / "b.conf").write_text("protocol websockets\n")
    got, _ = checks(tmp_path, "allow_anonymous true\ninclude_dir conf.d\n")
    assert ("MEDIUM", "extra-listener") in got


def test_unreadable_include_dir_is_not_silent(tmp_path):
    got, _ = checks(tmp_path, "include_dir no/such.d\n")
    assert ("MEDIUM", "include-missing") in got


def test_argon2id_hash_and_file_name_with_space(tmp_path):
    got, _ = checks(tmp_path, "listener 8883\ncertfile c\nkeyfile k\nacl_file acl\npassword_file my passwd\n",
                    **{"my passwd": "# note: x\ncam:$argon2id$v=19$m=47104,t=1,p=1$c2FsdA$aGFzaA\n", "acl": ""})
    assert got == set()


def test_fix_never_suggests_U_on_a_mixed_file(tmp_path):
    # mosquitto_passwd -U hashes the existing hashes again and locks those users out.
    def fix(pw):
        _, findings = checks(tmp_path, "listener 1883 ::1\npassword_file pw\n", pw=pw)
        return next(f.fix for f in findings if f.check == "plaintext-password")
    assert fix("a:$7$1$x$y\nb:plain\n").startswith("mosquitto_passwd ") and "passwd -U" not in fix("a:$7$1$x$y\nb:plain\n")
    assert fix("a:one\nb:two\n").startswith("mosquitto_passwd -U ")


def test_htpasswd_hash_is_not_called_plain_text(tmp_path):
    got, _ = checks(tmp_path, "listener 1883 ::1\npassword_file pw\n", pw="a:$2y$05$abcdefghij\n")
    assert got == {("LOW", "unknown-hash")}


def test_storage_plugin_is_not_a_login(tmp_path):
    conf = "listener 1883\nallow_anonymous true\nplugin /usr/lib/mosquitto_{}.so\n"
    assert ("HIGH", "anonymous-open") in checks(tmp_path, conf.format("persist_sqlite"))[0]
    assert ("HIGH", "anonymous-open") not in checks(tmp_path, conf.format("dynamic_security"))[0]


def test_mosquitto_21_options(tmp_path):
    got, findings = checks(tmp_path, "plugin_load pw /usr/lib/mosquitto_password_file.so\n"
                                     "plugin_opt_password_file pw\n"
                                     "listener 1883\nlistener_allow_anonymous true\n"
                                     "listener 1884\nplugin_use pw\n", pw="a:plain\n")
    assert ("HIGH", "plaintext-password") in got
    assert [f.message[:13] for f in findings if f.check == "anonymous-open"] == ["listener 1883"]
    assert [f.message[:13] for f in findings if f.check == "cleartext-login"] == ["listener 1884"]


def test_bridge(tmp_path):
    base = "connection cloud\naddress mqtt.example.com:8883\ntopic # out\nremote_password hunter2\n"
    got, findings = checks(tmp_path, base)
    assert ("MEDIUM", "cleartext-bridge") in got  # port 8883 alone does not turn TLS on
    assert not any("hunter2" in f.message + f.fix for f in findings)
    got, _ = checks(tmp_path, base + "bridge_cafile ca.crt\nbridge_insecure true\n")
    assert ("MEDIUM", "bridge-insecure") in got and ("MEDIUM", "cleartext-bridge") not in got
    got, _ = checks(tmp_path, base.replace("mqtt.example.com", "127.0.0.1"))
    assert not any(c == "cleartext-bridge" for _, c in got)


def test_docker_paths_fall_back_to_the_config_folder(tmp_path):
    got, _ = checks(tmp_path, "listener 1883 ::1\npassword_file /mosquitto/config/pw\n", pw="a:plain\n")
    assert ("HIGH", "plaintext-password") in got


def test_no_argument_reads_the_current_folder(tmp_path, monkeypatch, capsys):
    (tmp_path / "mosquitto.conf").write_text("listener 1883\nallow_anonymous true\n")
    monkeypatch.chdir(tmp_path)
    assert main(["--json"]) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["config"] == "mosquitto.conf" and report["network_listeners"] == 1
    assert report["findings"][0]["check"] == "anonymous-open" and report["findings"][0]["fix"]
    monkeypatch.setattr("mosquittolint.USUAL_PLACES", ["nope.conf"])
    assert main([]) == 2
    assert "nope.conf" in capsys.readouterr().err


def test_every_finding_has_a_fix_and_no_colour_when_piped(capsys):
    main([str(SAMPLE / "mosquitto.conf")])
    out = capsys.readouterr().out
    assert out.count("fix: ") == sum(out.count(f"  {s} ") for s in ("HIGH  ", "MEDIUM", "LOW   ", "INFO  "))
    assert "\033" not in out
