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
    acl = "topic #\nuser bob\ntopic readwrite #\ntopic read #\npattern write #\n"
    _, findings = checks(tmp_path, "listener 8883\ncertfile c\npassword_file pw\nacl_file acl\n",
                         pw="bob:$7$1$x$y\n", acl=acl)
    hits = sorted((f.severity, f.where.rsplit(":", 1)[1]) for f in findings if f.check == "acl-write-all")
    # anonymous `topic #` (line 1), pattern (line 5) are HIGH; one named user (line 3) is LOW; read-only is fine.
    assert hits == [("HIGH", "1"), ("HIGH", "5"), ("LOW", "3")]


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
    assert "not a file" in capsys.readouterr().err


def test_cli_min_filter(capsys):
    main([str(SAMPLE / "mosquitto.conf"), "--min", "HIGH"])
    out = capsys.readouterr().out
    assert "HIGH" in out and "MEDIUM" not in out
