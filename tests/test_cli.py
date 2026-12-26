import pytest

from pqc_utils import __version__, scan


def parse(argv, config=None):
    return scan.build_parser(config).parse_args(argv)


def test_mode_required(capsys):
    with pytest.raises(SystemExit):
        parse([])
    assert "MODE" in capsys.readouterr().err


def test_unknown_mode():
    with pytest.raises(SystemExit):
        parse(["192.0.2.1"])


def test_version(capsys):
    scan.main(["version"])
    assert capsys.readouterr().out == f"pqc-scan {__version__}\n"


@pytest.fixture
def broken_config(tmp_path, monkeypatch):
    path = tmp_path / "config.toml"
    path.write_text("not toml [")
    monkeypatch.setattr(scan, "config_paths", lambda: [str(path)])


def test_help_and_version_ignore_broken_config(broken_config, capsys):
    scan.main(["version"])
    assert capsys.readouterr().out == f"pqc-scan {__version__}\n"
    scan.main(["help"])
    help_text = capsys.readouterr().out
    assert help_text.startswith("usage: pqc-scan")
    for argv in (["--help"], ["host", "--help"]):
        with pytest.raises(SystemExit) as e:
            scan.main(argv)
        assert e.value.code == 0
        out = capsys.readouterr().out
        assert out.startswith("usage: pqc-scan")
        if argv == ["--help"]:
            assert out == help_text


def test_broken_config_still_fails_other_modes(broken_config):
    with pytest.raises(SystemExit, match="config.toml"):
        scan.main(["rules"])


def test_explicit_config_is_used(tmp_path, capsys):
    path = tmp_path / "c.toml"
    path.write_text("[pqc-scan]\nrsa_min_bits = 4321\n")
    scan.main(["rules", "--plain", "--config", str(path)])
    assert "4321" in capsys.readouterr().out


def test_host_mode():
    a = parse(["host", "example.com", "--port", "443", "-v", "--cnsa2"])
    assert (a.mode, a.target, a.ports, a.verbose, a.cnsa2) == (
        "host",
        "example.com",
        "443",
        True,
        True,
    )
    assert a.strict_tls_certs is False and a.ssh_auth_probe is True
    assert a.ssh_auth_methods is False


def test_ssh_auth_methods_cli_and_config():
    assert parse(["host", "example.com", "--ssh-auth-methods"]).ssh_auth_methods is True
    assert (
        parse(["host", "example.com"], config={"ssh_auth_methods": True}).ssh_auth_methods is True
    )
    assert (
        parse(
            ["host", "example.com", "--no-ssh-auth-methods"], config={"ssh_auth_methods": True}
        ).ssh_auth_methods
        is False
    )


def test_host_needs_target():
    with pytest.raises(SystemExit):
        parse(["host"])


def test_config_defaults_reach_host_mode():
    a = parse(["host", "example.com"], config={"strict_tls_certs": True, "jobs": 2})
    assert a.strict_tls_certs is True and a.jobs == 2


def test_cli_overrides_config():
    a = parse(["host", "example.com", "--no-strict-tls-certs"], config={"strict_tls_certs": True})
    assert a.strict_tls_certs is False


def test_no_abbreviations():
    with pytest.raises(SystemExit):
        parse(["host", "example.com", "--strict"])


def test_opportunistic_default_includes_25():
    a = parse(["host", "example.com"])
    assert 25 in scan.parse_service_list(a.opportunistic_services)


def test_opportunistic_override_and_disable():
    a = parse(["host", "example.com", "--opportunistic", "5269"])
    assert set(scan.parse_service_list(a.opportunistic_services)) == {5269}
    a = parse(["host", "example.com", "--no-opportunistic"])
    assert set(scan.parse_service_list(a.opportunistic_services)) == set()
    a = parse(["host", "example.com"], config={"opportunistic_services": []})
    assert set(scan.parse_service_list(a.opportunistic_services)) == set()


def test_pq_exempt_marks_only_not_ready():
    results = [
        scan.Result(port=25, service="smtp", verdict="NOT PQ-ready"),
        scan.Result(port=443, service="https", verdict="NOT PQ-ready"),
        scan.Result(service="wget", verdict="NOT PQ-ready"),
        scan.Result(service="example.com", verdict="PQ-ready"),
    ]
    scan.mark_pq_exempt(results, scan.parse_service_list("25,WGET,example.com."))
    assert [r.pq_exempt for r in results] == [True, False, True, False]


def test_pq_exempt_rendering():
    r = scan.Result(service="wget", verdict="NOT PQ-ready", pq_exempt=True)
    assert scan.verdict_label(r) == "NOT PQ-ready (allowed)"
    assert scan.verdict_style(r) == "bold yellow"
    assert scan.overall_style(r) == "bold yellow"
    r.weak = True  # weak crypto that counts: the verdict stays yellow...
    assert scan.verdict_style(r) == "bold yellow"
    assert scan.overall_style(r) != "bold yellow"  # ...but the result is red
    r.opportunistic = True  # ...unless the weak crypto is expected too
    assert scan.overall_style(r) == "bold yellow"


def test_pq_exempt_cli_and_config():
    a = parse(["local-clients", "--pq-exempt", "wget,gnutls-cli"])
    assert set(scan.parse_service_list(a.pq_exempt_services)) == {"wget", "gnutls-cli"}
    a = parse(["domain", "example.com"], config={"pq_exempt_services": ["example.com"]})
    assert a.pq_exempt_services == ["example.com"]
    a = parse(["host", "x", "--no-pq-exempt"], config={"pq_exempt_services": [25]})
    assert a.pq_exempt_services == []


def test_service_list_globs():
    services = scan.parse_service_list("*.example.com, gnutls*")
    sub = scan.Result(service="a.example.com.", verdict="NOT PQ-ready")
    apex = scan.Result(service="example.com", verdict="NOT PQ-ready")
    client = scan.Result(service="gnutls-cli", verdict="NOT PQ-ready")
    assert scan.service_matches(sub, services) and scan.service_matches(client, services)
    assert not scan.service_matches(apex, services)


def test_plain_flag_and_config():
    assert parse(["domain", "example.com"]).plain is False
    assert parse(["domain", "example.com", "--plain"]).plain is True
    assert parse(["rules"], config={"plain": True}).plain is True
    assert parse(["host", "example.com", "--no-plain"], config={"plain": True}).plain is False
    assert scan.Output(parse(["domain", "example.com", "--plain"])).rich is False
