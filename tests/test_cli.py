import pytest

from pqc_utils import scan


def parse(argv, config=None):
    return scan.build_parser(config).parse_args(argv)


def test_mode_required(capsys):
    with pytest.raises(SystemExit):
        parse([])
    assert "MODE" in capsys.readouterr().err


def test_unknown_mode():
    with pytest.raises(SystemExit):
        parse(["192.0.2.1"])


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
    assert scan.parse_service_list(a.opportunistic_services) == {5269}
    a = parse(["host", "example.com", "--no-opportunistic"])
    assert scan.parse_service_list(a.opportunistic_services) == set()
    a = parse(["host", "example.com"], config={"opportunistic_services": []})
    assert scan.parse_service_list(a.opportunistic_services) == set()
