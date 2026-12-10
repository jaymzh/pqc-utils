import pytest

from pqc_utils import scan


def write(tmp_path, text):
    p = tmp_path / "config.toml"
    p.write_text(text)
    return str(p)


def test_load_config(tmp_path):
    path = write(
        tmp_path,
        '[pqc-scan]\nstrict_tls_certs = true\ntimeout = 5\nports = "22,443"\n'
        "[other-tool]\nwhatever = 1\n",
    )
    assert scan.load_config(path) == {"strict_tls_certs": True, "timeout": 5, "ports": "22,443"}


def test_config_merge_order(tmp_path, monkeypatch):
    sys_cfg = write(tmp_path, "[pqc-scan]\nstrict_tls_certs = true\njobs = 2\n")
    user = tmp_path / "user.toml"
    user.write_text("[pqc-scan]\nstrict_tls_certs = false\n")
    monkeypatch.setattr(scan, "config_paths", lambda: [sys_cfg, str(user)])
    assert scan.load_config() == {"strict_tls_certs": False, "jobs": 2}


def test_no_config_files(monkeypatch, tmp_path):
    monkeypatch.setattr(scan, "config_paths", lambda: [str(tmp_path / "nope.toml")])
    assert scan.load_config() == {}


@pytest.mark.parametrize(
    "text",
    [
        "[pqc-scan]\nbogus = 1\n",  # unknown key
        '[pqc-scan]\nstrict_tls_certs = "yes"\n',  # wrong type
        "[pqc-scan]\njobs = true\n",  # bool is not an int here
        "[pqc-scan\n",  # bad TOML
    ],
)
def test_bad_config(tmp_path, text):
    with pytest.raises(SystemExit):
        scan.load_config(write(tmp_path, text))


def test_explicit_missing_config(tmp_path):
    with pytest.raises(SystemExit):
        scan.load_config(str(tmp_path / "missing.toml"))


def test_opportunistic_services_config(tmp_path):
    path = write(tmp_path, '[pqc-scan]\nopportunistic_services = [25, "smtp"]\n')
    assert scan.load_config(path) == {"opportunistic_services": [25, "smtp"]}


@pytest.mark.parametrize("val", ["25", "[true]", "[1.5]"])
def test_bad_opportunistic_services(tmp_path, val):
    with pytest.raises(SystemExit):
        scan.load_config(write(tmp_path, f"[pqc-scan]\nopportunistic_services = {val}\n"))


def test_parse_service_list():
    assert set(scan.parse_service_list("25, SMTP,")) == {25, "smtp"}
    assert set(scan.parse_service_list([25, "imaps"])) == {25, "imaps"}
    assert set(scan.parse_service_list(None)) == set()


def test_mark_opportunistic():
    r = scan.Result(port=25, service="smtp")
    scan.mark_opportunistic(r, {25: None})
    assert r.opportunistic and r.opportunistic_match == "25" and not r.notes
    r = scan.Result(port=587, service="submission")
    scan.mark_opportunistic(r, {"smtp": None})
    assert not r.opportunistic


def test_mode_tables(tmp_path):
    path = write(
        tmp_path,
        "[pqc-scan]\n"
        'timeout = 3\nports = "443"\npq_exempt_services = ["wget"]\n'
        "[pqc-scan.domain]\n"
        'pq_exempt_services = ["*"]\nrsa_min_bits = 2048\n'
        "[pqc-scan.host]\n"
        "timeout = 9\n",
    )
    cfg = scan.load_config(path)
    assert cfg["domain"] == {"pq_exempt_services": ["*"], "rsa_min_bits": 2048}
    ap = scan.build_parser(cfg)
    d = ap.parse_args(["domain", "example.com"])
    assert d.pq_exempt_services == ["*"] and d.rsa_min_bits == 2048 and d.timeout == 3
    assert not hasattr(d, "ports")
    h = ap.parse_args(["host", "x"])
    assert h.pq_exempt_services == ["wget"] and h.rsa_min_bits == 3072
    assert h.timeout == 9 and h.ports == "443"
    assert ap.parse_args(["host", "x", "-t", "1"]).timeout == 1  # flags still win
    lc = ap.parse_args(["local-clients"])
    assert lc.pq_exempt_services == ["wget"] and lc.timeout == 3


def test_mode_tables_merge_across_files(tmp_path, monkeypatch):
    a = write(tmp_path, '[pqc-scan.domain]\nresolver = "192.0.2.1"\ntimeout = 2\n')
    b = tmp_path / "b.toml"
    b.write_text('[pqc-scan.domain]\nresolver = "192.0.2.2"\n')
    monkeypatch.setattr(scan, "config_paths", lambda: [a, str(b)])
    assert scan.load_config() == {"domain": {"resolver": "192.0.2.2", "timeout": 2}}


@pytest.mark.parametrize(
    "text, msg",
    [
        ('[pqc-scan.domain]\nports = "443"\n', "pqc-scan.host"),  # host-only key
        ('[pqc-scan.dns]\nresolver = "x"\n', "unknown table"),
        ("[pqc-scan]\ndomain = 1\n", "must be a table"),
    ],
)
def test_bad_mode_tables(tmp_path, capsys, text, msg):
    with pytest.raises(SystemExit) as e:
        scan.load_config(write(tmp_path, text))
    assert msg in str(e.value)


def test_mode_config_keys_match_parser():
    """Every key a mode table accepts is an option of that mode."""
    ap = scan.build_parser()
    for mode, keys in scan.MODE_CONFIG_KEYS.items():
        argv = {"host": ["host", "x"], "domain": ["domain", "x"]}.get(mode, [mode])
        args = vars(ap.parse_args(argv))
        assert keys <= set(args), (mode, keys - set(args))


def test_exemption_reasons(tmp_path):
    path = write(
        tmp_path,
        "[pqc-scan.local-clients.pq_exempt_services]\n"
        'wget = "GnuTLS 3.8, no ML-KEM yet"\n'
        '"gnutls*" = "no ML-KEM yet"\n'
        "[pqc-scan.host]\n"
        'opportunistic_services = {25 = "MX", "5269" = "XMPP s2s"}\n',
    )
    cfg = scan.load_config(path)
    a = scan.build_parser(cfg).parse_args(["local-clients"])
    services = scan.parse_service_list(a.pq_exempt_services)
    results = [
        scan.Result(service="wget", verdict="NOT PQ-ready"),
        scan.Result(service="gnutls-cli", verdict="NOT PQ-ready"),
        scan.Result(service="curl", verdict="NOT PQ-ready"),
    ]
    scan.mark_pq_exempt(results, services)
    assert [r.pq_exempt_reason for r in results] == [
        "GnuTLS 3.8, no ML-KEM yet",
        "no ML-KEM yet",
        "",
    ]
    assert results[0].notes == [] and results[0].pq_exempt_match == "wget"
    assert scan.exceptions(results[1]) == [
        ("NOT PQ-ready allowed", "pq_exempt_services: gnutls*", "no ML-KEM yet")
    ]
    assert not results[2].pq_exempt

    h = scan.build_parser(cfg).parse_args(["host", "x"])
    opp = scan.parse_service_list(h.opportunistic_services)
    assert opp == {25: "MX", 5269: "XMPP s2s"}
    r = scan.Result(port=5269, service="xmpp-server")
    scan.mark_opportunistic(r, opp)
    assert r.opportunistic and r.opportunistic_reason == "XMPP s2s" and not r.notes


def test_exact_match_beats_glob():
    services = scan.parse_service_list({"*": "everything", "example.com": "this one"})
    r = scan.Result(service="example.com.", verdict="NOT PQ-ready")
    scan.mark_pq_exempt([r], services)
    assert r.pq_exempt_reason == "this one"


def test_reason_must_be_string(tmp_path):
    with pytest.raises(SystemExit, match="reason"):
        scan.load_config(write(tmp_path, "[pqc-scan.domain.pq_exempt_services]\n'*' = 1\n"))


def test_default_domain_reason():
    a = scan.build_parser().parse_args(["domain", "example.com"])
    r = scan.Result(service="example.com", verdict="NOT PQ-ready")
    scan.mark_pq_exempt([r], scan.parse_service_list(a.pq_exempt_services))
    assert "standardized" in r.pq_exempt_reason


def test_default_opportunistic_has_reason():
    a = scan.build_parser().parse_args(["host", "x"])
    r = scan.Result(port=25, service="smtp")
    scan.mark_opportunistic(r, scan.parse_service_list(a.opportunistic_services))
    assert "plaintext" in r.opportunistic_reason
