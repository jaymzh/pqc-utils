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
    assert scan.parse_service_list("25, SMTP,") == {25, "smtp"}
    assert scan.parse_service_list([25, "imaps"]) == {25, "imaps"}
    assert scan.parse_service_list(None) == set()


def test_mark_opportunistic():
    r = scan.Result(port=25, service="smtp")
    scan.mark_opportunistic(r, {25})
    assert r.opportunistic and r.notes
    r = scan.Result(port=587, service="submission")
    scan.mark_opportunistic(r, {"smtp"})
    assert not r.opportunistic
