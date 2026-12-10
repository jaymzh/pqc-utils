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
