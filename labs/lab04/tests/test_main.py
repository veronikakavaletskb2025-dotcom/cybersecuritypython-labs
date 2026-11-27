import json
from unittest.mock import Mock

import pytest
import requests

from labs.lab04 import api_client, main

CVE = "CVE-2099-10001"


def test_local_run_prints_report(sample_path, monkeypatch, capsys):
    fake_fetch = Mock()
    monkeypatch.setattr(main.api_client, "fetch_response", fake_fetch)
    code = main.main(["--cve", CVE, "--input", str(sample_path)])
    out, err = capsys.readouterr()
    assert code == 0
    report = json.loads(out)
    assert report["variant"] == 12
    assert report["decision"] == "other"
    assert err == ""
    fake_fetch.assert_not_called()


def test_network_mode_uses_client(sample_payload, monkeypatch, capsys):
    fake_fetch = Mock(return_value=sample_payload)
    monkeypatch.setattr(main.api_client, "fetch_response", fake_fetch)
    assert main.main(["--cve", CVE]) == 0
    fake_fetch.assert_called_once_with(CVE)
    assert json.loads(capsys.readouterr().out)["cve_id"] == CVE


def test_not_found_exit_zero(tmp_path, capsys):
    path = tmp_path / "empty.json"
    path.write_text('{"vulnerabilities": []}', encoding="utf-8")
    assert main.main(["--cve", CVE, "--input", str(path)]) == 0
    assert json.loads(capsys.readouterr().out)["decision"] == "not_found"


def test_invalid_json_file(tmp_path, capsys):
    path = tmp_path / "bad.json"
    path.write_text("{not json", encoding="utf-8")
    assert main.main(["--cve", CVE, "--input", str(path)]) == 1
    out, err = capsys.readouterr()
    assert out == ""
    assert "JSON" in err


def test_missing_file(tmp_path, capsys):
    assert main.main(["--cve", CVE, "--input", str(tmp_path / "none.json")]) == 1
    out, err = capsys.readouterr()
    assert out == "" and "файл" in err
    assert "Traceback" not in err


def test_bad_data_exit_one(tmp_path, capsys):
    path = tmp_path / "wrong.json"
    path.write_text('{"vulnerabilities": "oops"}', encoding="utf-8")
    assert main.main(["--cve", CVE, "--input", str(path)]) == 1
    assert "некоректні дані" in capsys.readouterr().err


def test_http_error_message(monkeypatch, capsys):
    response = Mock(spec=requests.Response)
    response.status_code = 503
    error = requests.exceptions.HTTPError("503", response=response)
    monkeypatch.setattr(main.api_client, "fetch_response", Mock(side_effect=error))
    assert main.main(["--cve", CVE]) == 1
    assert "503" in capsys.readouterr().err


def test_connection_error_message(monkeypatch, capsys):
    error = requests.exceptions.ConnectionError("secret details")
    monkeypatch.setattr(main.api_client, "fetch_response", Mock(side_effect=error))
    assert main.main(["--cve", CVE]) == 1
    err = capsys.readouterr().err
    assert "з'єднатися" in err and "secret details" not in err


def test_unexpected_status_message(monkeypatch, capsys):
    error = api_client.UnexpectedStatusError(204)
    monkeypatch.setattr(main.api_client, "fetch_response", Mock(side_effect=error))
    assert main.main(["--cve", CVE]) == 1
    assert "204" in capsys.readouterr().err


@pytest.mark.parametrize("cve", ["cve-2021-44228", "CVE-21-44228", "CVE-2021-123", "x"])
def test_bad_cve_argument(cve):
    with pytest.raises(SystemExit) as exc:
        main.main(["--cve", cve])
    assert exc.value.code == 2


def test_missing_cve_argument():
    with pytest.raises(SystemExit) as exc:
        main.main([])
    assert exc.value.code == 2


@pytest.mark.parametrize("variant", [0, 16, True, "12"])
def test_bad_variant(monkeypatch, sample_path, variant, capsys):
    monkeypatch.setattr(main, "VARIANT_NUMBER", variant)
    assert main.main(["--cve", CVE, "--input", str(sample_path)]) == 2
    assert "VARIANT_NUMBER" in capsys.readouterr().err
