import copy
import math

import pytest

from labs.lab04 import analysis

CVE = "CVE-2099-10001"
VARIANT = 12


def cvss(payload):
    return payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0][
        "cvssData"
    ]


def analyze(payload):
    return analysis.build_report(analysis.extract_record(payload, CVE), CVE, VARIANT)


@pytest.mark.parametrize(
    "score, expected",
    [(5.9, "other"), (6.0, "review"), (6.1, "review"), (10, "review")],
)
def test_threshold_with_low_confidentiality(sample_payload, score, expected):
    cvss(sample_payload)["confidentialityImpact"] = "LOW"
    cvss(sample_payload)["baseScore"] = score
    assert analyze(sample_payload)["decision"] == expected


def test_high_score_with_other_value_is_other(sample_payload):
    report = analyze(sample_payload)
    assert report["observed"] == "HIGH"
    assert report["decision"] == "other"


def test_sample_report_fields(sample_payload):
    assert analyze(sample_payload) == {
        "cve_id": CVE,
        "variant": 12,
        "description": "Synthetic vulnerability for offline API testing.",
        "vuln_status": "Analyzed",
        "cvss_version": "3.1",
        "score": 9.8,
        "score_source": "nvd@nist.gov",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "rule": {"threshold": 6.0, "field": "confidentialityImpact", "expected": "LOW"},
        "observed": "HIGH",
        "decision": "other",
    }


def test_payload_is_not_modified(sample_payload):
    before = copy.deepcopy(sample_payload)
    analyze(sample_payload)
    assert sample_payload == before


def test_not_found():
    payload = {"totalResults": 0, "vulnerabilities": []}
    report = analyze(payload)
    assert report["decision"] == "not_found"
    assert report["score"] is None and report["description"] is None
    assert report["rule"]["field"] == "confidentialityImpact"


def test_rejected_ignores_high_score(sample_payload):
    cve = sample_payload["vulnerabilities"][0]["cve"]
    cve["vulnStatus"] = "Rejected"
    cvss(sample_payload)["confidentialityImpact"] = "LOW"
    report = analyze(sample_payload)
    assert report["decision"] == "rejected"
    assert report["vuln_status"] == "Rejected"
    assert report["score"] is None and report["observed"] is None


def test_missing_status_is_insufficient(sample_payload):
    del sample_payload["vulnerabilities"][0]["cve"]["vulnStatus"]
    report = analyze(sample_payload)
    assert report["decision"] == "insufficient_data"
    assert report["score"] is None


@pytest.mark.parametrize("change", ["no_metrics", "no_v31", "empty_v31"])
def test_missing_score_is_insufficient(sample_payload, change):
    cve = sample_payload["vulnerabilities"][0]["cve"]
    if change == "no_metrics":
        del cve["metrics"]
    elif change == "no_v31":
        del cve["metrics"]["cvssMetricV31"]
    else:
        cve["metrics"]["cvssMetricV31"] = []
    assert analyze(sample_payload)["decision"] == "insufficient_data"


def test_missing_field_is_insufficient(sample_payload):
    del cvss(sample_payload)["confidentialityImpact"]
    report = analyze(sample_payload)
    assert report["decision"] == "insufficient_data"
    assert report["score"] == 9.8
    assert report["observed"] is None


@pytest.mark.parametrize("value", [None, "low", "MEDIUM", 1])
def test_invalid_field_value_raises(sample_payload, value):
    cvss(sample_payload)["confidentialityImpact"] = value
    with pytest.raises(ValueError):
        analyze(sample_payload)


@pytest.mark.parametrize("score", ["9.8", True, None, -0.1, 10.1, math.inf, math.nan])
def test_invalid_score_raises(sample_payload, score):
    cvss(sample_payload)["baseScore"] = score
    with pytest.raises(ValueError):
        analyze(sample_payload)


@pytest.mark.parametrize("bad", [None, "x", []])
def test_metrics_wrong_type_raises(sample_payload, bad):
    sample_payload["vulnerabilities"][0]["cve"]["metrics"] = bad
    with pytest.raises(ValueError):
        analyze(sample_payload)


def test_wrong_version_raises(sample_payload):
    cvss(sample_payload)["version"] = "3.0"
    with pytest.raises(ValueError):
        analyze(sample_payload)


def test_id_mismatch_raises(sample_payload):
    with pytest.raises(ValueError):
        analysis.extract_record(sample_payload, "CVE-2099-99999")


@pytest.mark.parametrize("payload", [[], {"vulnerabilities": None}, {"x": 1}])
def test_bad_structure_raises(payload):
    with pytest.raises(ValueError):
        analysis.extract_record(payload, CVE)


def make_metric(kind, score, value, source):
    return {
        "source": source,
        "type": kind,
        "cvssData": {
            "version": "3.1",
            "baseScore": score,
            "confidentialityImpact": value,
        },
    }


def test_primary_has_priority_over_earlier_secondary(sample_payload):
    sample_payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"] = [
        make_metric("Secondary", 9.0, "LOW", "vendor@example.invalid"),
        make_metric("Primary", 5.0, "LOW", "nvd@nist.gov"),
    ]
    report = analyze(sample_payload)
    assert report["score_source"] == "nvd@nist.gov"
    assert report["score"] == 5.0
    assert report["decision"] == "other"


def test_first_metric_without_primary(sample_payload):
    sample_payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"] = [
        make_metric("Secondary", 7.5, "LOW", "first@example.invalid"),
        make_metric("Secondary", 3.0, "HIGH", "second@example.invalid"),
    ]
    report = analyze(sample_payload)
    assert report["score_source"] == "first@example.invalid"
    assert report["decision"] == "review"


def test_description_english_or_none(sample_payload):
    cve = sample_payload["vulnerabilities"][0]["cve"]
    cve["descriptions"] = [
        {"lang": "es", "value": "Descripción"},
        {"lang": "en", "value": "  "},
        {"lang": "en", "value": "English text"},
    ]
    assert analyze(sample_payload)["description"] == "English text"
    cve["descriptions"] = [{"lang": "es", "value": "Descripción"}]
    assert analyze(sample_payload)["description"] is None
