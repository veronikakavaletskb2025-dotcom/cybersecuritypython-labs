"""Перевірка відповіді NVD і правило відбору за варіантом."""

import math
from typing import Any

ALLOWED_VALUES: dict[str, set[str]] = {
    "attackVector": {"NETWORK", "ADJACENT_NETWORK", "LOCAL", "PHYSICAL"},
    "attackComplexity": {"LOW", "HIGH"},
    "privilegesRequired": {"NONE", "LOW", "HIGH"},
    "userInteraction": {"NONE", "REQUIRED"},
    "scope": {"UNCHANGED", "CHANGED"},
    "confidentialityImpact": {"NONE", "LOW", "HIGH"},
    "integrityImpact": {"NONE", "LOW", "HIGH"},
    "availabilityImpact": {"NONE", "LOW", "HIGH"},
}

VARIANT_RULES: dict[int, tuple[float, str, str]] = {
    1: (7.0, "attackVector", "NETWORK"),
    2: (8.0, "attackComplexity", "LOW"),
    3: (7.0, "privilegesRequired", "NONE"),
    4: (8.0, "userInteraction", "NONE"),
    5: (7.0, "confidentialityImpact", "HIGH"),
    6: (7.0, "integrityImpact", "HIGH"),
    7: (7.0, "availabilityImpact", "HIGH"),
    8: (9.0, "scope", "CHANGED"),
    9: (5.0, "attackVector", "LOCAL"),
    10: (6.0, "privilegesRequired", "LOW"),
    11: (6.0, "userInteraction", "REQUIRED"),
    12: (6.0, "confidentialityImpact", "LOW"),
    13: (6.0, "integrityImpact", "LOW"),
    14: (6.0, "availabilityImpact", "LOW"),
    15: (8.0, "attackComplexity", "HIGH"),
}

_MISSING = object()


def _expect(condition: bool, message: str) -> None:
    """Піднімає ValueError, якщо дані не відповідають контракту."""
    if not condition:
        raise ValueError(message)


def _optional_str(container: dict[str, Any], key: str, where: str) -> str | None:
    """Повертає None для відсутнього поля або непорожній рядок; інакше ValueError."""
    if key not in container:
        return None
    value = container[key]
    _expect(
        isinstance(value, str) and bool(value.strip()),
        f"{where}.{key} має бути непорожнім рядком",
    )
    return value


def _english_description(cve: dict[str, Any]) -> str | None:
    if "descriptions" not in cve:
        return None
    descriptions = cve["descriptions"]
    _expect(isinstance(descriptions, list), "descriptions має бути списком")
    found = None
    for item in descriptions:
        _expect(isinstance(item, dict), "елемент descriptions має бути об'єктом")
        lang, value = item.get("lang"), item.get("value")
        _expect(
            isinstance(lang, str) and isinstance(value, str),
            "lang і value в descriptions мають бути рядками",
        )
        if found is None and lang == "en" and value.strip():
            found = value
    return found


def _select_metric(cve: dict[str, Any]) -> dict[str, Any] | None:
    """Повертає вибрану оцінку CVSS v3.1 або None, якщо оцінки немає."""
    if "metrics" not in cve:
        return None
    metrics = cve["metrics"]
    _expect(isinstance(metrics, dict), "metrics має бути об'єктом")
    if "cvssMetricV31" not in metrics:
        return None
    items = metrics["cvssMetricV31"]
    _expect(isinstance(items, list), "cvssMetricV31 має бути списком")
    if not items:
        return None
    for item in items:
        _expect(isinstance(item, dict), "елемент cvssMetricV31 має бути об'єктом")
    for item in items:
        if item.get("type") == "Primary":
            return item
    return items[0]


def _validate_score(value: Any) -> float:
    _expect(
        isinstance(value, (int, float)) and not isinstance(value, bool),
        "baseScore має бути числом",
    )
    if not math.isfinite(value) or not 0 <= value <= 10:
        raise ValueError("baseScore має бути скінченним числом від 0 до 10")
    return value


def extract_record(payload: Any, cve_id: str) -> dict[str, Any] | None:
    """Перевіряє відповідь NVD і повертає внутрішній запис або None.

    Формат запису:
        {
            "status": str | None,         # vulnStatus
            "description": str | None,    # перший непорожній опис "en"
            "metric": dict | None,        # вибрана оцінка CVSS v3.1
        }
    metric = None означає, що оцінки v3.1 немає або аналіз не потрібен
    (статус Rejected чи відсутній). payload не змінюється.
    """
    _expect(isinstance(payload, dict), "відповідь має бути JSON-об'єктом")
    vulnerabilities = payload.get("vulnerabilities", _MISSING)
    _expect(isinstance(vulnerabilities, list), "vulnerabilities має бути списком")
    if not vulnerabilities:
        return None
    if len(vulnerabilities) != 1:
        raise ValueError("vulnerabilities має містити не більше одного запису")
    item = vulnerabilities[0]
    _expect(
        isinstance(item, dict) and isinstance(item.get("cve"), dict),
        "запис має містити об'єкт cve",
    )
    cve = item["cve"]
    if cve.get("id") != cve_id:
        raise ValueError("ідентифікатор у відповіді не збігається із запитаним")

    status = _optional_str(cve, "vulnStatus", "cve")
    description = _english_description(cve)
    metric = None
    if status is not None and status != "Rejected":
        metric = _select_metric(cve)
    return {"status": status, "description": description, "metric": metric}


def _empty_report(cve_id: str, variant: int, rule: dict[str, Any]) -> dict[str, Any]:
    return {
        "cve_id": cve_id,
        "variant": variant,
        "description": None,
        "vuln_status": None,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "rule": rule,
        "observed": None,
        "decision": "not_found",
    }


def build_report(
    record: dict[str, Any] | None, cve_id: str, variant: int
) -> dict[str, Any]:
    """Застосовує правило варіанта до запису й повертає словник звіту."""
    if isinstance(variant, bool) or variant not in VARIANT_RULES:
        raise ValueError("невідомий номер варіанта")
    threshold, field, expected = VARIANT_RULES[variant]
    rule = {"threshold": threshold, "field": field, "expected": expected}
    report = _empty_report(cve_id, variant, rule)
    if record is None:
        return report

    report["vuln_status"] = record["status"]
    report["description"] = record["description"]
    if record["status"] == "Rejected":
        report["decision"] = "rejected"
        return report
    metric = record["metric"]
    if record["status"] is None or metric is None:
        report["decision"] = "insufficient_data"
        return report

    cvss = metric.get("cvssData", _MISSING)
    _expect(isinstance(cvss, dict), "cvssData має бути об'єктом")
    if "baseScore" not in cvss:
        raise ValueError("cvssData не містить baseScore")
    score = _validate_score(cvss["baseScore"])
    version = _optional_str(cvss, "version", "cvssData")
    if version is not None and version != "3.1":
        raise ValueError("cvssData.version має дорівнювати 3.1")

    report["cvss_version"] = version
    report["score"] = score
    report["score_source"] = _optional_str(metric, "source", "metric")
    report["vector"] = _optional_str(cvss, "vectorString", "cvssData")

    if field not in cvss:
        report["decision"] = "insufficient_data"
        return report
    observed = cvss[field]
    if observed not in ALLOWED_VALUES[field]:
        raise ValueError(f"недопустиме значення {field}")
    report["observed"] = observed
    if score >= threshold and observed == expected:
        report["decision"] = "review"
    else:
        report["decision"] = "other"
    return report
