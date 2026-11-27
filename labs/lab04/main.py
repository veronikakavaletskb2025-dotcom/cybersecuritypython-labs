"""CLI: перегляд запису CVE з NVD або локального JSON-файла."""

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

import requests

from labs.lab04 import analysis, api_client
from shared.student import VARIANT_NUMBER

CVE_PATTERN = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")


def load_response(path: Path) -> Any:
    """Читає локальну відповідь NVD у форматі UTF-8 JSON."""
    with open(path, encoding="utf-8") as file:
        return json.load(file)


def _cve_id(value: str) -> str:
    if not CVE_PATTERN.fullmatch(value):
        raise argparse.ArgumentTypeError("очікується формат CVE-РРРР-NNNN")
    return value


def _error(message: str) -> int:
    print(f"Помилка: {message}", file=sys.stderr)
    return 1


def main(argv: list[str] | None = None) -> int:
    """Запускає утиліту; повертає код завершення 0, 1 або 2."""
    parser = argparse.ArgumentParser(description="Перегляд запису CVE з NVD")
    parser.add_argument("--cve", required=True, type=_cve_id, help="ідентифікатор CVE")
    parser.add_argument("--input", type=Path, help="локальний JSON-файл відповіді NVD")
    args = parser.parse_args(argv)

    variant = VARIANT_NUMBER
    if (
        isinstance(variant, bool)
        or not isinstance(variant, int)
        or not 1 <= variant <= 15
    ):
        print("Помилка: VARIANT_NUMBER має бути цілим числом 1–15", file=sys.stderr)
        return 2

    try:
        if args.input is not None:
            payload = load_response(args.input)
        else:
            payload = api_client.fetch_response(args.cve)
    except (requests.exceptions.ConnectionError, requests.exceptions.Timeout):
        return _error("не вдалося з'єднатися з NVD або вичерпано час очікування")
    except requests.exceptions.HTTPError as error:
        code = error.response.status_code if error.response is not None else "?"
        return _error(f"NVD повернув HTTP-помилку {code}")
    except api_client.UnexpectedStatusError as error:
        return _error(f"неочікуваний статус відповіді {error.status_code}")
    except (requests.exceptions.JSONDecodeError, json.JSONDecodeError):
        return _error("відповідь не є коректним JSON")
    except requests.exceptions.RequestException:
        return _error("помилка HTTP-запиту")
    except (OSError, UnicodeDecodeError):
        return _error("не вдалося прочитати файл")

    try:
        record = analysis.extract_record(payload, args.cve)
        report = analysis.build_report(record, args.cve, variant)
    except ValueError as error:
        return _error(f"некоректні дані: {error}")

    print(json.dumps(report, ensure_ascii=False, indent=4))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
