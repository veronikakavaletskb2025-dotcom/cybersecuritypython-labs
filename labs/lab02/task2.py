
import argparse
import csv
from email.parser import Parser
from email.utils import parseaddr
from pathlib import Path


DATA_DIR = Path(__file__).resolve().parent / "data"
MAIL_FILE = DATA_DIR / "mail_headers.log"
KEYWORDS_FILE = DATA_DIR / "suspicious_keywords.txt"


def get_domain(value):
    address = parseaddr(value or "")[1]

    if "@" not in address:
        return None

    return address.rsplit("@", 1)[1].lower()


def read_keywords(path):
    with open(path, "r", encoding="utf-8") as file:
        return [
            line.strip().lower()
            for line in file
            if line.strip()
        ]


def read_messages(path):
    with open(path, "r", encoding="utf-8") as file:
        content = file.read()

    blocks = content.split("--- MESSAGE ---")

    return [
        Parser().parsestr(block.strip(), headersonly=True)
        for block in blocks
        if block.strip()
    ]


def analyze_message(message, keywords, debug=False):
    sender = get_domain(message.get("From"))
    return_path = get_domain(message.get("Return-Path"))
    reply_to = get_domain(message.get("Reply-To"))

    domains = [
        domain
        for domain in [sender, return_path, reply_to]
        if domain
    ]

    domain_mismatch = len(set(domains)) > 1

    subject = str(message.get("Subject", ""))
    found_keywords = [
        word for word in keywords
        if word in subject.lower()
    ]

    received_count = len(message.get_all("Received", []))

    score = 0

    if domain_mismatch:
        score += 2

    score += len(found_keywords) * 2

    if received_count > 2:
        score += 1

    if score >= 5:
        level = "Високий"
    elif score >= 2:
        level = "Середній"
    else:
        level = "Низький"

    print("\n" + "=" * 50)
    print("Message-ID:", message.get("Message-ID", "Немає"))
    print("Тема:", subject)
    print("From:", sender)
    print("Return-Path:", return_path)
    print("Reply-To:", reply_to)
    print("Розбіжність доменів:", domain_mismatch)
    print("Підозрілі слова:", found_keywords)
    print("Кількість Received:", received_count)
    print("Оцінка підозрілості:", score)
    print("Рівень ризику:", level)

    if debug:
        print("[DEBUG] Домени для порівняння:", domains)
        print("[DEBUG] Знайдено ключових слів:", len(found_keywords))
        print("[DEBUG] Розбіжність доменів (+2):",
              2 if domain_mismatch else 0)
        print("[DEBUG] Ключові слова (+2 за кожне):",
              len(found_keywords) * 2)
        print("[DEBUG] Received понад 2 (+1):",
              1 if received_count > 2 else 0)

    return {
        "message_id": str(message.get("Message-ID", "Немає")),
        "subject": subject,
        "from_domain": sender or "",
        "return_path_domain": return_path or "",
        "reply_to_domain": reply_to or "",
        "domain_mismatch": domain_mismatch,
        "suspicious_keywords": ", ".join(found_keywords),
        "received_count": received_count,
        "score": score,
        "risk_level": level,
    }


def save_csv(results, path):
    output_path = Path(path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    fieldnames = [
        "message_id",
        "subject",
        "from_domain",
        "return_path_domain",
        "reply_to_domain",
        "domain_mismatch",
        "suspicious_keywords",
        "received_count",
        "score",
        "risk_level",
    ]

    with open(output_path, "w", encoding="utf-8-sig", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(results)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Аналіз заголовків електронних листів — варіант 12"
    )

    parser.add_argument(
        "--mail-log",
        type=Path,
        default=MAIL_FILE,
        help="Шлях до файлу із заголовками листів"
    )

    parser.add_argument(
        "--suspicious-keywords",
        type=Path,
        default=KEYWORDS_FILE,
        help="Шлях до словника підозрілих слів"
    )

    parser.add_argument(
        "--out-csv",
        type=Path,
        default=None,
        help="Шлях для збереження результатів у CSV"
    )

    parser.add_argument(
        "--debug",
        action="store_true",
        help="Увімкнути детальний режим аналізу"
    )

    args = parser.parse_args(argv)

    print("Лабораторна робота №2")
    print("Варіант 12")
    print("Завдання №2 — Аналіз фішингових листів")

    if args.debug:
        print("[DEBUG] Файл листів:", args.mail_log)
        print("[DEBUG] Словник:", args.suspicious_keywords)
        print("[DEBUG] CSV:", args.out_csv)

    try:
        keywords = read_keywords(args.suspicious_keywords)
        messages = read_messages(args.mail_log)
    except (OSError, UnicodeError) as error:
        print("Помилка читання файлів:", error)
        return

    print("\nКількість листів:", len(messages))

    suspicious_count = 0
    results = []

    for message in messages:
        result = analyze_message(message, keywords, args.debug)
        results.append(result)

        if result["score"] >= 2:
            suspicious_count += 1

    print("\n" + "=" * 50)
    print("ПІДСУМКОВИЙ ЗВІТ")
    print("Усього листів:", len(messages))
    print("Листів з ознаками підозрілості:", suspicious_count)

    if args.out_csv is not None:
        try:
            save_csv(results, args.out_csv)
            print("CSV-звіт збережено:", args.out_csv)
        except (OSError, UnicodeError) as error:
            print("Помилка збереження CSV:", error)
            return

    print("Аналіз завершено!")


if __name__ == "__main__":
    main()
