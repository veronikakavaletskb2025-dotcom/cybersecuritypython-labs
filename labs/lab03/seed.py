import json
import sqlite3
from contextlib import closing
from pathlib import Path

from labs.lab03.database import get_connection, initialize_database

SEED_PATH = Path(__file__).resolve().parent / "data" / "seed.json"
STATUSES = {"new", "in_progress", "done"}


def validate_seed(data):
    """Перевірити початкові навчальні дані."""
    if not isinstance(data, dict):
        raise TypeError("JSON має містити об'єкт.")

    categories = data.get("categories")
    records = data.get("records")

    if not isinstance(categories, list) or len(categories) != 3:
        raise ValueError("Потрібно рівно 3 категорії.")

    if not isinstance(records, list) or len(records) != 8:
        raise ValueError("Потрібно рівно 8 записів.")

    expected_names = ["logs", "backups", "archive"]
    for index, category in enumerate(categories, start=1):
        if (
            not isinstance(category, dict)
            or category.get("id") != index
            or category.get("name") != expected_names[index - 1]
        ):
            raise ValueError("Некоректна категорія.")

    expected_values = [90.0, 60.0, 45.0, 95.0, 83.0, 70.0, 85.0, 88.0]
    expected_category_ids = [1, 2, 3, 1, 2, 3, 1, 2]
    expected_statuses = [
        "new",
        "in_progress",
        "done",
        "new",
        "done",
        "in_progress",
        "done",
        "new",
    ]

    for index, record in enumerate(records):
        number = index + 1
        if not isinstance(record, dict):
            raise TypeError("Некоректний запис.")
        if (
            set(record) != {"code", "title", "category_id", "value", "status"}
            or record["code"] != f"V12-{number:02d}"
            or record["title"] != f"Вимірювання сховища {number:02d}"
            or type(record["category_id"]) is not int
            or record["category_id"] != expected_category_ids[index]
            or type(record["value"]) not in (int, float)
            or record["value"] != expected_values[index]
            or record["status"] not in STATUSES
            or record["status"] != expected_statuses[index]
        ):
            raise TypeError(f"Некоректні дані запису {number}.")

    return categories, records


def main():
    """Заповнити порожню базу в одній транзакції."""
    initialize_database()

    try:
        data = json.loads(SEED_PATH.read_text(encoding="utf-8"))
        categories, records = validate_seed(data)

        with closing(get_connection()) as connection, connection:
            category_count = connection.execute(
                "SELECT COUNT(*) FROM categories"
            ).fetchone()[0]
            record_count = connection.execute(
                "SELECT COUNT(*) FROM records"
            ).fetchone()[0]

            if category_count or record_count:
                print("База вже містить дані. Повторне заповнення пропущено.")
                return

            connection.executemany(
                "INSERT INTO categories (id, name) VALUES (?, ?)",
                [(item["id"], item["name"]) for item in categories],
            )

            connection.executemany(
                """
                    INSERT INTO records
                    (code, title, category_id, value, status)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                [
                    (
                        item["code"],
                        item["title"],
                        item["category_id"],
                        item["value"],
                        item["status"],
                    )
                    for item in records
                ],
            )

        print("Базу успішно заповнено: 3 категорії, 8 записів.")

    except (TypeError, OSError, sqlite3.Error) as error:
        print(f"Помилка заповнення бази: {error}")
    except json.JSONDecodeError as error:
        print(f"Некоректний JSON: {error}")


if __name__ == "__main__":
    main()
