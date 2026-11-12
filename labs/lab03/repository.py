"""SQL-операції для лабораторної №3."""

import sqlite3
from contextlib import closing

from labs.lab03.database import get_connection


class NotFoundError(Exception):
    """Об'єкт не знайдено."""


class ConflictError(Exception):
    """Конфлікт даних."""


def fetch_all(sql, params=()):
    """Виконати SELECT і повернути список словників."""
    with closing(get_connection()) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(sql, params).fetchall()
        return [dict(row) for row in rows]


def fetch_one(sql, params=()):
    """Виконати SELECT для одного запису."""
    with closing(get_connection()) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute(sql, params).fetchone()
        return dict(row) if row else None


def list_categories():
    return fetch_all("SELECT id, name FROM categories ORDER BY id")


def get_category(category_id):
    return fetch_one(
        "SELECT id, name FROM categories WHERE id = ?",
        (category_id,),
    )


def create_category(data):
    try:
        with closing(get_connection()) as conn, conn:
            cursor = conn.execute(
                "INSERT INTO categories (name) VALUES (?)",
                (data.name,),
            )
            category_id = cursor.lastrowid
    except sqlite3.IntegrityError as exc:
        raise ConflictError("Категорія вже існує") from exc

    return get_category(category_id)


def delete_category(category_id):
    if get_category(category_id) is None:
        raise NotFoundError("Категорію не знайдено")

    try:
        with closing(get_connection()) as conn, conn:
            conn.execute(
                "DELETE FROM categories WHERE id = ?",
                (category_id,),
            )
    except sqlite3.IntegrityError as exc:
        raise ConflictError("Категорія містить записи") from exc


RECORD_SELECT = """
SELECT r.id, r.code, r.title, r.category_id,
       r.value, r.status, c.name AS category_name
FROM records AS r
JOIN categories AS c ON c.id = r.category_id
"""


def get_record(record_id):
    return fetch_one(
        RECORD_SELECT + " WHERE r.id = ?",
        (record_id,),
    )


def list_records(
    category_id=None,
    status=None,
    min_value=None,
    q=None,
    limit=20,
    offset=0,
):
    conditions = []
    params = []

    if category_id is not None:
        conditions.append("r.category_id = ?")
        params.append(category_id)

    if status is not None:
        conditions.append("r.status = ?")
        params.append(status)

    if min_value is not None:
        conditions.append("r.value >= ?")
        params.append(min_value)

    if q is not None:
        conditions.append("instr(r.title, ?) > 0")
        params.append(q)

    sql = RECORD_SELECT
    if conditions:
        sql += " WHERE " + " AND ".join(conditions)

    sql += " ORDER BY r.id LIMIT ? OFFSET ?"
    params.extend([limit, offset])

    return fetch_all(sql, params)


def check_category(conn, category_id):
    exists = conn.execute(
        "SELECT 1 FROM categories WHERE id = ?",
        (category_id,),
    ).fetchone()

    if exists is None:
        raise NotFoundError("Категорію не знайдено")


def insert_record(conn, data):
    cursor = conn.execute(
        """
        INSERT INTO records
        (code, title, category_id, value, status)
        VALUES (?, ?, ?, ?, ?)
        """,
        (
            data.code,
            data.title,
            data.category_id,
            data.value,
            data.status,
        ),
    )
    return cursor.lastrowid


def create_record(data):
    try:
        with closing(get_connection()) as conn, conn:
            check_category(conn, data.category_id)
            record_id = insert_record(conn, data)
    except sqlite3.IntegrityError as exc:
        raise ConflictError("Код запису вже існує") from exc

    return get_record(record_id)


def replace_record(record_id, data):
    try:
        with closing(get_connection()) as conn, conn:
            check_category(conn, data.category_id)
            cursor = conn.execute(
                """
                    UPDATE records
                    SET code = ?, title = ?, category_id = ?,
                        value = ?, status = ?
                    WHERE id = ?
                    """,
                (
                    data.code,
                    data.title,
                    data.category_id,
                    data.value,
                    data.status,
                    record_id,
                ),
            )

            if cursor.rowcount == 0:
                raise NotFoundError("Запис не знайдено")
    except sqlite3.IntegrityError as exc:
        raise ConflictError("Код запису вже існує") from exc

    return get_record(record_id)


def delete_record(record_id):
    with closing(get_connection()) as conn, conn:
        cursor = conn.execute(
            "DELETE FROM records WHERE id = ?",
            (record_id,),
        )
        if cursor.rowcount == 0:
            raise NotFoundError("Запис не знайдено")


def create_records_bulk(items):
    ids = []

    try:
        with closing(get_connection()) as conn, conn:
            for item in items:
                check_category(conn, item.category_id)
                ids.append(insert_record(conn, item))
    except sqlite3.IntegrityError as exc:
        raise ConflictError("Дублікат коду в пакеті або базі") from exc

    return [get_record(record_id) for record_id in ids]
