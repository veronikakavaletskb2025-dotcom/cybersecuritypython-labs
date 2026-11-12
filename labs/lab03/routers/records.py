import logging
import sqlite3
from typing import Annotated, Literal

from fastapi import APIRouter, Body, HTTPException, Path, Query

from labs.lab03 import repository
from labs.lab03.schemas import RecordCreate, RecordRead, RecordReplace

router = APIRouter(prefix="/records", tags=["Records"])
logger = logging.getLogger(__name__)

ERROR_RESPONSES = {
    404: {"description": "Запис або категорію не знайдено"},
    409: {"description": "Конфлікт даних"},
}


def handle_error(exc):
    if isinstance(exc, repository.NotFoundError):
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    if isinstance(exc, repository.ConflictError):
        raise HTTPException(status_code=409, detail=str(exc)) from exc

    logger.exception("Помилка SQLite")
    raise HTTPException(
        status_code=500,
        detail="Помилка бази даних",
    ) from exc


@router.get("", response_model=list[RecordRead])
def get_records(
    category_id: Annotated[int | None, Query(gt=0)] = None,
    status: Literal["new", "in_progress", "done"] | None = None,
    min_value: Annotated[
        float | None,
        Query(ge=0, le=100, allow_inf_nan=False),
    ] = None,
    q: Annotated[str | None, Query(min_length=1, max_length=120)] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    offset: Annotated[int, Query(ge=0)] = 0,
):
    try:
        return repository.list_records(category_id, status, min_value, q, limit, offset)
    except sqlite3.Error as exc:
        handle_error(exc)


@router.post(
    "/bulk",
    response_model=list[RecordRead],
    status_code=201,
    responses=ERROR_RESPONSES,
)
def add_records_bulk(
    items: Annotated[
        list[RecordCreate],
        Body(min_length=1, max_length=100),
    ],
):
    try:
        return repository.create_records_bulk(items)
    except (
        repository.NotFoundError,
        repository.ConflictError,
        sqlite3.Error,
    ) as exc:
        handle_error(exc)


@router.get(
    "/{record_id}",
    response_model=RecordRead,
    responses={404: {"description": "Запис не знайдено"}},
)
def get_record(record_id: int = Path(gt=0)):
    try:
        record = repository.get_record(record_id)
    except sqlite3.Error as exc:
        handle_error(exc)

    if record is None:
        raise HTTPException(status_code=404, detail="Запис не знайдено")
    return record


@router.post(
    "",
    response_model=RecordRead,
    status_code=201,
    responses=ERROR_RESPONSES,
)
def add_record(data: RecordCreate):
    """Створити запис."""
    try:
        return repository.create_record(data)
    except (
        repository.NotFoundError,
        repository.ConflictError,
        sqlite3.Error,
    ) as exc:
        handle_error(exc)


@router.put(
    "/{record_id}",
    response_model=RecordRead,
    responses=ERROR_RESPONSES,
)
def update_record(
    data: RecordReplace,
    record_id: int = Path(gt=0),
):
    try:
        return repository.replace_record(record_id, data)
    except (
        repository.NotFoundError,
        repository.ConflictError,
        sqlite3.Error,
    ) as exc:
        handle_error(exc)


@router.delete(
    "/{record_id}",
    status_code=204,
    responses={404: {"description": "Запис не знайдено"}},
)
def remove_record(record_id: int = Path(gt=0)):
    try:
        repository.delete_record(record_id)
    except (repository.NotFoundError, sqlite3.Error) as exc:
        handle_error(exc)
