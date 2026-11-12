import sqlite3

from fastapi import APIRouter, HTTPException, Path

from labs.lab03 import repository
from labs.lab03.schemas import CategoryCreate, CategoryRead

router = APIRouter(prefix="/categories", tags=["Categories"])


def handle_error(exc):
    if isinstance(exc, repository.NotFoundError):
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    if isinstance(exc, repository.ConflictError):
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    raise HTTPException(
        status_code=500,
        detail="Помилка бази даних",
    ) from exc


@router.get("", response_model=list[CategoryRead])
def get_categories():

    try:
        return repository.list_categories()
    except sqlite3.Error as exc:
        handle_error(exc)


@router.post(
    "",
    response_model=CategoryRead,
    status_code=201,
    responses={409: {"description": "Категорія вже існує"}},
)
def add_category(data: CategoryCreate):

    try:
        return repository.create_category(data)
    except (repository.ConflictError, sqlite3.Error) as exc:
        handle_error(exc)


@router.delete(
    "/{category_id}",
    status_code=204,
    responses={
        404: {"description": "Категорію не знайдено"},
        409: {"description": "Категорія містить записи"},
    },
)
def remove_category(category_id: int = Path(gt=0)):
    try:
        repository.delete_category(category_id)
    except (
        repository.NotFoundError,
        repository.ConflictError,
        sqlite3.Error,
    ) as exc:
        handle_error(exc)
