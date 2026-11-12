"""FastAPI-застосунок лабораторної №3."""

from contextlib import asynccontextmanager

from fastapi import FastAPI

from labs.lab03.config import RESOURCE_NAME, THRESHOLD, UNIT
from labs.lab03.database import initialize_database
from labs.lab03.routers import categories, records
from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Ініціалізувати базу перед запуском API."""
    initialize_database()
    yield


app = FastAPI(
    title="Лабораторна робота №3 — Варіант 12",
    description=(
        f"{RESOURCE_NAME}. Одиниця вимірювання: {UNIT}. Поріг заповнення: {THRESHOLD}%."
    ),
    lifespan=lifespan,
)

app.include_router(categories.router)
app.include_router(records.router)


@app.get("/ping", tags=["System"])
def ping():
    """Перевірити доступність API."""
    return {"status": "ok"}


@app.get("/student", tags=["System"])
def student():
    """Повернути дані виконавиці."""
    return {
        "student_name": STUDENT_NAME,
        "group_name": GROUP_NAME,
        "variant_number": VARIANT_NUMBER,
    }
