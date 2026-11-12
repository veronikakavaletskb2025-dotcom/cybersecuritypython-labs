from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


class StrictModel(BaseModel):
    model_config = ConfigDict(
        str_strip_whitespace=True,
        extra="forbid",
    )


class CategoryCreate(StrictModel):
    name: str = Field(min_length=2, max_length=40)

    @field_validator("name")
    @classmethod
    def check_name(cls, value: str) -> str:
        if not value:
            raise ValueError("Назва не може бути порожньою")
        return value


class CategoryRead(CategoryCreate):
    id: int


class RecordCreate(StrictModel):
    code: str = Field(min_length=3, max_length=40)
    title: str = Field(min_length=3, max_length=120)
    category_id: int = Field(gt=0)
    value: float = Field(ge=0, le=100, allow_inf_nan=False)
    status: Literal["new", "in_progress", "done"]

    @field_validator("code", "title")
    @classmethod
    def check_text(cls, value: str) -> str:
        if not value:
            raise ValueError("Текст не може бути порожнім")
        return value


class RecordReplace(RecordCreate):
    pass


class RecordRead(RecordCreate):
    id: int
    category_name: str
