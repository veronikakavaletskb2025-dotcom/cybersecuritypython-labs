import copy
import json
from pathlib import Path

import pytest

SAMPLE_PATH = Path(__file__).resolve().parent.parent / "data" / "nvd_sample.json"


@pytest.fixture(autouse=True)
def isolated_environment(monkeypatch):
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    monkeypatch.delattr("requests.sessions.Session.request")


@pytest.fixture
def sample_payload():
    """Нова глибока копія синтетичної відповіді для кожного тесту."""
    with open(SAMPLE_PATH, encoding="utf-8") as file:
        return copy.deepcopy(json.load(file))


@pytest.fixture
def sample_path():
    return SAMPLE_PATH
