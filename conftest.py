"""Root conftest: makes the `sspm` package importable and loads .suite once."""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.config import all_creds, load_suite  # noqa: E402


@pytest.fixture(scope="session")
def suite() -> dict:
    """Parsed .suite as a flat dict. Skips the whole session if it's missing."""
    try:
        return load_suite()
    except FileNotFoundError as e:
        pytest.skip(str(e))


@pytest.fixture(scope="session")
def creds(suite) -> dict:
    """Resolved per-provider credentials keyed by provider name."""
    return all_creds(suite)
