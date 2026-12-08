import atexit
import os
from pathlib import Path
import sys
import tempfile


_test_database = Path(tempfile.gettempdir()) / f"agent-auth-tests-{os.getpid()}.db"
os.environ["APP_ENV"] = "development"
os.environ["DEMO_SEED"] = "true"
os.environ["ADMIN_API_KEY"] = "pytest-only-admin-key"
os.environ["DATABASE_URL"] = f"sqlite:///{_test_database.as_posix()}"


def _remove_test_database() -> None:
    dashboard = sys.modules.get("dashboard")
    if dashboard is not None:
        dashboard.store.close()
    for suffix in ("", "-shm", "-wal"):
        Path(f"{_test_database}{suffix}").unlink(missing_ok=True)


atexit.register(_remove_test_database)
