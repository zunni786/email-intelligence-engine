"""Windows-safe launcher for the Email Intelligence Engine API."""

from __future__ import annotations

import asyncio
import sys
import warnings
from pathlib import Path

# Make the project importable even when launched from another working directory.
PROJECT_ROOT = Path(__file__).resolve().parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import uvicorn  # noqa: E402  (imported after sys.path setup)

from app.config import get_settings  # noqa: E402


def configure_windows_event_loop() -> None:
    """Use the Proactor event loop on Windows to avoid asyncio/Playwright errors."""
    if sys.platform != "win32":
        return
    # Python 3.14 deprecates the explicit policy API while keeping the
    # Proactor loop as the Windows default. Suppress only that local warning.
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        policy_factory = getattr(asyncio, "WindowsProactorEventLoopPolicy", None)
        if policy_factory is None:
            # Newer Python releases default to the Proactor loop natively.
            return
        asyncio.set_event_loop_policy(policy_factory())


def main() -> None:
    configure_windows_event_loop()
    settings = get_settings()
    base_url = f"http://{settings.app_host}:{settings.app_port}"

    print("=" * 68)
    print(f"  {settings.app_name} v{settings.app_version}")
    print(f"  Dashboard / API : {base_url}")
    print(f"  Health check    : {base_url}/api/health")
    print(f"  Swagger docs    : {base_url}/docs")
    print(f"  MongoDB         : {settings.mongo_db_name} @ {settings.mongo_uri}")
    print("=" * 68)

    uvicorn.run(
        "app.main:app",
        host=settings.app_host,
        port=settings.app_port,
        reload=settings.app_reload,
        workers=1,
        loop="asyncio",
        log_level=settings.log_level,
        access_log=True,
    )


if __name__ == "__main__":
    main()
