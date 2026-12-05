"""Точка входа: python run.py (или uvicorn run:app)."""

from __future__ import annotations

import logging

import uvicorn

from app.main import create_app

app = create_app()


def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s",
    )
    uvicorn.run(app, host="127.0.0.1", port=8000, log_level="info")


if __name__ == "__main__":
    main()
