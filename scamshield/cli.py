"""Command-line utilities for seeding, training and migrations.

Examples
--------
python -m scamshield.cli seed
python -m scamshield.cli seed --demo
python -m scamshield.cli train
python -m scamshield.cli db upgrade
"""

from __future__ import annotations

import argparse
from pathlib import Path

from .config import settings
from .db import init_db, session_scope


def _seed(with_demo: bool) -> None:
    from .services.seed import ensure_demo_users, seed_all

    init_db()
    with session_scope() as db:
        if with_demo:
            result = seed_all(db, with_demo=True)
        else:
            seed_reference_data(db)
            result = {"reference_data": "ok"}
            ensure_demo_users(db)
    print(f"Seed complete: {result}")


def seed_reference_data(db) -> None:  # pragma: no cover - thin CLI wrapper
    from .services.seed import seed_reference_data as _impl

    _impl(db)


def _train() -> None:
    from .detection.trainer import train_all

    report = train_all(settings.data_dir, settings.model_dir)
    print(f"Models written to {settings.model_dir}")
    print(f"URL F1: {report['url_model']['metrics']['f1']:.3f}")
    print(f"Text F1: {report['text_model']['metrics']['f1']:.3f}")


def _alembic(argv: list[str]) -> None:
    from alembic import command
    from alembic.config import Config

    cfg = Config(str(Path(__file__).resolve().parent.parent / "alembic.ini"))
    cfg.set_main_option("sqlalchemy.url", settings.database_url.replace("%", "%%"))
    if not argv:
        argv = ["upgrade", "head"]
    name, *args = argv
    if name == "upgrade":
        command.upgrade(cfg, args[0] if args else "head")
    elif name == "downgrade":
        command.downgrade(cfg, args[0] if args else "-1")
    elif name == "revision":
        command.revision(cfg, message=" ".join(args) or "schema change", autogenerate=True)
    elif name == "current":
        command.current(cfg)
    elif name == "history":
        command.history(cfg)
    else:
        raise SystemExit(f"Unknown alembic command: {name}")


def main() -> None:  # pragma: no cover - CLI entry point
    parser = argparse.ArgumentParser(description="ScamShield AI utilities")
    sub = parser.add_subparsers(dest="command", required=True)

    seed_parser = sub.add_parser("seed", help="Seed reference data (and demo users)")
    seed_parser.add_argument("--demo", action="store_true", help="Also create demo users and sample scans")

    sub.add_parser("train", help="Train URL and text models from data/*.csv")
    db_parser = sub.add_parser("db", help="Run Alembic database migrations")
    db_parser.add_argument("args", nargs="*", help="alembic action: upgrade|downgrade|revision|current|history")

    args = parser.parse_args()
    if args.command == "seed":
        _seed(with_demo=args.demo)
    elif args.command == "train":
        _train()
    elif args.command == "db":
        _alembic(args.args)


if __name__ == "__main__":  # pragma: no cover
    main()
