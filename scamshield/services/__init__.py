"""Service layer shared by the FastAPI app and the Streamlit local engine."""

from __future__ import annotations

from .auth_service import authenticate, create_user, token_for_user, user_public
from .scan_service import (
    add_feedback,
    dashboard_stats,
    delete_scan,
    get_scan,
    list_scans,
    run_scan,
    scan_to_dict,
    toggle_bookmark,
)

__all__ = [
    "add_feedback",
    "authenticate",
    "create_user",
    "dashboard_stats",
    "delete_scan",
    "get_scan",
    "list_scans",
    "run_scan",
    "scan_to_dict",
    "toggle_bookmark",
    "token_for_user",
    "user_public",
]
