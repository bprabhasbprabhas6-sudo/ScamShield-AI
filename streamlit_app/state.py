"""Session state helpers."""

from __future__ import annotations

import streamlit as st

from .backend import Backend, detect_mode


def get_backend() -> Backend:
    if "backend_mode" not in st.session_state:
        st.session_state["backend_mode"] = detect_mode()
    backend = Backend(mode=st.session_state["backend_mode"], token=st.session_state.get("token"))
    return backend


def reconnect() -> None:
    st.session_state["backend_mode"] = detect_mode()
    st.session_state.pop("token", None)
    st.session_state.pop("user", None)


def current_user() -> dict | None:
    return st.session_state.get("user")


def is_authenticated() -> bool:
    return bool(st.session_state.get("token") and st.session_state.get("user"))


def is_admin() -> bool:
    user = current_user()
    return bool(user and user.get("role") == "admin")


def set_auth(payload: dict) -> None:
    st.session_state["token"] = payload["access_token"]
    st.session_state["user"] = payload["user"]


def logout() -> None:
    st.session_state.pop("token", None)
    st.session_state.pop("user", None)
    st.session_state.pop("last_scan", None)


def store_scan(scan: dict) -> None:
    st.session_state["last_scan"] = scan
