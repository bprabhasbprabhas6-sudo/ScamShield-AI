"""Navigation helpers shared by the page functions."""

from __future__ import annotations

import streamlit as st


def goto(title: str) -> None:
    """Ask :mod:`streamlit_app.app` to switch to the page with this title."""
    st.session_state["_goto_page"] = title
    st.rerun()


def flash(message: str, kind: str = "success") -> None:
    st.session_state.setdefault("_flash_messages", []).append((kind, message))


def render_flashes() -> None:
    for kind, message in st.session_state.pop("_flash_messages", []):
        getattr(st, kind, st.info)(message)
