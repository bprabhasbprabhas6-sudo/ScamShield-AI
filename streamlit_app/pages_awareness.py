"""Cybersecurity awareness library and quiz."""

from __future__ import annotations

import streamlit as st

from .backend import ApiError
from .state import get_backend
from .ui import empty_state, esc, page_header

CATEGORY_LABELS = {
    "phishing": "Phishing",
    "job_scams": "Job scams",
    "payments": "Payments",
    "delivery": "Delivery",
    "investment": "Investments",
    "basics": "Internet basics",
}

CATEGORY_ICONS = {
    "phishing": "🎣",
    "job_scams": "💼",
    "payments": "💳",
    "delivery": "📦",
    "investment": "📈",
    "basics": "🧭",
}

DIFFICULTY_COLORS = {"beginner": "#059669", "intermediate": "#d97706", "advanced": "#dc2626"}


def _library(backend) -> None:
    try:
        payload = backend.articles()
    except ApiError as exc:
        st.error(f"Could not load articles: {exc.detail}")
        return
    articles = payload.get("items") or []
    if not articles:
        empty_state("📚", "No articles published", "An administrator can publish awareness content from the backend.")
        return

    categories = payload.get("categories") or []
    filter_col, _ = st.columns([1.2, 2.8])
    with filter_col:
        category = st.selectbox(
            "Category",
            ["all"] + categories,
            format_func=lambda c: "All categories" if c == "all" else CATEGORY_LABELS.get(c, c.title()),
            key="aware_category",
        )

    filtered = [a for a in articles if category == "all" or a.get("category") == category]
    cols = st.columns(3, gap="medium")
    for index, article in enumerate(filtered):
        with cols[index % 3]:
            icon = CATEGORY_ICONS.get(article.get("category", ""), "📄")
            difficulty = article.get("difficulty", "beginner")
            color = DIFFICULTY_COLORS.get(difficulty, "#64748b")
            st.html(
                f"""
                <div class="ss-card" style="height:100%;display:flex;flex-direction:column;gap:.4rem">
                  <span class="ss-card-icon">{icon}</span>
                  <div class="ss-kicker">{esc(CATEGORY_LABELS.get(article.get("category"), article.get("category", "")))}
                    · {esc(str(article.get("read_minutes", 4)))} min</div>
                  <h4>{esc(article.get("title"))}</h4>
                  <p style="flex:1">{esc(article.get("summary"))}</p>
                  <span class="ss-ind-meta" style="color:{color};background:{color}14;
                    padding:.16rem .4rem;border-radius:5px;align-self:flex-start">{esc(difficulty)}</span>
                </div>
                """
            )
            if st.button("Read article", key=f"aware_open_{article['slug']}", width="stretch"):
                st.session_state["aware_slug"] = article["slug"]

    slug = st.session_state.get("aware_slug")
    if slug:
        try:
            article = backend.article(slug)
        except ApiError as exc:
            st.error(exc.detail)
        else:
            st.write("")
            st.html('<div class="ss-divider"></div>')
            st.html(
                f"""
                <div class="ss-kicker">{esc(CATEGORY_LABELS.get(article.get("category"), article.get("category", "")))}
                  · {esc(str(article.get("read_minutes", 4)))} minute read</div>
                <div style="font-size:1.45rem;font-weight:760;color:#0f172a;margin:.2rem 0 .5rem">
                  {esc(article.get("title"))}
                </div>
                <p style="color:#475569;margin-bottom:.4rem">{esc(article.get("summary"))}</p>
                """
            )
            with st.container(border=True):
                st.markdown(article.get("body_md") or "")
            if st.button("Close article"):
                st.session_state.pop("aware_slug", None)
                st.rerun()


def _quiz(backend) -> None:
    try:
        payload = backend.quiz()
    except ApiError as exc:
        st.error(f"Could not load the quiz: {exc.detail}")
        return
    questions = payload.get("questions") or []
    if not questions:
        empty_state("❓", "Quiz unavailable", "No quiz questions are published yet.")
        return

    st.html(
        '<div class="ss-quote" style="margin-bottom:1rem">Eight scenario questions. There is no time '
        "limit and no penalty for a wrong answer — the explanation after each question is the point.</div>"
    )

    result = st.session_state.get("quiz_result")
    if result:
        percent = result.get("percent", 0)
        color = "#059669" if percent >= 80 else ("#d97706" if percent >= 50 else "#dc2626")
        st.html(
            f"""
            <div class="ss-card" style="text-align:center;border-top:3px solid {color}">
              <div class="ss-stat-label">Your score</div>
              <div class="ss-stat" style="font-size:2.6rem;color:{color}">{result.get("score")} / {result.get("total")}</div>
              <div class="ss-muted">{percent}% · {esc("Excellent" if percent >= 80 else ("Good start" if percent >= 50 else "Worth reviewing the guides"))}</div>
            </div>
            """
        )
        st.write("")
        by_id = {q["id"]: q for q in questions}
        for row in result.get("results", []):
            question = by_id.get(row.get("id"), {})
            ok = row.get("correct")
            st.html(
                f'<div class="ss-ind" style="border-left-color:{"#059669" if ok else "#dc2626"}">'
                f'<p class="ss-ind-title">{"✅" if ok else "❌"} {esc(question.get("question", ""))}</p>'
                f'<p class="ss-ind-body">{esc(row.get("explanation", ""))}</p></div>'
            )
        if st.button("Try again"):
            st.session_state.pop("quiz_result", None)
            st.rerun()
        return

    with st.form("quiz_form", border=False):
        for index, question in enumerate(questions, start=1):
            st.html(
                f'<div class="ss-kicker">Question {index} of {len(questions)}</div>'
                f'<div style="font-weight:650;color:#0f172a;margin:.15rem 0 .4rem">{esc(question["question"])}</div>'
            )
            st.radio(
                "Choose an answer",
                options=list(range(len(question["options"]))),
                format_func=lambda i, opts=question["options"]: opts[i],
                key=f"quiz_{question['id']}",
                label_visibility="collapsed",
            )
            st.write("")
        submitted = st.form_submit_button("Check my answers", type="primary")
    if submitted:
        answers = {question["id"]: st.session_state.get(f"quiz_{question['id']}", 0) for question in questions}
        try:
            st.session_state["quiz_result"] = backend.submit_quiz(answers)
        except ApiError as exc:
            st.error(exc.detail)
        else:
            st.rerun()


def render() -> None:
    backend = get_backend()
    page_header(
        "Awareness hub",
        "Short, practical guides to the scams that actually arrive in inboxes and message apps — "
        "plus a quiz to check whether the patterns have stuck.",
        kicker="Learn",
    )
    tab_library, tab_quiz = st.tabs(["📚 Library", "🧠 Knowledge quiz"])
    with tab_library:
        _library(backend)
    with tab_quiz:
        _quiz(backend)

    st.html(
        '<div class="ss-footer">Educational content, not legal or financial advice. '
        "If you have lost money or credentials, contact your bank and report the incident to your "
        "national cybercrime portal.</div>"
    )
