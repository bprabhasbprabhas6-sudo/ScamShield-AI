"""Public cybersecurity-awareness content."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query, status

from ...deps import DbSession
from ...schemas import QuizSubmission
from ...services.awareness_service import article_summary, get_article, grade_quiz, list_articles, quiz_public

router = APIRouter(prefix="/api/v1/awareness", tags=["awareness"])


@router.get("/articles")
def articles(db: DbSession, category: str | None = Query(default=None, max_length=40)) -> dict:
    rows = list_articles(db, category=category)
    return {
        "items": [article_summary(a) for a in rows],
        "categories": sorted({a.category for a in rows}),
        "total": len(rows),
    }


@router.get("/articles/{slug}")
def article_detail(slug: str, db: DbSession) -> dict:
    article = get_article(db, slug)
    if article is None or not article.is_published:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Article not found")
    return article_summary(article, include_body=True)


@router.get("/quiz")
def quiz() -> dict:
    return {"questions": quiz_public(), "total": len(quiz_public())}


@router.post("/quiz/submit")
def submit_quiz(payload: QuizSubmission) -> dict:
    return grade_quiz(payload.answers)
