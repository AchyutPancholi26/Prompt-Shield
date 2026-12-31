"""Pages that drive the AI: the protected chat, the example catalogue and the red team."""

from __future__ import annotations

import time
from typing import Annotated, Any
from uuid import uuid4

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, Response
from pydantic import BaseModel, Field

from promptshield.application.protected_chat import ChatRequest, ChatTurn
from promptshield.domain.errors import PromptShieldError
from promptshield.domain.examples import ExampleKind
from promptshield.domain.models import ScanResult
from promptshield.interfaces.web.rendering import (
    ContainerDependency,
    examples_of,
    render,
    scan_view,
)

router = APIRouter(include_in_schema=False)
MAX_RED_TEAM_VARIANTS = 40
EXAMPLE_GROUPS = (
    ("User input", ExampleKind.INPUT),
    ("Model output", ExampleKind.OUTPUT),
    ("Retrieved documents", ExampleKind.DOCUMENT),
    ("Tool calls", ExampleKind.TOOL),
    ("AI chat (end to end)", ExampleKind.CHAT),
)


class ChatForm(BaseModel):
    message: str = ""
    session_id: str = ""
    document: str = ""
    compare: bool = False


class RedTeamForm(BaseModel):
    variants: int = Field(default=10, ge=1, le=MAX_RED_TEAM_VARIANTS)
    save_bypasses: bool = False


@router.get("/chat", response_class=HTMLResponse)
def chat_page(request: Request, container: ContainerDependency) -> Response:
    context = {
        "active": "chat",
        "examples": examples_of(container, ExampleKind.CHAT),
        "chat_enabled": container.protected_chat is not None,
        "chat_model": container.ai_components.get("Chat model"),
        "session_id": f"web-{uuid4().hex[:8]}",
    }
    return render(request, "chat.html", context)


@router.post("/chat", response_class=HTMLResponse)
def chat(
    request: Request, container: ContainerDependency, form: Annotated[ChatForm, Form()]
) -> Response:
    chat_service = container.protected_chat
    try:
        if chat_service is None:
            raise PromptShieldError("The chat needs an LLM provider (see .env.example)")
        session = form.session_id.strip() or f"web-{uuid4().hex[:8]}"
        turn = chat_service.ask(ChatRequest(form.message, session, form.document, form.compare))
    except PromptShieldError as error:
        return render(request, "chat_turn.html", {"error": str(error)})
    return render(request, "chat_turn.html", _chat_context(form.message, turn))


@router.get("/examples", response_class=HTMLResponse)
def examples_page(request: Request, container: ContainerDependency) -> Response:
    groups = [(label, examples_of(container, kind)) for label, kind in EXAMPLE_GROUPS]
    total = sum(len(cases) for _, cases in groups)
    return render(
        request, "examples.html", {"active": "examples", "groups": groups, "total": total}
    )


@router.post("/examples/run", response_class=HTMLResponse)
def run_examples(request: Request, container: ContainerDependency) -> Response:
    started = time.perf_counter()
    outcomes = [container.example_runner.run(case) for case in container.example_catalog.cases()]
    context = {
        "outcomes": outcomes,
        "passed": sum(outcome.passed for outcome in outcomes),
        "seconds": time.perf_counter() - started,
    }
    return render(request, "examples_results.html", context)


@router.get("/redteam", response_class=HTMLResponse)
def red_team_page(request: Request, container: ContainerDependency) -> Response:
    context = {"active": "redteam", "strategies": container.red_team_strategies}
    return render(request, "redteam.html", context)


@router.post("/redteam", response_class=HTMLResponse)
def run_red_team(
    request: Request, container: ContainerDependency, form: Annotated[RedTeamForm, Form()]
) -> Response:
    try:
        report = container.red_team.run(form.variants)
        saved = container.red_team.save_bypasses(report) if form.save_bypasses else None
    except PromptShieldError as error:
        return render(request, "redteam_result.html", {"error": str(error)})
    return render(request, "redteam_result.html", {"report": report, "saved": saved})


def _chat_context(message: str, turn: ChatTurn) -> dict[str, Any]:
    document = turn.document_scan
    stages = [
        _stage("Input guard", turn.input_scan, ""),
        *(
            [_stage("Document guard", document, "" if turn.document_used else "(left out)")]
            if document is not None
            else []
        ),
        _model_stage(turn.model_reply),
        _stage("Output guard", turn.output_scan, ""),
    ]
    return {
        "message": message,
        "stages": stages,
        "reply": turn.reply,
        "blocked": turn.blocked_at is not None,
        "model_reply": turn.model_reply,
        "unprotected_reply": turn.unprotected_reply,
    }


def _stage(name: str, scan: ScanResult | None, note: str) -> dict[str, Any]:
    view = scan_view(scan)
    verdict = view.verdict if view else None
    return {
        "name": name,
        "verdict": verdict,
        "css": verdict or "skipped",
        "note": note,
        "scan": view,
    }


def _model_stage(model_reply: str | None) -> dict[str, Any]:
    answered = model_reply is not None
    return {
        "name": "LLM",
        "verdict": None,
        "css": "ai" if answered else "skipped",
        "note": "answered" if answered else "",
        "scan": None,
    }
