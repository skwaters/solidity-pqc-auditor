"""FastAPI application: health check + audit endpoint over ``run_path_audit``."""

from __future__ import annotations

from collections.abc import Sequence

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from api.guards import (
    LOCAL_HOSTS,
    LOCAL_ORIGIN_PATTERN,
    MAX_REQUEST_BYTES,
    RequestGuardMiddleware,
)
from api.schemas import AuditRequest
from llm.classifier import ClassificationError, LLMCompletionClient
from pipeline.audit import PipelineError, run_path_audit, run_source_audit
from scanner.citation_guardrails import CitationGuardrailError
from schemas.audit_schema import AuditReport

API_VERSION = "0.3.0"

# A request with more validation errors than this is told about the first ones only.
MAX_REPORTED_VALIDATION_ERRORS = 20


def validation_error_detail(exc: RequestValidationError) -> list[dict[str, object]]:
    """Where and why a request failed validation, without the rejected input.

    The input may be very large, and it may hold values that cannot be written
    as JSON at all.
    """
    detail: list[dict[str, object]] = []
    for error in exc.errors()[:MAX_REPORTED_VALIDATION_ERRORS]:
        location = [part if isinstance(part, int) else str(part) for part in error.get("loc", ())]
        detail.append(
            {
                "loc": location,
                "msg": str(error.get("msg", "")),
                "type": str(error.get("type", "")),
            }
        )
    return detail


def create_app(
    *,
    llm_client: LLMCompletionClient | None = None,
    allowed_hosts: Sequence[str] = LOCAL_HOSTS,
    max_request_bytes: int = MAX_REQUEST_BYTES,
) -> FastAPI:
    """Build the API app.

    Args:
        llm_client: Used for ``mode=full``. Tests pass a scripted one.
        allowed_hosts: ``Host`` names, without a port, that requests may use.
            The default allows only names that reach this machine.
        max_request_bytes: Largest request body read.
    """
    app = FastAPI(
        title="Solidity PQC Auditor API",
        version=API_VERSION,
        description=(
            "Thin HTTP wrapper around the shared audit pipeline "
            "(scan → optional LLM classify → citation guardrails)."
        ),
    )
    app.state.llm_client = llm_client
    app.add_middleware(
        CORSMiddleware,
        allow_origin_regex=LOCAL_ORIGIN_PATTERN,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Content-Type"],
    )
    # Added last, so it runs first: nothing else sees a request it refuses.
    app.add_middleware(
        RequestGuardMiddleware,
        allowed_hosts=allowed_hosts,
        max_request_bytes=max_request_bytes,
    )

    @app.exception_handler(RequestValidationError)
    async def validation_error(_request: Request, exc: RequestValidationError) -> JSONResponse:
        """Report what was wrong with a request, without echoing it."""
        return JSONResponse(status_code=422, content={"detail": validation_error_detail(exc)})

    @app.get("/health")
    def health() -> dict[str, str]:
        """Liveness probe for orchestrators and local smoke checks."""
        return {"status": "ok"}

    @app.post("/audit", response_model=AuditReport)
    def audit(body: AuditRequest, request: Request) -> AuditReport:
        """Run an audit for a local path or inline Solidity source."""
        client: LLMCompletionClient | None = getattr(request.app.state, "llm_client", None)
        try:
            if body.path is not None and body.path.strip():
                return run_path_audit(
                    body.path.strip(),
                    mode=body.mode,
                    client=client,
                    window_size=body.window_size,
                )
            assert body.source is not None  # validated by AuditRequest
            return run_source_audit(
                body.source,
                file_name=body.file_name,
                mode=body.mode,
                client=client,
                window_size=body.window_size,
            )
        except PipelineError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except ClassificationError as exc:
            raise HTTPException(status_code=502, detail=f"classification failed: {exc}") from exc
        except CitationGuardrailError as exc:
            raise HTTPException(
                status_code=502,
                detail=f"citation guardrails failed: {exc}",
            ) from exc
        except OSError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    return app


# Default ASGI app for ``uvicorn api.app:app``.
app = create_app()
