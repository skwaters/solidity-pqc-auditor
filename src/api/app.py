"""FastAPI application: health check + audit endpoint over ``run_path_audit``."""

from __future__ import annotations

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware

from api.schemas import AuditRequest
from llm.classifier import ClassificationError, LLMCompletionClient
from pipeline.audit import PipelineError, run_path_audit, run_source_audit
from scanner.citation_guardrails import CitationGuardrailError
from schemas.audit_schema import AuditReport

API_VERSION = "0.2.0"


def create_app(*, llm_client: LLMCompletionClient | None = None) -> FastAPI:
    """Build the API app. Optional ``llm_client`` is used for ``mode=full`` (tests)."""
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
        allow_origin_regex=r"https?://(localhost|127\.0\.0\.1)(:\d+)?",
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Content-Type"],
    )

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
