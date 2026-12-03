"""GeckoShield FastAPI Application: Radar, Token Forensic Audit, Hallucination Gate,
MCP Bridge, Benchmarks, and Risk-Gated Solana Actions/Blinks v2 Endpoints.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Optional

import uvicorn
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, Response
from pydantic import BaseModel, Field

from .citation_verifier import EvidenceRecord, verify_memo_grounding
from .coingecko_client import CoinGeckoClient, default_attribution
from .forensic_agent import AuditDossier, GeckoShieldAgent
from .mcp_server import GeckoShieldMCPServer
from .solana_actions import (
    ActionBlockedError,
    build_actions_json,
    build_attestation_action_get,
    build_attestation_action_post,
    decode_solana_pubkey,
    solana_actions_headers,
)
from .solana_inspector import SolanaInspector


class VerifyMemoRequest(BaseModel):
    mint: str
    memo_text: str
    evidence_ledger: Optional[list[EvidenceRecord]] = None


class McpCallRequest(BaseModel):
    tool: str
    arguments: dict[str, Any] = Field(default_factory=dict)


class ActionPostRequest(BaseModel):
    account: str


def create_app(
    data_dir: Optional[Path] = None,
    evidence_dir: Optional[Path] = None,
    web_dir: Optional[Path] = None,
    agent: Optional[GeckoShieldAgent] = None,
) -> FastAPI:
    """Create configured GeckoShield FastAPI instance (cleanly injectable for pytest)."""
    repo_root = Path(__file__).resolve().parents[2]
    resolved_data_dir = Path(data_dir) if data_dir is not None else repo_root / "data"
    resolved_evidence_dir = Path(evidence_dir) if evidence_dir is not None else repo_root / "docs" / "evidence"
    resolved_web_dir = Path(web_dir) if web_dir is not None else repo_root / "web"

    snapshot_path = resolved_data_dir / "live_longtail_snapshot.json"
    if agent is None:
        cg = CoinGeckoClient(snapshot_path=snapshot_path)
        sol = SolanaInspector(snapshot_path=snapshot_path)
        agent = GeckoShieldAgent(coingecko_client=cg, solana_inspector=sol)

    dossier_cache: dict[str, AuditDossier] = {}
    mcp_server = GeckoShieldMCPServer(agent=agent, dossier_cache=dossier_cache)
    radar_state: dict[str, Any] = {"cache": None}

    app = FastAPI(
        title="GeckoShield API",
        version="0.1.0",
        description=(
            "Zero-Hallucination Solana Long-Tail Token Security Due-Diligence Agent, "
            "Cryptographic Citation Verifier, MCP Bridge, and Risk-Gated Solana Actions/Blinks v2."
        ),
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=False,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["*"],
        expose_headers=["X-Action-Version", "X-Blockchain-Ids"],
    )

    def _get_or_load_radar(refresh: bool = False) -> dict[str, Any]:
        if refresh or radar_state["cache"] is None:
            prefer_snapshot = (not refresh) and snapshot_path.exists()
            radar = agent.scan_long_tail_radar(
                trending_limit=15,
                new_limit=15,
                prefer_snapshot=prefer_snapshot,
            )
            radar_state["cache"] = radar
            for item in radar.get("pools", []):
                d = AuditDossier.model_validate(item)
                dossier_cache[d.mint] = d
        return radar_state["cache"]

    def _get_or_audit(
        mint: str,
        refresh: bool = False,
        include_ohlcv: bool = True,
        include_holders: bool = True,
    ) -> AuditDossier:
        if not refresh and mint in dossier_cache:
            cached = dossier_cache[mint]
            if (not include_ohlcv or cached.ohlcv) and (not include_holders or cached.solana.holder_concentration.status != "skipped"):
                return cached
        prefer_snapshot = (not refresh) and snapshot_path.exists()
        # Reuse cached market record if present to avoid redundant GeckoTerminal calls
        market_override = dossier_cache[mint].market if (not refresh and mint in dossier_cache) else None
        dossier = agent.audit_token(
            mint=mint,
            include_ohlcv=include_ohlcv,
            include_holders=include_holders,
            prefer_snapshot=prefer_snapshot,
            market_override=market_override,
        )
        dossier_cache[mint] = dossier
        return dossier

    def _validate_mint_or_400(mint: str) -> str:
        clean = mint.strip()
        try:
            decode_solana_pubkey(clean)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=f"Invalid Solana mint address: {exc}") from exc
        return clean

    @app.options("/actions.json")
    def options_actions_json() -> Response:
        return Response(status_code=204, headers=solana_actions_headers())

    @app.get("/actions.json")
    def get_actions_json() -> JSONResponse:
        return JSONResponse(content=build_actions_json(), headers=solana_actions_headers())

    @app.get("/api/health")
    def get_health() -> dict[str, Any]:
        bench_path = resolved_evidence_dir / "longtail-audit-benchmark.json"
        snap_count = 0
        if snapshot_path.exists():
            try:
                snap = json.loads(snapshot_path.read_text(encoding="utf-8"))
                snap_count = len((snap.get("solana_mints") or {}).keys())
            except (OSError, json.JSONDecodeError):
                snap_count = 0
        return {
            "status": "ok",
            "service": "geckoshield",
            "version": "0.1.0",
            "api_tier": agent.cg.api_tier,
            "solana_rpc_url": agent.sol.rpc_url,
            "snapshot_available": snapshot_path.exists(),
            "snapshot_mint_count": snap_count,
            "benchmark_available": bench_path.exists(),
            "cached_dossiers": len(dossier_cache),
            "attribution": default_attribution(),
        }

    @app.get("/api/radar")
    def get_radar(
        refresh: bool = Query(default=False),
        category: str = Query(default="all"),
        limit: int = Query(default=30, ge=1, le=50),
    ) -> dict[str, Any]:
        radar = _get_or_load_radar(refresh=refresh)
        pools = list(radar.get("pools", []))
        if category in ("trending", "new"):
            pools = [p for p in pools if p.get("category") == category]
        return {
            "sol_market": radar.get("sol_market"),
            "sol_market_source_url": radar.get("sol_market_source_url"),
            "captured_at_utc": radar.get("captured_at_utc"),
            "api_tier": radar.get("api_tier"),
            "data_source": radar.get("data_source"),
            "summary": radar.get("summary"),
            "pools": pools[:limit],
            "attribution": radar.get("attribution", default_attribution()),
        }

    @app.get("/api/audit/{mint}")
    def get_audit(
        mint: str,
        refresh: bool = Query(default=False),
        include_ohlcv: bool = Query(default=True),
        include_holders: bool = Query(default=True),
    ) -> dict[str, Any]:
        clean_mint = _validate_mint_or_400(mint)
        dossier = _get_or_audit(
            mint=clean_mint,
            refresh=refresh,
            include_ohlcv=include_ohlcv,
            include_holders=include_holders,
        )
        return dossier.model_dump()

    @app.post("/api/verify-memo")
    def post_verify_memo(req: VerifyMemoRequest) -> dict[str, Any]:
        if req.evidence_ledger is not None:
            ledger = req.evidence_ledger
            symbol = req.mint[:6]
        else:
            dossier = _get_or_audit(
                mint=req.mint.strip(),
                refresh=False,
                include_ohlcv=False,
                include_holders=False,
            )
            ledger = dossier.evidence_ledger
            symbol = dossier.symbol

        result = verify_memo_grounding(memo_text=req.memo_text, evidence_ledger=ledger)
        return {
            "mint": req.mint.strip(),
            "symbol": symbol,
            "verification": result.model_dump(),
            # Flatten top-level convenience fields for direct UI consumption
            "grounded_ok": result.grounded_ok,
            "total_claims": result.total_claims,
            "verified_claims": result.verified_claims,
            "ungrounded_claims": result.ungrounded_claims,
            "grounding_rate_pct": result.grounding_rate_pct,
            "failure_breakdown": result.failure_breakdown,
            "findings": [f.model_dump() for f in result.findings],
        }

    @app.get("/api/benchmark")
    def get_benchmark() -> dict[str, Any]:
        bench_path = resolved_evidence_dir / "longtail-audit-benchmark.json"
        if not bench_path.exists():
            raise HTTPException(
                status_code=404,
                detail="Benchmark report not found. Run benchmarks/run_longtail_audit_benchmark.py first.",
            )
        data = json.loads(bench_path.read_text(encoding="utf-8"))
        charts = []
        for fname in ("longtail_risk_landscape.png", "grounding_and_security_scorecard.png"):
            if (resolved_evidence_dir / fname).exists():
                charts.append({"filename": fname, "url": f"/api/evidence/{fname}"})
        data["charts"] = charts
        data["attribution"] = default_attribution()
        return data

    @app.get("/api/mcp/tools")
    def get_mcp_tools() -> dict[str, Any]:
        return {
            "server": "geckoshield-mcp",
            "protocol_version": "2024-11-05",
            "tools": mcp_server.list_tools(),
        }

    @app.post("/api/mcp/call")
    def post_mcp_call(req: McpCallRequest) -> dict[str, Any]:
        try:
            result = mcp_server.call_tool(req.tool, req.arguments)
            return {"ok": True, "tool": req.tool, "result": result}
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except Exception as exc:  # noqa: BLE001
            raise HTTPException(status_code=500, detail=str(exc)) from exc

    @app.options("/api/actions/attest/{mint}")
    def options_action_attest(mint: str) -> Response:  # noqa: ARG001
        return Response(status_code=204, headers=solana_actions_headers())

    @app.get("/api/actions/attest/{mint}")
    def get_action_attest(mint: str, request: Request) -> JSONResponse:
        clean_mint = _validate_mint_or_400(mint)
        dossier = _get_or_audit(mint=clean_mint, refresh=False, include_ohlcv=False, include_holders=False)
        base_url = str(request.base_url).rstrip("/")
        payload = build_attestation_action_get(dossier=dossier, base_url=base_url)
        return JSONResponse(content=payload, headers=solana_actions_headers())

    @app.post("/api/actions/attest/{mint}")
    def post_action_attest(mint: str, body: ActionPostRequest) -> JSONResponse:
        clean_mint = _validate_mint_or_400(mint)
        dossier = _get_or_audit(mint=clean_mint, refresh=False, include_ohlcv=False, include_holders=False)
        try:
            result = build_attestation_action_post(
                dossier=dossier,
                account=body.account,
                inspector=agent.sol,
                simulate=True,
            )
            return JSONResponse(content=result, headers=solana_actions_headers())
        except ActionBlockedError as exc:
            return JSONResponse(
                status_code=exc.status_code,
                content={
                    "error": {"message": exc.message},
                    "detail": exc.message,
                    "risk_tier": exc.risk_tier,
                    "red_flags": exc.red_flags,
                    "attestation_sha256": exc.attestation_sha256,
                },
                headers=solana_actions_headers(),
            )

    @app.get("/api/evidence/{filename}")
    def get_evidence_file(filename: str) -> FileResponse:
        safe_name = Path(filename).name
        if safe_name != filename or ".." in filename:
            raise HTTPException(status_code=400, detail="Invalid filename.")
        base_resolved = resolved_evidence_dir.resolve()
        target = (resolved_evidence_dir / safe_name).resolve()
        if target.parent != base_resolved:
            raise HTTPException(status_code=400, detail="Invalid evidence path.")
        if not target.exists() or not target.is_file():
            raise HTTPException(status_code=404, detail=f"Evidence artifact not found: {safe_name}")
        return FileResponse(target)

    # Static Web UI serving without shadowing /api/* or /actions.json
    @app.get("/", include_in_schema=False)
    def serve_index() -> Response:
        index_file = resolved_web_dir / "index.html"
        if index_file.exists():
            return FileResponse(index_file)
        return JSONResponse(
            {
                "service": "GeckoShield API",
                "docs": "/docs",
                "health": "/api/health",
                "radar": "/api/radar",
                "actions": "/actions.json",
                "attribution": default_attribution(),
            }
        )

    @app.get("/styles.css", include_in_schema=False)
    def serve_styles() -> FileResponse:
        css_file = resolved_web_dir / "styles.css"
        if not css_file.exists():
            raise HTTPException(status_code=404, detail="styles.css not found")
        return FileResponse(css_file, media_type="text/css")

    @app.get("/app.js", include_in_schema=False)
    def serve_app_js() -> FileResponse:
        js_file = resolved_web_dir / "app.js"
        if not js_file.exists():
            raise HTTPException(status_code=404, detail="app.js not found")
        return FileResponse(js_file, media_type="application/javascript")

    return app


app = create_app()


def main() -> None:
    host = os.getenv("GECKOSHIELD_HOST", "127.0.0.1")
    port = int(os.getenv("GECKOSHIELD_PORT", "8000"))
    uvicorn.run("geckoshield.api:app", host=host, port=port, reload=False)


if __name__ == "__main__":
    main()
