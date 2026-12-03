"""GeckoShield MCP Server (JSON-RPC 2.0 over stdio + importable in-process handler).

Exposes 5 security tools for Claude Code, Cursor, Windsurf, and autonomous Solana agents:
1. scan_solana_long_tail_pools
2. audit_solana_token
3. verify_memo_grounding
4. detect_wash_volume_anomalies
5. build_audit_attestation_blink
"""

from __future__ import annotations

import json
import sys
from typing import Any, Optional

from .citation_verifier import EvidenceRecord, verify_memo_grounding
from .forensic_agent import AuditDossier, GeckoShieldAgent
from .solana_actions import (
    ActionBlockedError,
    build_attestation_action_get,
    build_attestation_action_post,
)

MCP_PROTOCOL_VERSION = "2024-11-05"
SERVER_INFO = {"name": "geckoshield-mcp", "version": "0.1.0"}


TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "scan_solana_long_tail_pools",
        "description": (
            "Scan live Solana trending and newly launched long-tail DEX pools from CoinGecko/GeckoTerminal, "
            "batch-inspect their SPL/Token-2022 mints on Solana Mainnet RPC, and rank them by 6-dimension risk "
            "and wash-volume anomalies."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {
                    "type": "integer",
                    "description": "Maximum number of pools to return (1-30).",
                    "default": 15,
                    "minimum": 1,
                    "maximum": 30,
                },
                "category": {
                    "type": "string",
                    "enum": ["all", "trending", "new"],
                    "description": "Filter by pool category.",
                    "default": "all",
                },
                "refresh": {
                    "type": "boolean",
                    "description": "Force a live refresh instead of using cached/snapshot data.",
                    "default": False,
                },
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "audit_solana_token",
        "description": (
            "Run a deep zero-hallucination forensic audit on any Solana SPL or Token-2022 mint: inspects "
            "mintAuthority, freezeAuthority, dangerous Token-2022 extensions (permanentDelegate, transferHook, "
            "transferFeeConfig, defaultAccountState, nonTransferable), CoinGecko/GeckoTerminal DEX telemetry, "
            "6-dimension risk scores, SHA-256 EvidenceRecord ledger, and a citation-verified Security Memo."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "mint": {
                    "type": "string",
                    "description": "Solana Base58 token mint address.",
                },
                "include_ohlcv": {
                    "type": "boolean",
                    "description": "Include recent hourly OHLCV candles when available.",
                    "default": True,
                },
                "include_holders": {
                    "type": "boolean",
                    "description": "Attempt rate-paced Solana RPC getTokenLargestAccounts holder concentration check.",
                    "default": True,
                },
                "refresh": {
                    "type": "boolean",
                    "description": "Force live upstream queries.",
                    "default": False,
                },
            },
            "required": ["mint"],
            "additionalProperties": False,
        },
    },
    {
        "name": "verify_memo_grounding",
        "description": (
            "Run GeckoShield's Hallucination Audit Gate on a draft security memo against the token's immutable "
            "EvidenceRecord ledger. Flags fabricated numeric values, missing citations, unknown citation IDs, "
            "and contradicted on-chain authority/extension claims."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "mint": {
                    "type": "string",
                    "description": "Solana Base58 token mint address whose evidence ledger is checked.",
                },
                "memo_text": {
                    "type": "string",
                    "description": "Candidate due-diligence memo text to verify.",
                },
            },
            "required": ["mint", "memo_text"],
            "additionalProperties": False,
        },
    },
    {
        "name": "detect_wash_volume_anomalies",
        "description": (
            "Rank Solana long-tail pools exhibiting abnormal 24h volume-to-liquidity turnover ratios, "
            "repeated bot tx-per-trader bursts, or asymmetric buy/sell honeypot imbalances."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "min_turnover_ratio": {
                    "type": "number",
                    "description": "Minimum 24h volume/liquidity ratio threshold.",
                    "default": 5.0,
                    "minimum": 0.0,
                },
                "limit": {
                    "type": "integer",
                    "description": "Maximum number of anomalous pools to return.",
                    "default": 15,
                    "minimum": 1,
                    "maximum": 30,
                },
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "build_audit_attestation_blink",
        "description": (
            "Generate Solana Actions/Blinks v2 metadata for a token audit attestation and, when a Base58 "
            "signer account is supplied and the token is not CRITICAL_RUG_ALERT, construct an unsigned Base64 "
            "Solana Legacy Transaction invoking the SPL Memo Program with the GeckoShield SHA-256 digest."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "mint": {
                    "type": "string",
                    "description": "Solana Base58 token mint address.",
                },
                "account": {
                    "type": "string",
                    "description": "Optional Base58 Solana wallet public key to build the unsigned Memo transaction.",
                },
                "base_url": {
                    "type": "string",
                    "description": "Optional base URL for Blink action href/icon links.",
                    "default": "http://127.0.0.1:8000",
                },
            },
            "required": ["mint"],
            "additionalProperties": False,
        },
    },
]


class GeckoShieldMCPServer:
    """In-process and stdio JSON-RPC 2.0 MCP server for GeckoShield."""

    def __init__(
        self,
        agent: Optional[GeckoShieldAgent] = None,
        dossier_cache: Optional[dict[str, AuditDossier]] = None,
    ) -> None:
        self.agent = agent or GeckoShieldAgent()
        self.dossier_cache: dict[str, AuditDossier] = dossier_cache if dossier_cache is not None else {}
        self._radar_cache: Optional[dict[str, Any]] = None

    def list_tools(self) -> list[dict[str, Any]]:
        return TOOL_DEFINITIONS

    def _get_or_fetch_radar(self, refresh: bool = False) -> dict[str, Any]:
        if refresh or self._radar_cache is None:
            prefer_snapshot = not refresh and self.agent.cg.snapshot_path.exists()
            radar = self.agent.scan_long_tail_radar(
                trending_limit=15,
                new_limit=15,
                prefer_snapshot=prefer_snapshot,
            )
            self._radar_cache = radar
            for item in radar.get("pools", []):
                dossier = AuditDossier.model_validate(item)
                self.dossier_cache[dossier.mint] = dossier
        return self._radar_cache

    def _get_or_audit_token(
        self,
        mint: str,
        include_ohlcv: bool = True,
        include_holders: bool = True,
        refresh: bool = False,
    ) -> AuditDossier:
        if not refresh and mint in self.dossier_cache:
            return self.dossier_cache[mint]
        prefer_snapshot = not refresh and self.agent.cg.snapshot_path.exists()
        dossier = self.agent.audit_token(
            mint=mint,
            include_ohlcv=include_ohlcv,
            include_holders=include_holders,
            prefer_snapshot=prefer_snapshot,
        )
        self.dossier_cache[mint] = dossier
        return dossier

    def call_tool(self, tool_name: str, arguments: Optional[dict[str, Any]] = None) -> dict[str, Any]:
        args = arguments or {}

        if tool_name == "scan_solana_long_tail_pools":
            limit = int(args.get("limit", 15))
            category = str(args.get("category", "all"))
            refresh = bool(args.get("refresh", False))
            radar = self._get_or_fetch_radar(refresh=refresh)
            pools = list(radar.get("pools", []))
            if category in ("trending", "new"):
                pools = [p for p in pools if p.get("category") == category]
            pools = pools[: max(1, min(limit, 30))]
            return {
                "tool": tool_name,
                "data_source": radar.get("data_source"),
                "api_tier": radar.get("api_tier"),
                "sol_market": radar.get("sol_market"),
                "summary": radar.get("summary"),
                "returned_count": len(pools),
                "pools": [
                    {
                        "mint": p["mint"],
                        "symbol": p["symbol"],
                        "pool_name": p["pool_name"],
                        "dex_name": p["dex_name"],
                        "category": p["category"],
                        "risk_tier": p["risk_tier"],
                        "safety_score": p["safety_score"],
                        "overall_risk_score": p["overall_risk_score"],
                        "token_program": p["solana"]["token_program"],
                        "dangerous_extensions": p["solana"]["dangerous_extensions"],
                        "transfer_fee_bps": p["solana"]["transfer_fee_bps"],
                        "reserve_in_usd": p["market"]["reserve_in_usd"] if p.get("market") else 0.0,
                        "volume_24h_usd": p["market"]["volume_24h_usd"] if p.get("market") else 0.0,
                        "turnover_ratio_24h": p["market"]["turnover_ratio_24h"] if p.get("market") else 0.0,
                        "red_flags": p["red_flags"],
                    }
                    for p in pools
                ],
                "attribution": radar.get("attribution"),
            }

        if tool_name == "audit_solana_token":
            mint = str(args.get("mint", "")).strip()
            if not mint:
                raise ValueError("Missing required argument: 'mint'.")
            dossier = self._get_or_audit_token(
                mint=mint,
                include_ohlcv=bool(args.get("include_ohlcv", True)),
                include_holders=bool(args.get("include_holders", True)),
                refresh=bool(args.get("refresh", False)),
            )
            return dossier.model_dump()

        if tool_name == "verify_memo_grounding":
            mint = str(args.get("mint", "")).strip()
            memo_text = str(args.get("memo_text", ""))
            if not mint or not memo_text:
                raise ValueError("Both 'mint' and 'memo_text' are required.")
            dossier = self._get_or_audit_token(mint=mint, include_ohlcv=False, include_holders=False, refresh=False)
            ledger = [EvidenceRecord.model_validate(r) for r in dossier.evidence_ledger]
            verification = verify_memo_grounding(memo_text=memo_text, evidence_ledger=ledger)
            return {
                "mint": mint,
                "symbol": dossier.symbol,
                "verification": verification.model_dump(),
            }

        if tool_name == "detect_wash_volume_anomalies":
            min_turnover = float(args.get("min_turnover_ratio", 5.0))
            limit = int(args.get("limit", 15))
            radar = self._get_or_fetch_radar(refresh=False)
            anomalies = []
            for p in radar.get("pools", []):
                m = p.get("market")
                if not m:
                    continue
                if m.get("turnover_ratio_24h", 0.0) >= min_turnover or m.get("tx_per_unique_trader_24h", 0.0) >= 5.0:
                    anomalies.append(
                        {
                            "mint": p["mint"],
                            "symbol": p["symbol"],
                            "pool_name": p["pool_name"],
                            "dex_name": p["dex_name"],
                            "reserve_in_usd": m["reserve_in_usd"],
                            "volume_24h_usd": m["volume_24h_usd"],
                            "turnover_ratio_24h": m["turnover_ratio_24h"],
                            "tx_total_24h": m["tx_total_24h"],
                            "unique_traders_24h": m["unique_traders_24h"],
                            "tx_per_unique_trader_24h": m["tx_per_unique_trader_24h"],
                            "buy_sell_ratio_24h": m["buy_sell_ratio_24h"],
                            "wash_volume_risk": p["risk_dimensions"]["wash_volume_risk"],
                            "risk_tier": p["risk_tier"],
                            "safety_score": p["safety_score"],
                        }
                    )
            anomalies.sort(key=lambda row: (row["turnover_ratio_24h"], row["tx_per_unique_trader_24h"]), reverse=True)
            return {
                "tool": tool_name,
                "min_turnover_ratio": min_turnover,
                "anomaly_count": len(anomalies),
                "anomalies": anomalies[: max(1, min(limit, 30))],
                "data_source": radar.get("data_source"),
                "attribution": radar.get("attribution"),
            }

        if tool_name == "build_audit_attestation_blink":
            mint = str(args.get("mint", "")).strip()
            if not mint:
                raise ValueError("Missing required argument: 'mint'.")
            account = args.get("account")
            base_url = str(args.get("base_url", "http://127.0.0.1:8000"))
            dossier = self._get_or_audit_token(mint=mint, include_ohlcv=False, include_holders=False, refresh=False)
            action_get = build_attestation_action_get(dossier=dossier, base_url=base_url)
            out: dict[str, Any] = {
                "mint": mint,
                "action_metadata": action_get,
                "transaction_result": None,
                "blocked": False,
            }
            if account:
                try:
                    out["transaction_result"] = build_attestation_action_post(
                        dossier=dossier,
                        account=str(account),
                        inspector=self.agent.sol,
                        simulate=False,
                    )
                except ActionBlockedError as exc:
                    out["blocked"] = True
                    out["block_reason"] = exc.message
                    out["red_flags"] = exc.red_flags
            return out

        raise ValueError(f"Unknown MCP tool: {tool_name}")

    def handle_jsonrpc(self, request: dict[str, Any]) -> Optional[dict[str, Any]]:
        """Process one JSON-RPC 2.0 MCP message and return response dict (or None for notifications)."""
        req_id = request.get("id")
        method = request.get("method", "")
        params = request.get("params") or {}

        if method == "notifications/initialized":
            return None

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "serverInfo": SERVER_INFO,
                    "capabilities": {"tools": {"listChanged": False}},
                },
            }

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"tools": self.list_tools()},
            }

        if method == "tools/call":
            tool_name = params.get("name", "")
            tool_args = params.get("arguments") or {}
            try:
                result_obj = self.call_tool(tool_name, tool_args)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps(result_obj, ensure_ascii=False, indent=2),
                            }
                        ],
                        "structuredContent": result_obj,
                        "isError": False,
                    },
                }
            except Exception as exc:  # noqa: BLE001
                err_obj = {"error": str(exc), "tool": tool_name}
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(err_obj, ensure_ascii=False)}],
                        "structuredContent": err_obj,
                        "isError": True,
                    },
                }

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }

    def run_stdio(self) -> None:
        """Run line-delimited JSON-RPC 2.0 MCP server loop on stdin/stdout."""
        for raw_line in sys.stdin:
            line = raw_line.lstrip("\ufeff").strip()
            if not line:
                continue
            try:
                req = json.loads(line)
            except json.JSONDecodeError as exc:
                resp = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": f"Parse error: {exc}"},
                }
                sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
                sys.stdout.flush()
                continue

            resp = self.handle_jsonrpc(req)
            if resp is not None:
                sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
                sys.stdout.flush()


def main() -> None:
    server = GeckoShieldMCPServer()
    server.run_stdio()


if __name__ == "__main__":
    main()
