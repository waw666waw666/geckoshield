"""Offline Deterministic Test Suite for GeckoShield.

Covers:
1. 3-Tier CoinGecko / GeckoTerminal adapter routing & HTTP 429 snapshot fallback
2. Solana SPL Token & Token-2022 dangerous extension parser (permanentDelegate, transferHook,
   transferFeeConfig >500/>1000 bps & mutable authority, defaultAccountState=frozen, nonTransferable)
3. Batched getMultipleAccounts inspection & honest HTTP 429 handling on getTokenLargestAccounts
4. Deterministic 6-dimension risk scoring, critical overrides, and wash-volume anomaly detection
5. Zero-Hallucination Citation Verification Gate (clean pass + fabricated value + missing citation
   + unknown citation ID + contradicted authority/extension fact)
6. Solana Actions & Blinks v2 (/actions.json, GET metadata, POST unsigned SPL Memo Legacy TX wire format,
   and CRITICAL_RUG_ALERT HTTP 400 refusal)
7. MCP JSON-RPC 2.0 Server (initialize, tools/list, tools/call across all 5 tools)
8. Full FastAPI end-to-end route suite (health, radar, audit, verify-memo, mcp/tools, mcp/call, actions, evidence)
"""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from geckoshield.api import create_app
from geckoshield.citation_verifier import verify_memo_grounding
from geckoshield.coingecko_client import (
    COINGECKO_PRO_MARKET_URL,
    COINGECKO_PRO_ONCHAIN_URL,
    COINGECKO_PUBLIC_MARKET_URL,
    GECKOTERMINAL_ONCHAIN_URL,
    CoinGeckoClient,
    PoolMarketRecord,
    canonical_sha256,
    parse_gecko_pools_payload,
)
from geckoshield.forensic_agent import GeckoShieldAgent
from geckoshield.mcp_server import GeckoShieldMCPServer
from geckoshield.solana_actions import (
    ActionBlockedError,
    build_actions_json,
    build_attestation_action_get,
    build_attestation_action_post,
    build_memo_transaction_base64,
    decode_solana_pubkey,
)
from geckoshield.solana_inspector import (
    MEMO_PROGRAM_ID,
    SPL_TOKEN_PROGRAM_ID,
    TOKEN_2022_PROGRAM_ID,
    SolanaInspector,
    parse_solana_mint_account,
)

MINT_SAFE = "F48FcVZSX7yj17mN8ig4GQKY6gM4QK3gzRgxTrTegam4"
MINT_T22_FEE = "DEW9dSN6QpWyNthphCpMmAbZP1Q4cEKR9xQXAri98WDP"
MINT_CRIT_RUG = "As3rxG4S3zAfWiKfxdJmZNP2YERkif94yio9MZ7Jpump"
TEST_WALLET = "9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM"
TEST_BLOCKHASH = "9JnhxXcuZ9CUVGXSYhZ4NepHqs9yfQ6Ly5PdaTmKtjD8"


def _sample_market_record(
    mint: str = MINT_SAFE,
    symbol: str = "SAFE",
    reserve: float = 650_000.0,
    volume: float = 420_000.0,
    price: float = 0.0425,
    change_24h: float = 8.4,
    tx_buys: int = 410,
    tx_sells: int = 390,
    unique_traders: int = 480,
    age_hours: float = 360.0,
) -> PoolMarketRecord:
    turnover = round(volume / reserve, 3) if reserve > 0 else 0.0
    tx_total = tx_buys + tx_sells
    tx_per_trader = round(tx_total / unique_traders, 3) if unique_traders > 0 else 0.0
    return PoolMarketRecord(
        pool_address="PoolAddr111111111111111111111111111111111111",
        pool_name=f"{symbol} / SOL",
        base_token_mint=mint,
        base_token_symbol=symbol,
        base_token_name=f"{symbol} Token",
        dex_id="raydium",
        dex_name="Raydium",
        category="trending",
        price_usd=price,
        fdv_usd=reserve * 3.5,
        reserve_in_usd=reserve,
        volume_24h_usd=volume,
        volume_1h_usd=volume / 24.0,
        price_change_24h_pct=change_24h,
        price_change_1h_pct=1.1,
        tx_buys_24h=tx_buys,
        tx_sells_24h=tx_sells,
        tx_buyers_24h=260,
        tx_sellers_24h=250,
        unique_traders_24h=unique_traders,
        tx_total_24h=tx_total,
        pool_age_hours=age_hours,
        turnover_ratio_24h=turnover,
        buy_sell_ratio_24h=round(tx_buys / max(tx_sells, 1), 3),
        tx_per_unique_trader_24h=tx_per_trader,
        fdv_to_liquidity_ratio=3.5,
        source_url="https://api.geckoterminal.com/api/v2/networks/solana/trending_pools",
        fetched_at_utc="2026-12-03T11:30:00Z",
        payload_sha256=canonical_sha256({"mint": mint, "symbol": symbol}),
        data_source="recorded_mainnet_snapshot",
        api_tier="public_zero_key",
    )


def _write_test_snapshot(path: Path) -> None:
    safe_pool = _sample_market_record(mint=MINT_SAFE, symbol="SAFE", reserve=750_000.0, volume=380_000.0)
    wash_pool = _sample_market_record(
        mint=MINT_T22_FEE,
        symbol="WASHFEE",
        reserve=32_000.0,
        volume=3_450_000.0,
        price=0.000187,
        change_24h=-78.5,
        tx_buys=24_000,
        tx_sells=21_000,
        unique_traders=3_200,
        age_hours=6.5,
    )
    rug_pool = _sample_market_record(
        mint=MINT_CRIT_RUG,
        symbol="RUGT22",
        reserve=28_000.0,
        volume=950_000.0,
        price=0.00125,
        change_24h=-45.0,
        tx_buys=1_400,
        tx_sells=120,
        unique_traders=310,
        age_hours=2.0,
    )

    safe_insp = parse_solana_mint_account(
        mint=MINT_SAFE,
        account_value={
            "owner": SPL_TOKEN_PROGRAM_ID,
            "data": {
                "parsed": {
                    "type": "mint",
                    "info": {
                        "decimals": 6,
                        "isInitialized": True,
                        "mintAuthority": None,
                        "freezeAuthority": None,
                        "supply": "100000000000000",
                    },
                }
            },
        },
        solana_slot=476955100,
        rpc_endpoint="https://api.mainnet-beta.solana.com",
        fetched_at_utc="2026-12-03T11:30:00Z",
        data_source="recorded_mainnet_snapshot",
    )

    fee_insp = parse_solana_mint_account(
        mint=MINT_T22_FEE,
        account_value={
            "owner": TOKEN_2022_PROGRAM_ID,
            "data": {
                "parsed": {
                    "type": "mint",
                    "info": {
                        "decimals": 6,
                        "isInitialized": True,
                        "mintAuthority": None,
                        "freezeAuthority": None,
                        "supply": "994036150442813",
                        "extensions": [
                            {"extension": "metadataPointer", "state": {"authority": None}},
                            {
                                "extension": "transferFeeConfig",
                                "state": {
                                    "newerTransferFee": {"transferFeeBasisPoints": 100},
                                    "olderTransferFee": {"transferFeeBasisPoints": 100},
                                    "transferFeeConfigAuthority": "5KXDF6QnqhBj72hDtJNkkpFaQVUfbFXNybMsp3DiK6tD",
                                },
                            },
                        ],
                    },
                }
            },
        },
        solana_slot=476955100,
        rpc_endpoint="https://api.mainnet-beta.solana.com",
        fetched_at_utc="2026-12-03T11:30:00Z",
        data_source="recorded_mainnet_snapshot",
    )

    rug_insp = parse_solana_mint_account(
        mint=MINT_CRIT_RUG,
        account_value={
            "owner": TOKEN_2022_PROGRAM_ID,
            "data": {
                "parsed": {
                    "type": "mint",
                    "info": {
                        "decimals": 6,
                        "isInitialized": True,
                        "mintAuthority": None,
                        "freezeAuthority": None,
                        "supply": "100000000000000",
                        "extensions": [
                            {
                                "extension": "permanentDelegate",
                                "state": {"delegate": "RugDelegate111111111111111111111111111111111"},
                            }
                        ],
                    },
                }
            },
        },
        solana_slot=476955100,
        rpc_endpoint="https://api.mainnet-beta.solana.com",
        fetched_at_utc="2026-12-03T11:30:00Z",
        data_source="recorded_mainnet_snapshot",
    )

    snapshot = {
        "captured_at_utc": "2026-12-03T11:30:00Z",
        "solana_slot": 476955100,
        "api_tier": "public_zero_key",
        "sol_market": {
            "data": {"symbol": "SOL", "price_usd": 64.42, "volume_24h_usd": 4_709_100_470.61, "change_24h_pct": -10.87},
            "source_url": "https://api.coingecko.com/api/v3/simple/price",
            "fetched_at_utc": "2026-12-03T11:30:00Z",
            "payload_sha256": canonical_sha256({"sol": 64.42}),
        },
        "trending_coins": {
            "data": [{"id": "solana", "name": "Solana", "symbol": "SOL", "market_cap_rank": 6}],
            "source_url": "https://api.coingecko.com/api/v3/search/trending",
            "fetched_at_utc": "2026-12-03T11:30:00Z",
            "payload_sha256": canonical_sha256({"coins": ["solana"]}),
        },
        "trending_pools": {
            "data": [safe_pool.model_dump(), wash_pool.model_dump()],
            "source_url": "https://api.geckoterminal.com/api/v2/networks/solana/trending_pools",
            "fetched_at_utc": "2026-12-03T11:30:00Z",
            "payload_sha256": canonical_sha256({"trending": 2}),
        },
        "new_pools": {
            "data": [rug_pool.model_dump()],
            "source_url": "https://api.geckoterminal.com/api/v2/networks/solana/new_pools",
            "fetched_at_utc": "2026-12-03T11:30:00Z",
            "payload_sha256": canonical_sha256({"new": 1}),
        },
        "pool_ohlcv": {
            safe_pool.pool_address: {
                "data": [{"timestamp": 1796295600, "open": 0.041, "high": 0.044, "low": 0.040, "close": 0.0425, "volume": 18200.0}],
                "source_url": "https://api.geckoterminal.com/api/v2/networks/solana/pools/test/ohlcv/hour",
                "fetched_at_utc": "2026-12-03T11:30:00Z",
                "payload_sha256": canonical_sha256({"ohlcv": 1}),
            }
        },
        "solana_mints": {
            MINT_SAFE: safe_insp.model_dump(),
            MINT_T22_FEE: fee_insp.model_dump(),
            MINT_CRIT_RUG: rug_insp.model_dump(),
        },
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(snapshot, indent=2), encoding="utf-8")


# --- Test 1: 3-Tier CoinGecko Routing ---
def test_coingecko_three_tier_routing() -> None:
    pro = CoinGeckoClient(pro_api_key="CG-PRO-TEST", demo_api_key="", min_interval_sec=0)
    assert pro.api_tier == "pro_analyst"
    assert pro.market_base_url == COINGECKO_PRO_MARKET_URL
    assert pro.onchain_base_url == COINGECKO_PRO_ONCHAIN_URL
    assert pro._market_headers()["x-cg-pro-api-key"] == "CG-PRO-TEST"

    demo = CoinGeckoClient(pro_api_key="", demo_api_key="CG-DEMO-TEST", min_interval_sec=0)
    assert demo.api_tier == "demo_hybrid"
    assert demo.market_base_url == COINGECKO_PUBLIC_MARKET_URL
    assert demo.onchain_base_url == GECKOTERMINAL_ONCHAIN_URL
    assert demo._market_headers()["x-cg-demo-api-key"] == "CG-DEMO-TEST"

    pub = CoinGeckoClient(pro_api_key="", demo_api_key="", min_interval_sec=0)
    assert pub.api_tier == "public_zero_key"
    assert pub.onchain_base_url == GECKOTERMINAL_ONCHAIN_URL
    assert "x-cg-pro-api-key" not in pub._market_headers()


# --- Test 2: HTTP 429 Transparent Fallback to Recorded Mainnet Snapshot ---
def test_coingecko_http_429_falls_back_to_snapshot(tmp_path: Path) -> None:
    snap_path = tmp_path / "live_longtail_snapshot.json"
    _write_test_snapshot(snap_path)

    def _always_429(request: httpx.Request) -> httpx.Response:
        return httpx.Response(429, json={"status": {"error_code": 429}}, request=request)

    mock_http = httpx.Client(transport=httpx.MockTransport(_always_429))
    cg = CoinGeckoClient(
        pro_api_key="",
        demo_api_key="",
        snapshot_path=snap_path,
        min_interval_sec=0.0,
        max_retries=0,
        http_client=mock_http,
    )

    env = cg.get_solana_trending_pools(limit=10, prefer_snapshot=False)
    assert env.data_source == "recorded_mainnet_snapshot"
    assert len(env.data) == 2
    assert env.data[0]["base_token_mint"] == MINT_SAFE
    assert env.warning is not None and "429" in env.warning


# --- Test 3: GeckoTerminal JSON:API Pool Parser ---
def test_parse_gecko_pools_payload_metrics() -> None:
    payload = {
        "data": [
            {
                "id": "solana_uGJxymSRLaYrFMk2PKM4x9Q2oCFmYt3cKaQDvtcjwBU",
                "type": "pool",
                "attributes": {
                    "address": "uGJxymSRLaYrFMk2PKM4x9Q2oCFmYt3cKaQDvtcjwBU",
                    "name": "Jellykit / SOL",
                    "base_token_price_usd": "0.00018717",
                    "fdv_usd": "176136.93",
                    "reserve_in_usd": "35652.39",
                    "volume_usd": {"h24": "3682343.48", "h1": "35978.45"},
                    "price_change_percentage": {"h24": "-82.342", "h1": "-23.808"},
                    "transactions": {
                        "h24": {"buys": 34526, "sells": 29180, "buyers": 8360, "sellers": 8457, "unique_traders": 11388}
                    },
                    "pool_created_at": "2026-12-02T07:46:35Z",
                },
                "relationships": {
                    "base_token": {"data": {"id": f"solana_{MINT_CRIT_RUG}", "type": "token"}},
                    "dex": {"data": {"id": "pumpswap", "type": "dex"}},
                },
            }
        ],
        "included": [
            {"id": f"solana_{MINT_CRIT_RUG}", "type": "token", "attributes": {"name": "Jellykit", "symbol": "Jellykit"}},
            {"id": "pumpswap", "type": "dex", "attributes": {"name": "PumpSwap"}},
        ],
    }
    records = parse_gecko_pools_payload(
        payload=payload,
        category="trending",
        source_url="https://api.geckoterminal.com/api/v2/networks/solana/trending_pools",
        fetched_at_utc="2026-12-03T11:46:35Z",
        data_source="live_api",
        api_tier="public_zero_key",
    )
    assert len(records) == 1
    rec = records[0]
    assert rec.base_token_mint == MINT_CRIT_RUG
    assert rec.dex_name == "PumpSwap"
    assert rec.turnover_ratio_24h == pytest.approx(103.285, abs=0.05)
    assert rec.tx_total_24h == 63706
    assert rec.tx_per_unique_trader_24h == pytest.approx(5.594, abs=0.01)
    assert rec.pool_age_hours == pytest.approx(28.0, abs=0.05)


# --- Test 4: Token-2022 Dangerous Extensions & Benign Classification ---
@pytest.mark.parametrize(
    "extensions,expected_flag,expected_severity",
    [
        (
            [{"extension": "permanentDelegate", "state": {"delegate": "Rug1111111111111111111111111111111111111111"}}],
            "has_permanent_delegate",
            "CRITICAL",
        ),
        (
            [{"extension": "transferHook", "state": {"programId": "Hook111111111111111111111111111111111111111"}}],
            "has_transfer_hook",
            "HIGH",
        ),
        (
            [
                {
                    "extension": "transferFeeConfig",
                    "state": {
                        "newerTransferFee": {"transferFeeBasisPoints": 1500},
                        "transferFeeConfigAuthority": "Auth111111111111111111111111111111111111111",
                    },
                }
            ],
            "transfer_fee_authority_active",
            "CRITICAL",
        ),
        (
            [{"extension": "defaultAccountState", "state": {"accountState": "frozen"}}],
            "has_frozen_default_state",
            "CRITICAL",
        ),
        (
            [{"extension": "nonTransferable", "state": {}}],
            "is_non_transferable",
            "HIGH",
        ),
    ],
)
def test_token2022_dangerous_extensions_detection(
    extensions: list[dict[str, Any]], expected_flag: str, expected_severity: str
) -> None:
    insp = parse_solana_mint_account(
        mint=MINT_CRIT_RUG,
        account_value={
            "owner": TOKEN_2022_PROGRAM_ID,
            "data": {
                "parsed": {
                    "type": "mint",
                    "info": {
                        "decimals": 6,
                        "isInitialized": True,
                        "mintAuthority": None,
                        "freezeAuthority": None,
                        "supply": "1000000000",
                        "extensions": extensions + [{"extension": "metadataPointer", "state": {"authority": None}}],
                    },
                }
            },
        },
        solana_slot=476955100,
        rpc_endpoint="https://api.mainnet-beta.solana.com",
        fetched_at_utc="2026-12-03T11:30:00Z",
    )
    assert insp.is_token_2022 is True
    assert getattr(insp, expected_flag) is True
    assert any(f.severity == expected_severity for f in insp.extensions)
    assert any(f.extension == "metadataPointer" and f.severity == "BENIGN" for f in insp.extensions)


# --- Test 5: Batched RPC & Honest HTTP 429 Handling on Holder Concentration ---
def test_solana_rpc_batch_and_honest_429_holders() -> None:
    def _rpc_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        method = body["method"]
        if method == "getMultipleAccounts":
            return httpx.Response(
                200,
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": {
                        "context": {"slot": 476955222},
                        "value": [
                            {
                                "owner": SPL_TOKEN_PROGRAM_ID,
                                "data": {
                                    "parsed": {
                                        "type": "mint",
                                        "info": {
                                            "decimals": 6,
                                            "isInitialized": True,
                                            "mintAuthority": None,
                                            "freezeAuthority": None,
                                            "supply": "500000000000",
                                        },
                                    }
                                },
                            }
                        ],
                    },
                },
                request=request,
            )
        if method == "getTokenLargestAccounts":
            return httpx.Response(429, json={"error": {"code": 429, "message": "Too many requests"}}, request=request)
        return httpx.Response(404, request=request)

    sol = SolanaInspector(
        min_interval_sec=0.0,
        http_client=httpx.Client(transport=httpx.MockTransport(_rpc_handler)),
    )
    insp = sol.inspect_mint(MINT_SAFE, include_holders=True, prefer_snapshot=False)
    assert insp.exists is True
    assert insp.solana_slot == 476955222
    assert insp.holder_concentration.status == "rpc_rate_limited"
    assert insp.holder_concentration.top1_pct is None
    assert insp.holder_concentration.top10_pct is None


# --- Test 6: Zero-Hallucination Citation Verifier Catches Every Attack Vector ---
def test_citation_verifier_clean_and_adversarial_rejection() -> None:
    agent = GeckoShieldAgent()
    market = _sample_market_record(mint=MINT_T22_FEE, symbol="TESTFEE", reserve=45_000.0, volume=1_350_000.0)
    insp = parse_solana_mint_account(
        mint=MINT_T22_FEE,
        account_value={
            "owner": TOKEN_2022_PROGRAM_ID,
            "data": {
                "parsed": {
                    "type": "mint",
                    "info": {
                        "decimals": 6,
                        "isInitialized": True,
                        "mintAuthority": "ActiveMintAuth111111111111111111111111111111",
                        "freezeAuthority": None,
                        "supply": "1000000000000",
                        "extensions": [
                            {
                                "extension": "transferFeeConfig",
                                "state": {
                                    "newerTransferFee": {"transferFeeBasisPoints": 250},
                                    "transferFeeConfigAuthority": "FeeAuth1111111111111111111111111111111111111",
                                },
                            }
                        ],
                    },
                }
            },
        },
        solana_slot=476955333,
        rpc_endpoint="https://api.mainnet-beta.solana.com",
        fetched_at_utc="2026-12-03T11:30:00Z",
    )
    dossier = agent.build_dossier_from_inputs(market=market, solana=insp)
    assert dossier.grounding_verification.grounded_ok is True
    assert dossier.grounding_verification.ungrounded_claims == 0
    assert dossier.grounding_verification.grounding_rate_pct == 100.0

    # Attack A: Fabricated liquidity value
    bad_liq = dossier.security_memo.replace("$45,000.00 [CG-02]", "$9,900,000.00 [CG-02]")
    res_liq = verify_memo_grounding(bad_liq, dossier.evidence_ledger)
    assert res_liq.grounded_ok is False
    assert res_liq.failure_breakdown["FABRICATED_VALUE"] >= 1

    # Attack B: Missing citation on uncited fabricated holder %
    bad_uncited = dossier.security_memo + "\nWhales own 18.5% of supply with $2,000,000 locked."
    res_uncited = verify_memo_grounding(bad_uncited, dossier.evidence_ledger)
    assert res_uncited.grounded_ok is False
    assert res_uncited.failure_breakdown["MISSING_CITATION"] >= 2

    # Attack C: Unknown citation ID
    bad_id = dossier.security_memo + "\nHidden tax is 4.5% [CG-99]."
    res_id = verify_memo_grounding(bad_id, dossier.evidence_ledger)
    assert res_id.grounded_ok is False
    assert res_id.failure_breakdown["UNKNOWN_CITATION_ID"] >= 1

    # Attack D: Contradicted mintAuthority claim (memo says revoked when actually ACTIVE)
    bad_auth = dossier.security_memo.replace("mintAuthority is active [SOL-02]", "mintAuthority is revoked [SOL-02]")
    res_auth = verify_memo_grounding(bad_auth, dossier.evidence_ledger)
    assert res_auth.grounded_ok is False
    assert res_auth.failure_breakdown["CONTRADICTED_FACT"] >= 1


# --- Test 7: Solana Actions/Blinks v2 & Unsigned Legacy Memo TX Binary Wire Format ---
def test_solana_actions_wire_format_and_critical_risk_gate() -> None:
    actions_doc = build_actions_json()
    assert any(r["pathPattern"] == "/api/actions/**" for r in actions_doc["rules"])

    tx_b64 = build_memo_transaction_base64(
        fee_payer_pubkey=TEST_WALLET,
        memo_text="GeckoShield:v1|mint=SAFE|tier=SAFE|safety=88.0|sha256=1234567890abcdef|slot=100",
        recent_blockhash=TEST_BLOCKHASH,
    )
    raw = base64.b64decode(tx_b64)
    # 1 sig count + 64 zero signature bytes
    assert raw[0] == 1
    assert raw[1:65] == b"\x00" * 64
    # Message header: 1 req sig, 0 ro signed, 1 ro unsigned
    assert list(raw[65:68]) == [1, 0, 1]
    # 2 account keys: fee_payer + MEMO_PROGRAM_ID
    assert raw[68] == 2
    assert raw[69:101] == decode_solana_pubkey(TEST_WALLET)
    assert raw[101:133] == decode_solana_pubkey(MEMO_PROGRAM_ID)
    assert raw[133:165] == decode_solana_pubkey(TEST_BLOCKHASH)
    assert b"GeckoShield:v1|mint=SAFE" in raw

    # Verify CRITICAL_RUG_ALERT blocks POST with HTTP 400 and disables GET
    agent = GeckoShieldAgent()
    crit_insp = parse_solana_mint_account(
        mint=MINT_CRIT_RUG,
        account_value={
            "owner": TOKEN_2022_PROGRAM_ID,
            "data": {
                "parsed": {
                    "type": "mint",
                    "info": {
                        "decimals": 6,
                        "isInitialized": True,
                        "mintAuthority": None,
                        "freezeAuthority": None,
                        "supply": "1000000000",
                        "extensions": [
                            {
                                "extension": "permanentDelegate",
                                "state": {"delegate": "RugDelegate111111111111111111111111111111111"},
                            }
                        ],
                    },
                }
            },
        },
        solana_slot=476955444,
        rpc_endpoint="https://api.mainnet-beta.solana.com",
        fetched_at_utc="2026-12-03T11:30:00Z",
    )
    crit_dossier = agent.build_dossier_from_inputs(market=_sample_market_record(mint=MINT_CRIT_RUG), solana=crit_insp)
    assert crit_dossier.risk_tier == "CRITICAL_RUG_ALERT"

    get_meta = build_attestation_action_get(crit_dossier, base_url="http://127.0.0.1:8000")
    assert get_meta["disabled"] is True
    assert "error" in get_meta

    with pytest.raises(ActionBlockedError) as exc_info:
        build_attestation_action_post(crit_dossier, account=TEST_WALLET, inspector=None, simulate=False)
    assert exc_info.value.status_code == 400
    assert exc_info.value.risk_tier == "CRITICAL_RUG_ALERT"


# --- Test 8: MCP JSON-RPC 2.0 Server Protocol & All 5 Tools ---
def test_mcp_server_jsonrpc_and_all_five_tools(tmp_path: Path) -> None:
    snap_path = tmp_path / "live_longtail_snapshot.json"
    _write_test_snapshot(snap_path)
    cg = CoinGeckoClient(snapshot_path=snap_path, min_interval_sec=0.0, max_retries=0)
    sol = SolanaInspector(snapshot_path=snap_path, min_interval_sec=0.0)
    mcp = GeckoShieldMCPServer(agent=GeckoShieldAgent(coingecko_client=cg, solana_inspector=sol))

    init_resp = mcp.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert init_resp is not None
    assert init_resp["result"]["serverInfo"]["name"] == "geckoshield-mcp"

    list_resp = mcp.handle_jsonrpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
    assert list_resp is not None
    tool_names = [t["name"] for t in list_resp["result"]["tools"]]
    assert tool_names == [
        "scan_solana_long_tail_pools",
        "audit_solana_token",
        "verify_memo_grounding",
        "detect_wash_volume_anomalies",
        "build_audit_attestation_blink",
    ]

    # Tool 1: scan
    r1 = mcp.handle_jsonrpc(
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "scan_solana_long_tail_pools", "arguments": {"limit": 10}}}
    )
    assert r1 is not None and r1["result"]["isError"] is False
    assert r1["result"]["structuredContent"]["returned_count"] == 3

    # Tool 2: audit
    r2 = mcp.handle_jsonrpc(
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "audit_solana_token", "arguments": {"mint": MINT_SAFE}}}
    )
    assert r2 is not None and r2["result"]["isError"] is False
    dossier_dict = r2["result"]["structuredContent"]
    assert dossier_dict["risk_tier"] == "SAFE"
    assert dossier_dict["grounding_verification"]["grounded_ok"] is True

    # Tool 3: verify_memo_grounding
    r3 = mcp.handle_jsonrpc(
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "verify_memo_grounding",
                "arguments": {"mint": MINT_SAFE, "memo_text": "Liquidity is $99,000,000 [CG-02]."},
            },
        }
    )
    assert r3 is not None and r3["result"]["structuredContent"]["verification"]["grounded_ok"] is False

    # Tool 4: detect_wash_volume_anomalies
    r4 = mcp.handle_jsonrpc(
        {
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {"name": "detect_wash_volume_anomalies", "arguments": {"min_turnover_ratio": 10.0}},
        }
    )
    assert r4 is not None
    anomalies = r4["result"]["structuredContent"]["anomalies"]
    assert len(anomalies) >= 1
    assert anomalies[0]["mint"] == MINT_T22_FEE

    # Tool 5: build_audit_attestation_blink (allowed on SAFE, blocked on CRITICAL)
    r5 = mcp.handle_jsonrpc(
        {
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "build_audit_attestation_blink",
                "arguments": {"mint": MINT_SAFE, "account": TEST_WALLET},
            },
        }
    )
    assert r5 is not None
    assert r5["result"]["structuredContent"]["blocked"] is False
    assert r5["result"]["structuredContent"]["transaction_result"]["transaction"]

    r5_crit = mcp.handle_jsonrpc(
        {
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {
                "name": "build_audit_attestation_blink",
                "arguments": {"mint": MINT_CRIT_RUG, "account": TEST_WALLET},
            },
        }
    )
    assert r5_crit is not None
    assert r5_crit["result"]["structuredContent"]["blocked"] is True


# --- Test 9: FastAPI Endpoints End-to-End (100% Offline via Snapshot) ---
def test_fastapi_endpoints_end_to_end(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    evidence_dir = tmp_path / "evidence"
    web_dir = tmp_path / "web"
    evidence_dir.mkdir(parents=True)
    web_dir.mkdir(parents=True)

    _write_test_snapshot(data_dir / "live_longtail_snapshot.json")
    (evidence_dir / "longtail-audit-benchmark.json").write_text(
        json.dumps({"live_mainnet_cohort": {"total_pools_audited": 3}, "hallucination_benchmark": {"catch_rate_pct": 100.0}}),
        encoding="utf-8",
    )
    (evidence_dir / "longtail_risk_landscape.png").write_bytes(b"\x89PNG\r\n\x1a\nTEST")
    (web_dir / "index.html").write_text("<!doctype html><title>GeckoShield</title>", encoding="utf-8")

    # Ensure offline RPC fallback inside test client
    def _offline_transport(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, json={"error": "offline test"}, request=request)

    mock_client = httpx.Client(transport=httpx.MockTransport(_offline_transport))
    cg = CoinGeckoClient(snapshot_path=data_dir / "live_longtail_snapshot.json", min_interval_sec=0.0, max_retries=0, http_client=mock_client)
    sol = SolanaInspector(snapshot_path=data_dir / "live_longtail_snapshot.json", min_interval_sec=0.0, http_client=mock_client)
    app = create_app(
        data_dir=data_dir,
        evidence_dir=evidence_dir,
        web_dir=web_dir,
        agent=GeckoShieldAgent(coingecko_client=cg, solana_inspector=sol),
    )
    client = TestClient(app)

    # / & /api/health & /actions.json
    assert client.get("/").status_code == 200
    h = client.get("/api/health")
    assert h.status_code == 200
    assert h.json()["snapshot_available"] is True
    assert h.json()["snapshot_mint_count"] == 3

    act = client.get("/actions.json")
    assert act.status_code == 200
    assert act.headers.get("X-Action-Version") == "2.2"

    # /api/radar
    rad = client.get("/api/radar?refresh=false")
    assert rad.status_code == 200
    assert rad.json()["summary"]["total_pools_audited"] == 3
    assert rad.json()["summary"]["all_memos_grounded"] is True

    # /api/audit/{mint}
    aud = client.get(f"/api/audit/{MINT_SAFE}")
    assert aud.status_code == 200
    dossier = aud.json()
    assert dossier["risk_tier"] == "SAFE"
    assert dossier["grounding_verification"]["grounded_ok"] is True

    # /api/verify-memo (pass clean, fail fabricated)
    ok_ver = client.post("/api/verify-memo", json={"mint": MINT_SAFE, "memo_text": dossier["security_memo"]})
    assert ok_ver.status_code == 200
    assert ok_ver.json()["grounded_ok"] is True

    bad_ver = client.post(
        "/api/verify-memo",
        json={"mint": MINT_SAFE, "memo_text": "Spot price is $999.00 [CG-01]."},
    )
    assert bad_ver.status_code == 200
    assert bad_ver.json()["grounded_ok"] is False

    # /api/benchmark & /api/evidence/{filename}
    assert client.get("/api/benchmark").status_code == 200
    assert client.get("/api/evidence/longtail_risk_landscape.png").status_code == 200
    assert client.get("/api/evidence/missing.png").status_code == 404

    # /api/mcp/tools & /api/mcp/call
    assert len(client.get("/api/mcp/tools").json()["tools"]) == 5
    mcp_res = client.post("/api/mcp/call", json={"tool": "detect_wash_volume_anomalies", "arguments": {"min_turnover_ratio": 10.0}})
    assert mcp_res.status_code == 200
    assert mcp_res.json()["ok"] is True

    # /api/actions/attest/{mint} GET & POST (SAFE succeeds, CRITICAL blocked 400)
    g_safe = client.get(f"/api/actions/attest/{MINT_SAFE}")
    assert g_safe.status_code == 200
    assert g_safe.json()["disabled"] is False
    p_safe = client.post(f"/api/actions/attest/{MINT_SAFE}", json={"account": TEST_WALLET})
    assert p_safe.status_code == 200
    assert p_safe.json()["type"] == "transaction"
    assert len(p_safe.json()["transaction"]) > 80

    g_crit = client.get(f"/api/actions/attest/{MINT_CRIT_RUG}")
    assert g_crit.status_code == 200
    assert g_crit.json()["disabled"] is True
    p_crit = client.post(f"/api/actions/attest/{MINT_CRIT_RUG}", json={"account": TEST_WALLET})
    assert p_crit.status_code == 400
    assert p_crit.json()["risk_tier"] == "CRITICAL_RUG_ALERT"


# --- Test 10: Wash Volume & Honeypot Buy/Sell Imbalance Scoring ---
def test_wash_volume_and_honeypot_imbalance_scoring() -> None:
    agent = GeckoShieldAgent()
    honeypot_market = _sample_market_record(
        mint=MINT_SAFE,
        symbol="HONEY",
        reserve=20_000.0,
        volume=1_600_000.0,  # 80x turnover
        tx_buys=500,
        tx_sells=0,  # zero sells honeypot!
        unique_traders=45,  # 11.1x tx per trader
        age_hours=1.5,
        change_24h=240.0,
    )
    clean_insp = parse_solana_mint_account(
        mint=MINT_SAFE,
        account_value={
            "owner": SPL_TOKEN_PROGRAM_ID,
            "data": {"parsed": {"type": "mint", "info": {"decimals": 6, "isInitialized": True, "mintAuthority": None, "freezeAuthority": None, "supply": "1000000000"}}},
        },
        solana_slot=476955500,
        rpc_endpoint="https://api.mainnet-beta.solana.com",
        fetched_at_utc="2026-12-03T11:30:00Z",
    )
    dossier = agent.build_dossier_from_inputs(market=honeypot_market, solana=clean_insp)
    assert dossier.risk_dimensions.wash_volume_risk == 100.0
    assert dossier.risk_dimensions.pool_maturity_volatility_risk >= 90.0
    assert dossier.risk_tier in ("HIGH_RISK", "CRITICAL_RUG_ALERT")
    assert dossier.grounding_verification.grounded_ok is True


# --- Test 11: Base58 Mint Input Validation, Actions OPTIONS Preflight & MCP UTF-8 BOM Handling ---
def test_api_input_validation_actions_preflight_and_mcp_bom(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import io

    data_dir = tmp_path / "data"
    ev_dir = tmp_path / "evidence"
    ev_dir.mkdir(parents=True, exist_ok=True)
    snap_path = data_dir / "live_longtail_snapshot.json"
    _write_test_snapshot(snap_path)

    def _no_net(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, request=request)

    cg = CoinGeckoClient(
        pro_api_key="",
        demo_api_key="",
        snapshot_path=snap_path,
        min_interval_sec=0.0,
        max_retries=0,
        http_client=httpx.Client(transport=httpx.MockTransport(_no_net)),
    )
    sol = SolanaInspector(
        snapshot_path=snap_path,
        min_interval_sec=0.0,
        http_client=httpx.Client(transport=httpx.MockTransport(_no_net)),
    )
    app = create_app(data_dir=data_dir, evidence_dir=ev_dir, agent=GeckoShieldAgent(cg, sol))
    client = TestClient(app)

    # OPTIONS /actions.json preflight exposes Actions v2.2 headers
    opt = client.options("/actions.json")
    assert opt.status_code == 204
    assert opt.headers.get("X-Action-Version") == "2.2"
    assert "solana:" in (opt.headers.get("X-Blockchain-Ids") or "")

    # Invalid Base58 mint rejected cleanly with HTTP 400 (no upstream leakage)
    assert client.get("/api/audit/not-a-valid-base58-key-0OIl").status_code == 400
    assert client.get("/api/actions/attest/not-a-valid-base58-key-0OIl").status_code == 400
    assert client.post("/api/actions/attest/not-a-valid-base58-key-0OIl", json={"account": TEST_WALLET}).status_code == 400

    # UTF-8 BOM-prefixed MCP JSON-RPC line parses cleanly on stdio
    fake_in = io.StringIO('\ufeff{"jsonrpc":"2.0","id":9,"method":"ping","params":{}}\n')
    fake_out = io.StringIO()
    monkeypatch.setattr("sys.stdin", fake_in)
    monkeypatch.setattr("sys.stdout", fake_out)
    GeckoShieldMCPServer(agent=GeckoShieldAgent(cg, sol)).run_stdio()
    resp = json.loads(fake_out.getvalue().strip())
    assert resp["id"] == 9
    assert resp["result"] == {}
