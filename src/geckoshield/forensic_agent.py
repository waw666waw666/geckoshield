"""Deterministic 6-Dimension Forensic Security Agent for Solana Long-Tail Tokens.

Combines CoinGecko/GeckoTerminal DEX telemetry with Solana Mainnet SPL/Token-2022
on-chain inspection, builds an immutable SHA-256 EvidenceRecord ledger, drafts a
strictly grounded Due-Diligence Security Memo, and runs the Hallucination Audit Gate.
"""

from __future__ import annotations

from typing import Any, Optional

from pydantic import BaseModel, Field

from .citation_verifier import (
    EvidenceRecord,
    GroundingVerificationResult,
    verify_memo_grounding,
)
from .coingecko_client import (
    CoinGeckoClient,
    PoolMarketRecord,
    canonical_sha256,
    default_attribution,
    utc_now_iso,
)
from .solana_inspector import SolanaInspector, SolanaMintInspection


def format_usd_price(price: float) -> str:
    if price <= 0:
        return "$0.00"
    if price >= 1.0:
        return f"${price:,.4f}"
    if price >= 0.001:
        return f"${price:.6f}"
    formatted = f"{price:.10f}".rstrip("0").rstrip(".")
    return f"${formatted}"


def format_usd_amount(amount: float) -> str:
    return f"${amount:,.2f}"


class RiskDimensions(BaseModel):
    authority_risk: float = Field(ge=0.0, le=100.0)
    token2022_extension_risk: float = Field(ge=0.0, le=100.0)
    liquidity_depth_risk: float = Field(ge=0.0, le=100.0)
    wash_volume_risk: float = Field(ge=0.0, le=100.0)
    holder_concentration_risk: float = Field(ge=0.0, le=100.0)
    pool_maturity_volatility_risk: float = Field(ge=0.0, le=100.0)


class AuditDossier(BaseModel):
    mint: str
    symbol: str
    name: str
    pool_address: Optional[str] = None
    pool_name: str
    dex_name: str
    category: str = "direct_lookup"
    risk_tier: str  # SAFE, CAUTION, HIGH_RISK, CRITICAL_RUG_ALERT
    overall_risk_score: float = Field(ge=0.0, le=100.0)
    safety_score: float = Field(ge=0.0, le=100.0)
    risk_dimensions: RiskDimensions
    red_flags: list[str] = Field(default_factory=list)
    market: Optional[PoolMarketRecord] = None
    solana: SolanaMintInspection
    ohlcv: list[dict[str, Any]] = Field(default_factory=list)
    trades: list[dict[str, Any]] = Field(default_factory=list)
    evidence_ledger: list[EvidenceRecord] = Field(default_factory=list)
    security_memo: str
    grounding_verification: GroundingVerificationResult
    attestation_sha256: str
    audited_at_utc: str
    data_source: str
    attribution: dict[str, str] = Field(default_factory=default_attribution)


def compute_risk_scores(
    market: Optional[PoolMarketRecord],
    solana: SolanaMintInspection,
) -> tuple[RiskDimensions, float, float, str]:
    """Deterministically compute 6 risk dimensions, overall risk/safety score, and risk tier."""
    # 1. Authority risk (mintAuthority / freezeAuthority)
    if not solana.exists:
        authority_risk = 80.0
    else:
        auth_pts = 0.0
        if not solana.mint_authority_revoked:
            auth_pts += 55.0
        if not solana.freeze_authority_revoked:
            auth_pts += 55.0
        authority_risk = min(100.0, auth_pts)

    # 2. Token-2022 extension risk
    ext_pts = sum(f.risk_points for f in solana.extensions)
    token2022_extension_risk = float(min(100, ext_pts))

    # 3. Liquidity depth risk
    if market is None:
        liquidity_depth_risk = 65.0
    else:
        res = market.reserve_in_usd
        if res < 5_000:
            liq_pts = 95.0
        elif res < 15_000:
            liq_pts = 80.0
        elif res < 50_000:
            liq_pts = 58.0
        elif res < 150_000:
            liq_pts = 36.0
        elif res < 500_000:
            liq_pts = 18.0
        else:
            liq_pts = 6.0

        fdv_liq = market.fdv_to_liquidity_ratio
        if fdv_liq is not None:
            if fdv_liq > 50.0:
                liq_pts += 20.0
            elif fdv_liq > 20.0:
                liq_pts += 12.0
            elif fdv_liq > 10.0:
                liq_pts += 6.0
        liquidity_depth_risk = min(100.0, liq_pts)

    # 4. Wash volume & trading anomaly risk
    if market is None:
        wash_volume_risk = 40.0
    else:
        turn = market.turnover_ratio_24h
        if turn >= 50.0:
            wash_pts = 75.0
        elif turn >= 20.0:
            wash_pts = 55.0
        elif turn >= 10.0:
            wash_pts = 38.0
        elif turn >= 5.0:
            wash_pts = 22.0
        elif turn >= 2.0:
            wash_pts = 10.0
        else:
            wash_pts = 0.0

        tx_per_trader = market.tx_per_unique_trader_24h
        if tx_per_trader >= 10.0:
            wash_pts += 25.0
        elif tx_per_trader >= 5.0:
            wash_pts += 15.0
        elif tx_per_trader >= 3.0:
            wash_pts += 8.0

        # Asymmetric sell-lock / honeypot trading imbalance
        if market.tx_buys_24h >= 20 and market.tx_sells_24h == 0:
            wash_pts += 35.0
        elif market.tx_total_24h >= 40 and (market.buy_sell_ratio_24h > 8.0 or market.buy_sell_ratio_24h < 0.15):
            wash_pts += 20.0

        wash_volume_risk = min(100.0, wash_pts)

    # 5. Holder concentration risk
    hc = solana.holder_concentration
    if hc.status == "verified" and hc.top1_pct is not None and hc.top10_pct is not None:
        if hc.top1_pct >= 50.0 or hc.top10_pct >= 80.0:
            holder_risk = 90.0
        elif hc.top1_pct >= 25.0 or hc.top10_pct >= 60.0:
            holder_risk = 68.0
        elif hc.top1_pct >= 12.0 or hc.top10_pct >= 40.0:
            holder_risk = 42.0
        elif hc.top1_pct >= 5.0 or hc.top10_pct >= 25.0:
            holder_risk = 22.0
        else:
            holder_risk = 10.0
    else:
        # Honest conservative caution when public RPC rate-limits or batch mode skips holders
        holder_risk = 45.0

    # 6. Pool maturity & volatility risk
    if market is None:
        maturity_vol_risk = 50.0
    else:
        age = market.pool_age_hours
        if age is None:
            age_pts = 25.0
        elif age < 2.0:
            age_pts = 55.0
        elif age < 12.0:
            age_pts = 42.0
        elif age < 24.0:
            age_pts = 30.0
        elif age < 72.0:
            age_pts = 18.0
        elif age < 168.0:
            age_pts = 10.0
        else:
            age_pts = 4.0

        swing = abs(market.price_change_24h_pct)
        if swing >= 80.0:
            vol_pts = 40.0
        elif swing >= 50.0:
            vol_pts = 28.0
        elif swing >= 25.0:
            vol_pts = 16.0
        elif swing >= 10.0:
            vol_pts = 8.0
        else:
            vol_pts = 2.0
        maturity_vol_risk = min(100.0, age_pts + vol_pts)

    dims = RiskDimensions(
        authority_risk=round(authority_risk, 1),
        token2022_extension_risk=round(token2022_extension_risk, 1),
        liquidity_depth_risk=round(liquidity_depth_risk, 1),
        wash_volume_risk=round(wash_volume_risk, 1),
        holder_concentration_risk=round(holder_risk, 1),
        pool_maturity_volatility_risk=round(maturity_vol_risk, 1),
    )

    weighted = (
        dims.authority_risk * 0.24
        + dims.token2022_extension_risk * 0.24
        + dims.liquidity_depth_risk * 0.18
        + dims.wash_volume_risk * 0.16
        + dims.holder_concentration_risk * 0.08
        + dims.pool_maturity_volatility_risk * 0.10
    )

    # Hard critical rug overrides so lethal contract backdoors cannot be masked by pool liquidity
    if (
        solana.has_permanent_delegate
        or solana.has_frozen_default_state
        or solana.transfer_fee_bps > 1000
        or (solana.exists and not solana.mint_authority_revoked and not solana.freeze_authority_revoked)
    ):
        weighted = max(weighted, 86.0)
    elif (
        (solana.exists and not solana.freeze_authority_revoked)
        or solana.has_transfer_hook
        or solana.is_non_transferable
    ):
        weighted = max(weighted, 78.0)
    elif (solana.exists and not solana.mint_authority_revoked) or solana.transfer_fee_bps > 500:
        weighted = max(weighted, 64.0)

    # Behavioral honeypot & extreme wash-volume risk floors
    if market is not None and market.tx_buys_24h >= 20 and market.tx_sells_24h == 0:
        weighted = max(weighted, 78.0)
    elif dims.wash_volume_risk >= 85.0 or (dims.wash_volume_risk >= 70.0 and dims.liquidity_depth_risk >= 55.0):
        weighted = max(weighted, 56.0)
    elif market is not None and market.reserve_in_usd < 5_000 and dims.pool_maturity_volatility_risk >= 60.0:
        weighted = max(weighted, 52.0)

    overall_risk = round(min(100.0, max(0.0, weighted)), 1)
    safety_score = round(100.0 - overall_risk, 1)

    if overall_risk >= 75.0:
        tier = "CRITICAL_RUG_ALERT"
    elif overall_risk >= 50.0:
        tier = "HIGH_RISK"
    elif overall_risk >= 28.0:
        tier = "CAUTION"
    else:
        tier = "SAFE"

    return dims, overall_risk, safety_score, tier


def build_evidence_ledger(
    market: Optional[PoolMarketRecord],
    solana: SolanaMintInspection,
    dims: RiskDimensions,
    overall_risk: float,
    safety_score: float,
    risk_tier: str,
    audited_at_utc: str,
) -> list[EvidenceRecord]:
    """Construct immutable, SHA-256-hashed EvidenceRecord ledger for every cited fact."""
    ledger: list[EvidenceRecord] = []

    if market is not None:
        cg_provider = "coingecko" if market.api_tier == "pro_analyst" else "geckoterminal"
        cg_records = [
            ("CG-01", "price_usd", market.price_usd, format_usd_price(market.price_usd), "usd"),
            ("CG-02", "reserve_in_usd", market.reserve_in_usd, format_usd_amount(market.reserve_in_usd), "usd"),
            ("CG-03", "volume_24h_usd", market.volume_24h_usd, format_usd_amount(market.volume_24h_usd), "usd"),
            ("CG-04", "turnover_ratio_24h", market.turnover_ratio_24h, f"{market.turnover_ratio_24h:.2f}x", "ratio"),
            ("CG-05", "price_change_24h_pct", market.price_change_24h_pct, f"{market.price_change_24h_pct:+.2f}%", "pct"),
            ("CG-06", "tx_total_24h", market.tx_total_24h, f"{market.tx_total_24h:,}", "count"),
            ("CG-07", "unique_traders_24h", market.unique_traders_24h, f"{market.unique_traders_24h:,}", "count"),
            (
                "CG-08",
                "tx_per_unique_trader_24h",
                market.tx_per_unique_trader_24h,
                f"{market.tx_per_unique_trader_24h:.2f}x",
                "ratio",
            ),
        ]
        for eid, key, val, fmt, unit in cg_records:
            ledger.append(
                EvidenceRecord(
                    id=eid,
                    provider=cg_provider,
                    endpoint=market.source_url,
                    metric_key=key,
                    value=val,
                    formatted_value=fmt,
                    unit=unit,
                    timestamp_utc=market.fetched_at_utc or audited_at_utc,
                    payload_sha256=market.payload_sha256,
                )
            )
        if market.pool_age_hours is not None:
            ledger.append(
                EvidenceRecord(
                    id="CG-09",
                    provider=cg_provider,
                    endpoint=market.source_url,
                    metric_key="pool_age_hours",
                    value=market.pool_age_hours,
                    formatted_value=f"{market.pool_age_hours:.2f} hours",
                    unit="hours",
                    timestamp_utc=market.fetched_at_utc or audited_at_utc,
                    payload_sha256=market.payload_sha256,
                )
            )
        if market.fdv_usd is not None:
            ledger.append(
                EvidenceRecord(
                    id="CG-10",
                    provider=cg_provider,
                    endpoint=market.source_url,
                    metric_key="fdv_usd",
                    value=market.fdv_usd,
                    formatted_value=format_usd_amount(market.fdv_usd),
                    unit="usd",
                    timestamp_utc=market.fetched_at_utc or audited_at_utc,
                    payload_sha256=market.payload_sha256,
                )
            )

    sol_ts = solana.fetched_at_utc or audited_at_utc
    sol_records = [
        ("SOL-01", "token_program", solana.token_program, solana.token_program, "string"),
        (
            "SOL-02",
            "mint_authority_revoked",
            solana.mint_authority_revoked,
            "REVOKED" if solana.mint_authority_revoked else f"ACTIVE ({solana.mint_authority})",
            "flag",
        ),
        (
            "SOL-03",
            "freeze_authority_revoked",
            solana.freeze_authority_revoked,
            "REVOKED" if solana.freeze_authority_revoked else f"ACTIVE ({solana.freeze_authority})",
            "flag",
        ),
        (
            "SOL-04",
            "dangerous_extensions_count",
            len(solana.dangerous_extensions),
            f"{len(solana.dangerous_extensions)} ({', '.join(solana.dangerous_extensions) or 'none'})",
            "count",
        ),
        (
            "SOL-05",
            "transfer_fee_bps",
            solana.transfer_fee_bps,
            f"{solana.transfer_fee_bps} bps ({solana.transfer_fee_bps / 100.0:.2f}%)",
            "bps",
        ),
        (
            "SOL-06",
            "has_permanent_delegate",
            solana.has_permanent_delegate,
            f"ACTIVE ({solana.permanent_delegate_address})" if solana.has_permanent_delegate else "NONE",
            "flag",
        ),
        (
            "SOL-07",
            "has_transfer_hook",
            solana.has_transfer_hook,
            f"ACTIVE ({solana.transfer_hook_program_id or 'mutable_authority'})" if solana.has_transfer_hook else "NONE",
            "flag",
        ),
        (
            "SOL-08",
            "has_frozen_default_state",
            solana.has_frozen_default_state,
            "FROZEN" if solana.has_frozen_default_state else "INITIALIZED",
            "flag",
        ),
        (
            "SOL-09",
            "is_non_transferable",
            solana.is_non_transferable,
            "SOULBOUND" if solana.is_non_transferable else "TRANSFERABLE",
            "flag",
        ),
    ]
    for eid, key, val, fmt, unit in sol_records:
        ledger.append(
            EvidenceRecord(
                id=eid,
                provider="solana_rpc",
                endpoint=solana.rpc_endpoint,
                metric_key=key,
                value=val,
                formatted_value=fmt,
                unit=unit,
                timestamp_utc=sol_ts,
                solana_slot=solana.solana_slot,
                payload_sha256=solana.payload_sha256,
            )
        )

    if solana.solana_slot is not None:
        ledger.append(
            EvidenceRecord(
                id="SOL-10",
                provider="solana_rpc",
                endpoint=solana.rpc_endpoint,
                metric_key="solana_slot",
                value=solana.solana_slot,
                formatted_value=str(solana.solana_slot),
                unit="slot",
                timestamp_utc=sol_ts,
                solana_slot=solana.solana_slot,
                payload_sha256=solana.payload_sha256,
            )
        )

    hc = solana.holder_concentration
    if hc.status == "verified" and hc.top1_pct is not None and hc.top10_pct is not None:
        ledger.append(
            EvidenceRecord(
                id="SOL-11",
                provider="solana_rpc",
                endpoint=solana.rpc_endpoint,
                metric_key="top1_holder_pct",
                value=hc.top1_pct,
                formatted_value=f"{hc.top1_pct:.2f}%",
                unit="pct",
                timestamp_utc=sol_ts,
                solana_slot=hc.solana_slot or solana.solana_slot,
                payload_sha256=hc.payload_sha256 or solana.payload_sha256,
            )
        )
        ledger.append(
            EvidenceRecord(
                id="SOL-12",
                provider="solana_rpc",
                endpoint=solana.rpc_endpoint,
                metric_key="top10_holder_pct",
                value=hc.top10_pct,
                formatted_value=f"{hc.top10_pct:.2f}%",
                unit="pct",
                timestamp_utc=sol_ts,
                solana_slot=hc.solana_slot or solana.solana_slot,
                payload_sha256=hc.payload_sha256 or solana.payload_sha256,
            )
        )
    else:
        ledger.append(
            EvidenceRecord(
                id="SOL-11",
                provider="solana_rpc",
                endpoint=solana.rpc_endpoint,
                metric_key="holder_concentration_status",
                value=hc.status,
                formatted_value=hc.status,
                unit="string",
                timestamp_utc=sol_ts,
                solana_slot=solana.solana_slot,
                payload_sha256=solana.payload_sha256,
            )
        )

    engine_sha = canonical_sha256(
        {
            "mint": solana.mint,
            "dims": dims.model_dump(),
            "overall_risk": overall_risk,
            "safety_score": safety_score,
            "risk_tier": risk_tier,
        }
    )
    ledger.append(
        EvidenceRecord(
            id="GS-01",
            provider="geckoshield_engine",
            endpoint="local://geckoshield/scoring-v1",
            metric_key="safety_score",
            value=safety_score,
            formatted_value=f"{safety_score:.1f}/100",
            unit="score",
            timestamp_utc=audited_at_utc,
            solana_slot=solana.solana_slot,
            payload_sha256=engine_sha,
        )
    )
    ledger.append(
        EvidenceRecord(
            id="GS-02",
            provider="geckoshield_engine",
            endpoint="local://geckoshield/scoring-v1",
            metric_key="overall_risk_score",
            value=overall_risk,
            formatted_value=f"{overall_risk:.1f}/100",
            unit="score",
            timestamp_utc=audited_at_utc,
            solana_slot=solana.solana_slot,
            payload_sha256=engine_sha,
        )
    )

    return ledger


def build_red_flags(market: Optional[PoolMarketRecord], solana: SolanaMintInspection) -> list[str]:
    flags: list[str] = []
    if not solana.exists:
        flags.append("Mint account not found or unreadable on Solana RPC [SOL-01].")
    if solana.exists and not solana.mint_authority_revoked:
        flags.append("CRITICAL: mintAuthority is active and allows unlimited supply dilution [SOL-02].")
    if solana.exists and not solana.freeze_authority_revoked:
        flags.append("CRITICAL: freezeAuthority is active and can freeze buyer wallets [SOL-03].")
    if solana.has_permanent_delegate:
        flags.append("CRITICAL: Token-2022 permanentDelegate is active and can seize or burn holder balances [SOL-06].")
    if solana.has_frozen_default_state:
        flags.append("CRITICAL: Token-2022 defaultAccountState is frozen for new holder accounts [SOL-08].")
    if solana.has_transfer_hook:
        flags.append("HIGH: Token-2022 transferHook is active and executes external code on every transfer [SOL-07].")
    if solana.is_non_transferable:
        flags.append("HIGH: Token-2022 nonTransferable extension locks token transfers [SOL-09].")
    if solana.transfer_fee_bps > 1000:
        flags.append(
            f"CRITICAL: Predatory Token-2022 transfer fee of {solana.transfer_fee_bps} bps "
            f"({solana.transfer_fee_bps / 100.0:.2f}%) detected [SOL-05]."
        )
    elif solana.transfer_fee_bps > 500:
        flags.append(
            f"HIGH: Elevated Token-2022 transfer fee of {solana.transfer_fee_bps} bps "
            f"({solana.transfer_fee_bps / 100.0:.2f}%) detected [SOL-05]."
        )
    elif solana.transfer_fee_bps > 0 and solana.transfer_fee_authority_active:
        flags.append(
            f"MEDIUM: Token-2022 transferFeeConfig at {solana.transfer_fee_bps} bps "
            f"({solana.transfer_fee_bps / 100.0:.2f}%) retains mutable fee config authority [SOL-05]."
        )
    elif solana.transfer_fee_authority_active:
        flags.append("MEDIUM: Mutable transferFeeConfigAuthority can activate transfer fees post-launch [SOL-05].")

    if market is not None:
        if market.tx_buys_24h >= 20 and market.tx_sells_24h == 0:
            flags.append(
                f"CRITICAL: Zero-sell honeypot trading asymmetry across {market.tx_total_24h:,} 24h transactions [CG-06]."
            )
        if market.turnover_ratio_24h >= 20.0:
            flags.append(
                f"HIGH: Extreme wash/turnover anomaly with {market.turnover_ratio_24h:.2f}x 24h volume-to-liquidity ratio [CG-04]."
            )
        elif market.turnover_ratio_24h >= 10.0:
            flags.append(
                f"MEDIUM: Elevated 24h turnover ratio of {market.turnover_ratio_24h:.2f}x relative to pool liquidity [CG-04]."
            )
        if market.tx_per_unique_trader_24h >= 5.0:
            flags.append(
                f"MEDIUM: Repeated bot trading burst at {market.tx_per_unique_trader_24h:.2f}x transactions per unique trader [CG-08]."
            )
        if market.reserve_in_usd < 15_000:
            flags.append(
                f"HIGH: Thin pool liquidity reserve of {format_usd_amount(market.reserve_in_usd)} creates severe slippage risk [CG-02]."
            )
        if abs(market.price_change_24h_pct) >= 50.0:
            flags.append(
                f"HIGH: Extreme 24h price swing of {market.price_change_24h_pct:+.2f}% [CG-05]."
            )

    hc = solana.holder_concentration
    if hc.status == "verified" and hc.top10_pct is not None and hc.top10_pct >= 60.0:
        flags.append(f"HIGH: Concentrated supply with Top-10 holders controlling {hc.top10_pct:.2f}% [SOL-12].")

    return flags


def build_security_memo(
    symbol: str,
    name: str,
    mint: str,
    dex_name: str,
    market: Optional[PoolMarketRecord],
    solana: SolanaMintInspection,
    overall_risk: float,
    safety_score: float,
    risk_tier: str,
    red_flags: list[str],
) -> str:
    """Draft a strictly grounded, citation-bound Due-Diligence Security Memo."""
    lines: list[str] = [
        f"GeckoShield Forensic Due-Diligence Memo: {symbol} ({name})",
        f"Verdict: {risk_tier} with Safety Score {safety_score:.1f}/100 [GS-01] and Composite Risk Score {overall_risk:.1f}/100 [GS-02].",
    ]

    if market is not None:
        lines.append(
            f"Market Telemetry ({dex_name}): Spot price is {format_usd_price(market.price_usd)} [CG-01] "
            f"with pool liquidity reserve {format_usd_amount(market.reserve_in_usd)} [CG-02] "
            f"and 24h trading volume {format_usd_amount(market.volume_24h_usd)} [CG-03]."
        )
        lines.append(
            f"Turnover & Flow: 24h volume-to-liquidity turnover is {market.turnover_ratio_24h:.2f}x [CG-04], "
            f"24h price change is {market.price_change_24h_pct:+.2f}% [CG-05], "
            f"across {market.tx_total_24h:,} transactions [CG-06] from {market.unique_traders_24h:,} unique traders [CG-07] "
            f"({market.tx_per_unique_trader_24h:.2f}x tx per trader [CG-08])."
        )
        maturity_parts: list[str] = []
        if market.pool_age_hours is not None:
            maturity_parts.append(f"Pool age is {market.pool_age_hours:.2f} hours [CG-09]")
        if market.fdv_usd is not None:
            maturity_parts.append(f"fully diluted valuation is {format_usd_amount(market.fdv_usd)} [CG-10]")
        if maturity_parts:
            lines.append("Valuation & Maturity: " + ", ".join(maturity_parts) + ".")
    else:
        lines.append("Market Telemetry: No active Solana DEX pool found on GeckoTerminal for this mint [SOL-01].")

    slot_clause = f" verified at slot {solana.solana_slot} [SOL-10]" if solana.solana_slot is not None else ""
    mint_auth_text = "mintAuthority is revoked [SOL-02]" if solana.mint_authority_revoked else "mintAuthority is active [SOL-02]"
    freeze_auth_text = (
        "freezeAuthority is revoked [SOL-03]" if solana.freeze_authority_revoked else "freezeAuthority is active [SOL-03]"
    )
    lines.append(
        f"On-Chain Mint Controls ({solana.token_program} [SOL-01]{slot_clause}): "
        f"{mint_auth_text}, and {freeze_auth_text}."
    )

    perm_text = (
        "permanentDelegate is active [SOL-06]"
        if solana.has_permanent_delegate
        else "permanentDelegate is absent [SOL-06]"
    )
    hook_text = (
        "transferHook is active [SOL-07]" if solana.has_transfer_hook else "transferHook is absent [SOL-07]"
    )
    state_text = (
        "defaultAccountState is frozen [SOL-08]"
        if solana.has_frozen_default_state
        else "defaultAccountState is initialized [SOL-08]"
    )
    nt_text = (
        "nonTransferable is active [SOL-09]"
        if solana.is_non_transferable
        else "nonTransferable is absent [SOL-09]"
    )
    lines.append(
        f"Token-2022 Extensions: {len(solana.dangerous_extensions)} dangerous extensions detected [SOL-04], "
        f"transfer fee is {solana.transfer_fee_bps} bps [SOL-05] ({solana.transfer_fee_bps / 100.0:.2f}% [SOL-05]), "
        f"{perm_text}, {hook_text}, {state_text}, and {nt_text}."
    )

    hc = solana.holder_concentration
    if hc.status == "verified" and hc.top1_pct is not None and hc.top10_pct is not None:
        lines.append(
            f"Holder Concentration: Top-1 account holds {hc.top1_pct:.2f}% [SOL-11] "
            f"and Top-10 accounts hold {hc.top10_pct:.2f}% [SOL-12]."
        )
    else:
        lines.append(
            f"Holder Concentration: Status is {hc.status} [SOL-11]; exact holder percentage intentionally withheld rather than estimated."
        )

    if red_flags:
        lines.append("Key Risk Findings: " + " | ".join(red_flags))
    else:
        lines.append("Key Risk Findings: No critical contract authority or extension red flags triggered [SOL-04].")

    lines.append("Attribution: Data provided by CoinGecko; On-chain data provided by GeckoTerminal.")
    return "\n".join(lines)


class GeckoShieldAgent:
    """End-to-end zero-hallucination forensic due-diligence orchestrator."""

    def __init__(
        self,
        coingecko_client: Optional[CoinGeckoClient] = None,
        solana_inspector: Optional[SolanaInspector] = None,
    ) -> None:
        self.cg = coingecko_client or CoinGeckoClient()
        self.sol = solana_inspector or SolanaInspector()

    def build_dossier_from_inputs(
        self,
        market: Optional[PoolMarketRecord],
        solana: SolanaMintInspection,
        ohlcv: Optional[list[dict[str, Any]]] = None,
        trades: Optional[list[dict[str, Any]]] = None,
    ) -> AuditDossier:
        """Pure deterministic dossier builder from pre-fetched market + Solana inspection records."""
        audited_at = utc_now_iso()
        dims, overall_risk, safety_score, risk_tier = compute_risk_scores(market, solana)
        ledger = build_evidence_ledger(
            market=market,
            solana=solana,
            dims=dims,
            overall_risk=overall_risk,
            safety_score=safety_score,
            risk_tier=risk_tier,
            audited_at_utc=audited_at,
        )
        red_flags = build_red_flags(market, solana)

        symbol = (
            (market.base_token_symbol if market else None)
            or solana.token_metadata_symbol
            or solana.mint[:6]
        )
        name = (
            (market.base_token_name if market else None)
            or solana.token_metadata_name
            or symbol
        )
        dex_name = market.dex_name if market else "Direct Mint Inspection"
        pool_name = market.pool_name if market else f"{symbol} (Mint Only)"

        memo = build_security_memo(
            symbol=symbol,
            name=name,
            mint=solana.mint,
            dex_name=dex_name,
            market=market,
            solana=solana,
            overall_risk=overall_risk,
            safety_score=safety_score,
            risk_tier=risk_tier,
            red_flags=red_flags,
        )
        grounding = verify_memo_grounding(memo, ledger)

        attestation_payload = {
            "version": "GeckoShield:v1",
            "mint": solana.mint,
            "pool_address": market.pool_address if market else None,
            "risk_tier": risk_tier,
            "safety_score": safety_score,
            "overall_risk_score": overall_risk,
            "solana_slot": solana.solana_slot,
            "evidence_hashes": {rec.id: rec.payload_sha256 for rec in ledger},
            "grounded_ok": grounding.grounded_ok,
        }
        attestation_sha256 = canonical_sha256(attestation_payload)

        sources = {solana.data_source}
        if market is not None:
            sources.add(market.data_source)
        if sources == {"live_api", "live_solana_rpc"} or sources == {"live_solana_rpc"}:
            data_source = "live_mainnet"
        elif "recorded_mainnet_snapshot" in sources:
            data_source = "recorded_mainnet_snapshot"
        elif "synthetic_fixture" in sources:
            data_source = "synthetic_fixture"
        else:
            data_source = ",".join(sorted(sources))

        return AuditDossier(
            mint=solana.mint,
            symbol=symbol,
            name=name,
            pool_address=market.pool_address if market else None,
            pool_name=pool_name,
            dex_name=dex_name,
            category=market.category if market else "direct_lookup",
            risk_tier=risk_tier,
            overall_risk_score=overall_risk,
            safety_score=safety_score,
            risk_dimensions=dims,
            red_flags=red_flags,
            market=market,
            solana=solana,
            ohlcv=ohlcv or [],
            trades=trades or [],
            evidence_ledger=ledger,
            security_memo=memo,
            grounding_verification=grounding,
            attestation_sha256=attestation_sha256,
            audited_at_utc=audited_at,
            data_source=data_source,
            attribution=default_attribution(),
        )

    def scan_long_tail_radar(
        self,
        trending_limit: int = 15,
        new_limit: int = 15,
        prefer_snapshot: bool = False,
    ) -> dict[str, Any]:
        """Fetch live trending + new Solana pools and batch-audit every mint in 1 Solana RPC call."""
        combined = self.cg.get_combined_longtail_pools(
            trending_limit=trending_limit,
            new_limit=new_limit,
            prefer_snapshot=prefer_snapshot,
        )
        pools: list[PoolMarketRecord] = combined["pools"]
        mints = [p.base_token_mint for p in pools]
        inspections = self.sol.inspect_mints_batch(mints, prefer_snapshot=prefer_snapshot)

        dossiers: list[AuditDossier] = []
        for pool in pools:
            insp = inspections[pool.base_token_mint]
            dossier = self.build_dossier_from_inputs(market=pool, solana=insp)
            dossiers.append(dossier)

        # Rank by overall risk descending, then wash turnover anomaly descending
        dossiers.sort(
            key=lambda d: (
                d.overall_risk_score,
                d.market.turnover_ratio_24h if d.market else 0.0,
            ),
            reverse=True,
        )

        tier_counts = {
            "CRITICAL_RUG_ALERT": 0,
            "HIGH_RISK": 0,
            "CAUTION": 0,
            "SAFE": 0,
        }
        t22_count = 0
        wash_anomaly_count = 0
        for d in dossiers:
            tier_counts[d.risk_tier] = tier_counts.get(d.risk_tier, 0) + 1
            if d.solana.is_token_2022:
                t22_count += 1
            if d.market and d.market.turnover_ratio_24h >= 10.0:
                wash_anomaly_count += 1

        sol_market_env = combined["sol_market"]
        return {
            "sol_market": sol_market_env.data,
            "sol_market_source_url": sol_market_env.source_url,
            "captured_at_utc": utc_now_iso(),
            "api_tier": self.cg.api_tier,
            "data_source": combined["data_source"],
            "summary": {
                "total_pools_audited": len(dossiers),
                "token_2022_count": t22_count,
                "spl_token_count": len(dossiers) - t22_count,
                "wash_anomaly_count": wash_anomaly_count,
                "tier_counts": tier_counts,
                "all_memos_grounded": all(d.grounding_verification.grounded_ok for d in dossiers),
            },
            "pools": [d.model_dump() for d in dossiers],
            "attribution": default_attribution(),
        }

    def audit_token(
        self,
        mint: str,
        include_ohlcv: bool = True,
        include_holders: bool = True,
        include_trades: bool = False,
        prefer_snapshot: bool = False,
        market_override: Optional[PoolMarketRecord] = None,
    ) -> AuditDossier:
        """Run a deep single-token forensic audit (CoinGecko + Solana RPC + Grounding Gate)."""
        market = market_override
        if market is None:
            pools_env = self.cg.get_token_pools(mint, limit=5, prefer_snapshot=prefer_snapshot)
            if pools_env.data:
                # Choose deepest liquidity pool as canonical pricing venue
                parsed = [PoolMarketRecord.model_validate(item) for item in pools_env.data]
                parsed.sort(key=lambda p: p.reserve_in_usd, reverse=True)
                market = parsed[0]

        solana = self.sol.inspect_mint(
            mint,
            include_holders=include_holders,
            prefer_snapshot=prefer_snapshot,
        )

        ohlcv: list[dict[str, Any]] = []
        trades: list[dict[str, Any]] = []
        if market is not None and market.pool_address:
            if include_ohlcv:
                ohlcv_env = self.cg.get_pool_ohlcv(
                    market.pool_address,
                    timeframe="hour",
                    limit=24,
                    prefer_snapshot=prefer_snapshot,
                )
                ohlcv = list(ohlcv_env.data or [])
            if include_trades:
                trades_env = self.cg.get_pool_trades(
                    market.pool_address,
                    limit=20,
                    prefer_snapshot=prefer_snapshot,
                )
                trades = list(trades_env.data or [])

        return self.build_dossier_from_inputs(
            market=market,
            solana=solana,
            ohlcv=ohlcv,
            trades=trades,
        )
