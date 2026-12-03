"""3-Tier CoinGecko & GeckoTerminal Solana On-Chain Data Adapter.

Tier 1: CoinGecko Analyst/Pro API (`COINGECKO_PRO_API_KEY` -> pro-api.coingecko.com/api/v3 + /onchain)
Tier 2: CoinGecko Demo API + GeckoTerminal v2 (`COINGECKO_DEMO_API_KEY` -> api.coingecko.com + api.geckoterminal.com)
Tier 3: Zero-key public CoinGecko v3 + GeckoTerminal v2
Fallback: Verified recorded Mainnet snapshot (`data/live_longtail_snapshot.json`) with explicit provenance.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

import httpx
from pydantic import BaseModel, Field

COINGECKO_PRO_MARKET_URL = "https://pro-api.coingecko.com/api/v3"
COINGECKO_PRO_ONCHAIN_URL = "https://pro-api.coingecko.com/api/v3/onchain"
COINGECKO_PUBLIC_MARKET_URL = "https://api.coingecko.com/api/v3"
GECKOTERMINAL_ONCHAIN_URL = "https://api.geckoterminal.com/api/v2"

ATTRIBUTION_COINGECKO = "Data provided by CoinGecko"
ATTRIBUTION_COINGECKO_URL = "https://www.coingecko.com/en/api"
ATTRIBUTION_GECKOTERMINAL = "On-chain data provided by GeckoTerminal"
ATTRIBUTION_GECKOTERMINAL_URL = "https://www.geckoterminal.com"


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def canonical_sha256(payload: Any) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _safe_float(val: Any, default: float = 0.0) -> float:
    if val is None or val == "":
        return default
    try:
        return float(val)
    except (TypeError, ValueError):
        return default


def _safe_optional_float(val: Any) -> Optional[float]:
    if val is None or val == "":
        return None
    try:
        return float(val)
    except (TypeError, ValueError):
        return None


def _safe_int(val: Any, default: int = 0) -> int:
    if val is None or val == "":
        return default
    try:
        return int(float(val))
    except (TypeError, ValueError):
        return default


def _parse_iso_age_hours(created_at: Optional[str], reference_iso: str) -> Optional[float]:
    if not created_at:
        return None
    try:
        created_dt = datetime.fromisoformat(created_at.replace("Z", "+00:00"))
        ref_dt = datetime.fromisoformat(reference_iso.replace("Z", "+00:00"))
        hours = (ref_dt - created_dt).total_seconds() / 3600.0
        return round(max(hours, 0.0), 2)
    except ValueError:
        return None


def _strip_solana_prefix(identifier: str) -> str:
    if identifier.startswith("solana_"):
        return identifier[len("solana_") :]
    return identifier


def default_attribution() -> dict[str, str]:
    return {
        "coingecko_text": ATTRIBUTION_COINGECKO,
        "coingecko_url": ATTRIBUTION_COINGECKO_URL,
        "geckoterminal_text": ATTRIBUTION_GECKOTERMINAL,
        "geckoterminal_url": ATTRIBUTION_GECKOTERMINAL_URL,
    }


class PoolMarketRecord(BaseModel):
    pool_address: str
    pool_name: str
    base_token_mint: str
    base_token_symbol: str
    base_token_name: str
    coingecko_coin_id: Optional[str] = None
    image_url: Optional[str] = None
    dex_id: str = "unknown"
    dex_name: str = "Unknown DEX"
    category: str = "trending"
    price_usd: float = 0.0
    quote_price_usd: Optional[float] = None
    fdv_usd: Optional[float] = None
    market_cap_usd: Optional[float] = None
    reserve_in_usd: float = 0.0
    volume_24h_usd: float = 0.0
    volume_1h_usd: float = 0.0
    price_change_24h_pct: float = 0.0
    price_change_1h_pct: float = 0.0
    tx_buys_24h: int = 0
    tx_sells_24h: int = 0
    tx_buyers_24h: int = 0
    tx_sellers_24h: int = 0
    unique_traders_24h: int = 0
    tx_total_24h: int = 0
    pool_created_at: Optional[str] = None
    pool_age_hours: Optional[float] = None
    turnover_ratio_24h: float = 0.0
    buy_sell_ratio_24h: float = 1.0
    tx_per_unique_trader_24h: float = 0.0
    fdv_to_liquidity_ratio: Optional[float] = None
    source_url: str = ""
    fetched_at_utc: str = ""
    payload_sha256: str = ""
    data_source: str = "live_api"
    api_tier: str = "public_zero_key"


class OhlcvCandle(BaseModel):
    timestamp: int
    open: float
    high: float
    low: float
    close: float
    volume: float


class TradeRecord(BaseModel):
    tx_hash: str
    kind: str
    volume_in_usd: float
    price_usd: float
    block_timestamp: str
    from_address: str = ""


class ApiFetchEnvelope(BaseModel):
    data: Any
    source_url: str
    fetched_at_utc: str
    payload_sha256: str
    data_source: str = "live_api"
    api_tier: str = "public_zero_key"
    attribution: dict[str, str] = Field(default_factory=default_attribution)
    warning: Optional[str] = None


def parse_gecko_pools_payload(
    payload: dict[str, Any],
    category: str,
    source_url: str,
    fetched_at_utc: str,
    data_source: str,
    api_tier: str,
    limit: Optional[int] = None,
) -> list[PoolMarketRecord]:
    """Parse CoinGecko Onchain / GeckoTerminal v2 JSON:API pool payloads cleanly."""
    payload_hash = canonical_sha256(payload)
    included_tokens: dict[str, dict[str, Any]] = {}
    included_dexes: dict[str, dict[str, Any]] = {}

    for item in payload.get("included", []) or []:
        item_type = item.get("type")
        item_id = item.get("id", "")
        if item_type == "token":
            included_tokens[item_id] = item.get("attributes", {}) or {}
        elif item_type == "dex":
            included_dexes[item_id] = item.get("attributes", {}) or {}

    records: list[PoolMarketRecord] = []
    raw_pools = payload.get("data", []) or []
    if isinstance(raw_pools, dict):
        raw_pools = [raw_pools]

    for pool in raw_pools:
        attrs = pool.get("attributes", {}) or {}
        rels = pool.get("relationships", {}) or {}

        base_rel_id = (rels.get("base_token", {}) or {}).get("data", {}).get("id", "")
        dex_rel_id = (rels.get("dex", {}) or {}).get("data", {}).get("id", "")

        base_mint = _strip_solana_prefix(base_rel_id)
        if not base_mint:
            continue

        token_meta = included_tokens.get(base_rel_id, {})
        dex_meta = included_dexes.get(dex_rel_id, {})

        pool_name = str(attrs.get("name") or f"{token_meta.get('symbol', 'UNKNOWN')} / SOL")
        symbol = str(token_meta.get("symbol") or pool_name.split("/")[0].strip())
        token_name = str(token_meta.get("name") or symbol)

        price_usd = _safe_float(attrs.get("base_token_price_usd"), 0.0)
        quote_price_usd = _safe_optional_float(attrs.get("quote_token_price_usd"))
        fdv_usd = _safe_optional_float(attrs.get("fdv_usd"))
        market_cap_usd = _safe_optional_float(attrs.get("market_cap_usd"))
        reserve_usd = _safe_float(attrs.get("reserve_in_usd"), 0.0)

        vol_map = attrs.get("volume_usd", {}) or {}
        vol_24h = _safe_float(vol_map.get("h24"), 0.0)
        vol_1h = _safe_float(vol_map.get("h1"), 0.0)

        chg_map = attrs.get("price_change_percentage", {}) or {}
        chg_24h = _safe_float(chg_map.get("h24"), 0.0)
        chg_1h = _safe_float(chg_map.get("h1"), 0.0)

        tx_map = (attrs.get("transactions", {}) or {}).get("h24", {}) or {}
        buys = _safe_int(tx_map.get("buys"), 0)
        sells = _safe_int(tx_map.get("sells"), 0)
        buyers = _safe_int(tx_map.get("buyers"), 0)
        sellers = _safe_int(tx_map.get("sellers"), 0)
        tx_total = buys + sells
        unique_traders = _safe_int(tx_map.get("unique_traders"), 0)
        if unique_traders <= 0 and (buyers > 0 or sellers > 0):
            unique_traders = max(buyers, sellers)

        turnover = round(vol_24h / reserve_usd, 3) if reserve_usd > 0 else 0.0
        buy_sell_ratio = round(buys / sells, 3) if sells > 0 else (float(buys) if buys > 0 else 1.0)
        tx_per_trader = round(tx_total / unique_traders, 3) if unique_traders > 0 else 0.0
        fdv_to_liq = round(fdv_usd / reserve_usd, 3) if (fdv_usd is not None and reserve_usd > 0) else None

        created_at = attrs.get("pool_created_at")
        age_hours = _parse_iso_age_hours(created_at, fetched_at_utc)

        pool_address = str(attrs.get("address") or _strip_solana_prefix(pool.get("id", "")))
        records.append(
            PoolMarketRecord(
                pool_address=pool_address,
                pool_name=pool_name,
                base_token_mint=base_mint,
                base_token_symbol=symbol,
                base_token_name=token_name,
                coingecko_coin_id=token_meta.get("coingecko_coin_id"),
                image_url=token_meta.get("image_url"),
                dex_id=str(dex_rel_id or "unknown"),
                dex_name=str(dex_meta.get("name") or dex_rel_id or "Unknown DEX"),
                category=category,
                price_usd=price_usd,
                quote_price_usd=quote_price_usd,
                fdv_usd=fdv_usd,
                market_cap_usd=market_cap_usd,
                reserve_in_usd=round(reserve_usd, 2),
                volume_24h_usd=round(vol_24h, 2),
                volume_1h_usd=round(vol_1h, 2),
                price_change_24h_pct=round(chg_24h, 3),
                price_change_1h_pct=round(chg_1h, 3),
                tx_buys_24h=buys,
                tx_sells_24h=sells,
                tx_buyers_24h=buyers,
                tx_sellers_24h=sellers,
                unique_traders_24h=unique_traders,
                tx_total_24h=tx_total,
                pool_created_at=created_at,
                pool_age_hours=age_hours,
                turnover_ratio_24h=turnover,
                buy_sell_ratio_24h=buy_sell_ratio,
                tx_per_unique_trader_24h=tx_per_trader,
                fdv_to_liquidity_ratio=fdv_to_liq,
                source_url=source_url,
                fetched_at_utc=fetched_at_utc,
                payload_sha256=payload_hash,
                data_source=data_source,
                api_tier=api_tier,
            )
        )
        if limit is not None and len(records) >= limit:
            break

    return records


class CoinGeckoClient:
    """Rate-paced 3-tier CoinGecko / GeckoTerminal client with verified snapshot fallback."""

    def __init__(
        self,
        pro_api_key: Optional[str] = None,
        demo_api_key: Optional[str] = None,
        snapshot_path: Optional[Path] = None,
        min_interval_sec: float = 0.35,
        max_retries: int = 2,
        timeout_sec: float = 15.0,
        http_client: Optional[httpx.Client] = None,
    ) -> None:
        self.pro_api_key = (pro_api_key if pro_api_key is not None else os.getenv("COINGECKO_PRO_API_KEY", "")).strip()
        self.demo_api_key = (
            demo_api_key if demo_api_key is not None else os.getenv("COINGECKO_DEMO_API_KEY", "")
        ).strip()
        self.min_interval_sec = max(0.0, float(min_interval_sec))
        self.max_retries = max(0, int(max_retries))
        self.timeout_sec = float(timeout_sec)

        if snapshot_path is None:
            repo_root = Path(__file__).resolve().parents[2]
            snapshot_path = repo_root / "data" / "live_longtail_snapshot.json"
        self.snapshot_path = Path(snapshot_path)

        self._owns_client = http_client is None
        self._client = http_client or httpx.Client(timeout=self.timeout_sec, headers={"Accept": "application/json"})
        self._rate_lock = threading.Lock()
        self._last_request_ts = 0.0
        self._snapshot_cache: Optional[dict[str, Any]] = None

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    @property
    def api_tier(self) -> str:
        if self.pro_api_key:
            return "pro_analyst"
        if self.demo_api_key:
            return "demo_hybrid"
        return "public_zero_key"

    @property
    def market_base_url(self) -> str:
        if self.pro_api_key:
            return COINGECKO_PRO_MARKET_URL
        return COINGECKO_PUBLIC_MARKET_URL

    @property
    def onchain_base_url(self) -> str:
        if self.pro_api_key:
            return COINGECKO_PRO_ONCHAIN_URL
        return GECKOTERMINAL_ONCHAIN_URL

    def _market_headers(self) -> dict[str, str]:
        headers = {"Accept": "application/json"}
        if self.pro_api_key:
            headers["x-cg-pro-api-key"] = self.pro_api_key
        elif self.demo_api_key:
            headers["x-cg-demo-api-key"] = self.demo_api_key
        return headers

    def _onchain_headers(self) -> dict[str, str]:
        headers = {"Accept": "application/json"}
        if self.pro_api_key:
            headers["x-cg-pro-api-key"] = self.pro_api_key
        return headers

    def _pace(self) -> None:
        if self.min_interval_sec <= 0:
            return
        with self._rate_lock:
            now = time.monotonic()
            elapsed = now - self._last_request_ts
            if elapsed < self.min_interval_sec:
                time.sleep(self.min_interval_sec - elapsed)
            self._last_request_ts = time.monotonic()

    def _load_snapshot(self) -> Optional[dict[str, Any]]:
        if self._snapshot_cache is not None:
            return self._snapshot_cache
        if not self.snapshot_path.exists():
            return None
        try:
            self._snapshot_cache = json.loads(self.snapshot_path.read_text(encoding="utf-8"))
            return self._snapshot_cache
        except (OSError, json.JSONDecodeError):
            return None

    def invalidate_snapshot_cache(self) -> None:
        self._snapshot_cache = None

    def _request_json(
        self,
        url: str,
        params: Optional[dict[str, Any]] = None,
        headers: Optional[dict[str, str]] = None,
    ) -> tuple[dict[str, Any], str, str, str]:
        """Perform a paced GET request with bounded HTTP 429 retry."""
        last_error: Optional[Exception] = None
        for attempt in range(self.max_retries + 1):
            self._pace()
            try:
                resp = self._client.get(url, params=params, headers=headers)
                if resp.status_code == 200:
                    payload = resp.json()
                    fetched_at = utc_now_iso()
                    return payload, str(resp.url), fetched_at, canonical_sha256(payload)
                if resp.status_code == 429 and attempt < self.max_retries:
                    retry_after_hdr = resp.headers.get("retry-after", "0")
                    try:
                        retry_after = float(retry_after_hdr)
                    except ValueError:
                        retry_after = 0.0
                    sleep_sec = max(retry_after, min(1.8 * (attempt + 1), 4.5))
                    if self.min_interval_sec > 0:
                        time.sleep(sleep_sec)
                    last_error = httpx.HTTPStatusError(
                        f"HTTP 429 rate limited at {url}", request=resp.request, response=resp
                    )
                    continue
                resp.raise_for_status()
            except Exception as exc:  # noqa: BLE001
                last_error = exc
                if attempt < self.max_retries and self.min_interval_sec > 0:
                    time.sleep(0.8 * (attempt + 1))
        raise RuntimeError(f"CoinGecko/GeckoTerminal upstream failed for {url}: {last_error}")

    def _snapshot_envelope(self, section_key: str, default_url: str, warning: str) -> Optional[ApiFetchEnvelope]:
        snap = self._load_snapshot()
        if not snap:
            return None
        section = snap.get(section_key)
        if not section:
            return None
        return ApiFetchEnvelope(
            data=section.get("data"),
            source_url=section.get("source_url", default_url),
            fetched_at_utc=section.get("fetched_at_utc", snap.get("captured_at_utc", utc_now_iso())),
            payload_sha256=section.get("payload_sha256", canonical_sha256(section.get("data"))),
            data_source="recorded_mainnet_snapshot",
            api_tier=self.api_tier,
            warning=warning,
        )

    def get_sol_market_summary(self, prefer_snapshot: bool = False) -> ApiFetchEnvelope:
        url = f"{self.market_base_url}/simple/price"
        params = {
            "ids": "solana",
            "vs_currencies": "usd",
            "include_24hr_vol": "true",
            "include_24hr_change": "true",
        }
        if prefer_snapshot:
            env = self._snapshot_envelope("sol_market", url, "Serving verified recorded Mainnet snapshot.")
            if env is not None:
                return env

        try:
            payload, final_url, fetched_at, sha = self._request_json(
                url, params=params, headers=self._market_headers()
            )
            sol = payload.get("solana", {}) or {}
            parsed = {
                "symbol": "SOL",
                "price_usd": round(_safe_float(sol.get("usd"), 0.0), 4),
                "volume_24h_usd": round(_safe_float(sol.get("usd_24h_vol"), 0.0), 2),
                "change_24h_pct": round(_safe_float(sol.get("usd_24h_change"), 0.0), 3),
                "raw": payload,
            }
            return ApiFetchEnvelope(
                data=parsed,
                source_url=final_url,
                fetched_at_utc=fetched_at,
                payload_sha256=sha,
                data_source="live_api",
                api_tier=self.api_tier,
            )
        except Exception as exc:  # noqa: BLE001
            env = self._snapshot_envelope("sol_market", url, f"Upstream fallback ({exc})")
            if env is not None:
                return env
            raise

    def get_trending_coins(self, prefer_snapshot: bool = False) -> ApiFetchEnvelope:
        url = f"{self.market_base_url}/search/trending"
        if prefer_snapshot:
            env = self._snapshot_envelope("trending_coins", url, "Serving verified recorded Mainnet snapshot.")
            if env is not None:
                return env

        try:
            payload, final_url, fetched_at, sha = self._request_json(url, headers=self._market_headers())
            coins = []
            for entry in (payload.get("coins", []) or [])[:10]:
                item = entry.get("item", {}) or {}
                coins.append(
                    {
                        "id": item.get("id", ""),
                        "name": item.get("name", ""),
                        "symbol": item.get("symbol", ""),
                        "market_cap_rank": item.get("market_cap_rank"),
                        "score": item.get("score"),
                        "price_btc": item.get("price_btc"),
                    }
                )
            return ApiFetchEnvelope(
                data=coins,
                source_url=final_url,
                fetched_at_utc=fetched_at,
                payload_sha256=sha,
                data_source="live_api",
                api_tier=self.api_tier,
            )
        except Exception as exc:  # noqa: BLE001
            env = self._snapshot_envelope("trending_coins", url, f"Upstream fallback ({exc})")
            if env is not None:
                return env
            raise

    def get_solana_trending_pools(
        self, page: int = 1, limit: int = 15, prefer_snapshot: bool = False
    ) -> ApiFetchEnvelope:
        url = f"{self.onchain_base_url}/networks/solana/trending_pools"
        params = {"include": "base_token,dex", "page": str(page)}
        if prefer_snapshot:
            env = self._snapshot_pools_envelope("trending_pools", url, limit, "Serving verified recorded Mainnet snapshot.")
            if env is not None:
                return env

        try:
            payload, final_url, fetched_at, sha = self._request_json(
                url, params=params, headers=self._onchain_headers()
            )
            pools = parse_gecko_pools_payload(
                payload=payload,
                category="trending",
                source_url=final_url,
                fetched_at_utc=fetched_at,
                data_source="live_api",
                api_tier=self.api_tier,
                limit=limit,
            )
            return ApiFetchEnvelope(
                data=[p.model_dump() for p in pools],
                source_url=final_url,
                fetched_at_utc=fetched_at,
                payload_sha256=sha,
                data_source="live_api",
                api_tier=self.api_tier,
            )
        except Exception as exc:  # noqa: BLE001
            env = self._snapshot_pools_envelope("trending_pools", url, limit, f"Upstream fallback ({exc})")
            if env is not None:
                return env
            raise

    def get_solana_new_pools(
        self, page: int = 1, limit: int = 15, prefer_snapshot: bool = False
    ) -> ApiFetchEnvelope:
        url = f"{self.onchain_base_url}/networks/solana/new_pools"
        params = {"include": "base_token,dex", "page": str(page)}
        if prefer_snapshot:
            env = self._snapshot_pools_envelope("new_pools", url, limit, "Serving verified recorded Mainnet snapshot.")
            if env is not None:
                return env

        try:
            payload, final_url, fetched_at, sha = self._request_json(
                url, params=params, headers=self._onchain_headers()
            )
            pools = parse_gecko_pools_payload(
                payload=payload,
                category="new",
                source_url=final_url,
                fetched_at_utc=fetched_at,
                data_source="live_api",
                api_tier=self.api_tier,
                limit=limit,
            )
            return ApiFetchEnvelope(
                data=[p.model_dump() for p in pools],
                source_url=final_url,
                fetched_at_utc=fetched_at,
                payload_sha256=sha,
                data_source="live_api",
                api_tier=self.api_tier,
            )
        except Exception as exc:  # noqa: BLE001
            env = self._snapshot_pools_envelope("new_pools", url, limit, f"Upstream fallback ({exc})")
            if env is not None:
                return env
            raise

    def _snapshot_pools_envelope(
        self, section_key: str, default_url: str, limit: int, warning: str
    ) -> Optional[ApiFetchEnvelope]:
        snap = self._load_snapshot()
        if not snap:
            return None
        section = snap.get(section_key)
        if not section:
            return None
        items = list(section.get("data", []))[:limit]
        patched_items = []
        for item in items:
            copy = dict(item)
            copy["data_source"] = "recorded_mainnet_snapshot"
            patched_items.append(copy)
        return ApiFetchEnvelope(
            data=patched_items,
            source_url=section.get("source_url", default_url),
            fetched_at_utc=section.get("fetched_at_utc", snap.get("captured_at_utc", utc_now_iso())),
            payload_sha256=section.get("payload_sha256", canonical_sha256(patched_items)),
            data_source="recorded_mainnet_snapshot",
            api_tier=self.api_tier,
            warning=warning,
        )

    def get_token_pools(
        self, mint: str, limit: int = 5, prefer_snapshot: bool = False
    ) -> ApiFetchEnvelope:
        url = f"{self.onchain_base_url}/networks/solana/tokens/{mint}/pools"
        params = {"include": "base_token,dex"}
        if prefer_snapshot:
            snap_pool = self._find_pool_in_snapshot(mint)
            if snap_pool is not None:
                return ApiFetchEnvelope(
                    data=[snap_pool],
                    source_url=snap_pool.get("source_url", url),
                    fetched_at_utc=snap_pool.get("fetched_at_utc", utc_now_iso()),
                    payload_sha256=snap_pool.get("payload_sha256", canonical_sha256(snap_pool)),
                    data_source="recorded_mainnet_snapshot",
                    api_tier=self.api_tier,
                    warning="Serving verified recorded Mainnet snapshot for token pool.",
                )

        try:
            payload, final_url, fetched_at, sha = self._request_json(
                url, params=params, headers=self._onchain_headers()
            )
            pools = parse_gecko_pools_payload(
                payload=payload,
                category="direct_lookup",
                source_url=final_url,
                fetched_at_utc=fetched_at,
                data_source="live_api",
                api_tier=self.api_tier,
                limit=limit,
            )
            return ApiFetchEnvelope(
                data=[p.model_dump() for p in pools],
                source_url=final_url,
                fetched_at_utc=fetched_at,
                payload_sha256=sha,
                data_source="live_api",
                api_tier=self.api_tier,
            )
        except Exception as exc:  # noqa: BLE001
            snap_pool = self._find_pool_in_snapshot(mint)
            if snap_pool is not None:
                return ApiFetchEnvelope(
                    data=[snap_pool],
                    source_url=snap_pool.get("source_url", url),
                    fetched_at_utc=snap_pool.get("fetched_at_utc", utc_now_iso()),
                    payload_sha256=snap_pool.get("payload_sha256", canonical_sha256(snap_pool)),
                    data_source="recorded_mainnet_snapshot",
                    api_tier=self.api_tier,
                    warning=f"Upstream fallback ({exc})",
                )
            return ApiFetchEnvelope(
                data=[],
                source_url=url,
                fetched_at_utc=utc_now_iso(),
                payload_sha256=canonical_sha256({"mint": mint, "pools": []}),
                data_source="unavailable",
                api_tier=self.api_tier,
                warning=f"Pool lookup unavailable: {exc}",
            )

    def _find_pool_in_snapshot(self, mint: str) -> Optional[dict[str, Any]]:
        snap = self._load_snapshot()
        if not snap:
            return None
        for key in ("trending_pools", "new_pools"):
            section = snap.get(key) or {}
            for item in section.get("data", []) or []:
                if item.get("base_token_mint") == mint:
                    copy = dict(item)
                    copy["data_source"] = "recorded_mainnet_snapshot"
                    return copy
        return None

    def get_pool_ohlcv(
        self,
        pool_address: str,
        timeframe: str = "hour",
        limit: int = 24,
        prefer_snapshot: bool = False,
    ) -> ApiFetchEnvelope:
        url = f"{self.onchain_base_url}/networks/solana/pools/{pool_address}/ohlcv/{timeframe}"
        params = {"limit": str(limit)}
        if prefer_snapshot:
            snap_ohlcv = self._find_ohlcv_in_snapshot(pool_address)
            if snap_ohlcv is not None:
                return snap_ohlcv

        try:
            payload, final_url, fetched_at, sha = self._request_json(
                url, params=params, headers=self._onchain_headers()
            )
            raw_list = (((payload.get("data") or {}).get("attributes") or {}).get("ohlcv_list")) or []
            candles = [
                OhlcvCandle(
                    timestamp=int(row[0]),
                    open=float(row[1]),
                    high=float(row[2]),
                    low=float(row[3]),
                    close=float(row[4]),
                    volume=float(row[5]),
                ).model_dump()
                for row in raw_list
                if isinstance(row, list) and len(row) >= 6
            ]
            return ApiFetchEnvelope(
                data=candles,
                source_url=final_url,
                fetched_at_utc=fetched_at,
                payload_sha256=sha,
                data_source="live_api",
                api_tier=self.api_tier,
            )
        except Exception as exc:  # noqa: BLE001
            snap_ohlcv = self._find_ohlcv_in_snapshot(pool_address)
            if snap_ohlcv is not None:
                snap_ohlcv.warning = f"Upstream fallback ({exc})"
                return snap_ohlcv
            return ApiFetchEnvelope(
                data=[],
                source_url=url,
                fetched_at_utc=utc_now_iso(),
                payload_sha256=canonical_sha256({"pool": pool_address, "ohlcv": []}),
                data_source="unavailable",
                api_tier=self.api_tier,
                warning=f"OHLCV unavailable: {exc}",
            )

    def _find_ohlcv_in_snapshot(self, pool_address: str) -> Optional[ApiFetchEnvelope]:
        snap = self._load_snapshot()
        if not snap:
            return None
        ohlcv_map = snap.get("pool_ohlcv", {}) or {}
        entry = ohlcv_map.get(pool_address)
        if not entry:
            return None
        return ApiFetchEnvelope(
            data=entry.get("data", []),
            source_url=entry.get("source_url", ""),
            fetched_at_utc=entry.get("fetched_at_utc", snap.get("captured_at_utc", utc_now_iso())),
            payload_sha256=entry.get("payload_sha256", canonical_sha256(entry.get("data", []))),
            data_source="recorded_mainnet_snapshot",
            api_tier=self.api_tier,
            warning="Serving verified recorded Mainnet OHLCV snapshot.",
        )

    def get_pool_trades(
        self, pool_address: str, limit: int = 20, prefer_snapshot: bool = False
    ) -> ApiFetchEnvelope:
        url = f"{self.onchain_base_url}/networks/solana/pools/{pool_address}/trades"
        if prefer_snapshot:
            snap_trades = self._find_trades_in_snapshot(pool_address)
            if snap_trades is not None:
                return snap_trades

        try:
            payload, final_url, fetched_at, sha = self._request_json(url, headers=self._onchain_headers())
            trades = []
            for row in (payload.get("data", []) or [])[:limit]:
                attrs = row.get("attributes", {}) or {}
                trades.append(
                    TradeRecord(
                        tx_hash=str(attrs.get("tx_hash", "")),
                        kind=str(attrs.get("kind", "unknown")),
                        volume_in_usd=round(_safe_float(attrs.get("volume_in_usd"), 0.0), 4),
                        price_usd=_safe_float(
                            attrs.get("price_to_in_usd") or attrs.get("price_from_in_usd"), 0.0
                        ),
                        block_timestamp=str(attrs.get("block_timestamp", "")),
                        from_address=str(attrs.get("tx_from_address", "")),
                    ).model_dump()
                )
            return ApiFetchEnvelope(
                data=trades,
                source_url=final_url,
                fetched_at_utc=fetched_at,
                payload_sha256=sha,
                data_source="live_api",
                api_tier=self.api_tier,
            )
        except Exception as exc:  # noqa: BLE001
            snap_trades = self._find_trades_in_snapshot(pool_address)
            if snap_trades is not None:
                snap_trades.warning = f"Upstream fallback ({exc})"
                return snap_trades
            return ApiFetchEnvelope(
                data=[],
                source_url=url,
                fetched_at_utc=utc_now_iso(),
                payload_sha256=canonical_sha256({"pool": pool_address, "trades": []}),
                data_source="unavailable",
                api_tier=self.api_tier,
                warning=f"Pool trades unavailable: {exc}",
            )

    def _find_trades_in_snapshot(self, pool_address: str) -> Optional[ApiFetchEnvelope]:
        snap = self._load_snapshot()
        if not snap:
            return None
        trades_map = snap.get("pool_trades", {}) or {}
        entry = trades_map.get(pool_address)
        if not entry:
            return None
        return ApiFetchEnvelope(
            data=entry.get("data", []),
            source_url=entry.get("source_url", ""),
            fetched_at_utc=entry.get("fetched_at_utc", snap.get("captured_at_utc", utc_now_iso())),
            payload_sha256=entry.get("payload_sha256", canonical_sha256(entry.get("data", []))),
            data_source="recorded_mainnet_snapshot",
            api_tier=self.api_tier,
            warning="Serving verified recorded Mainnet trades snapshot.",
        )

    def get_combined_longtail_pools(
        self,
        trending_limit: int = 15,
        new_limit: int = 15,
        prefer_snapshot: bool = False,
    ) -> dict[str, Any]:
        """Fetch trending + newly launched Solana pools and deduplicate by base_token_mint."""
        sol_env = self.get_sol_market_summary(prefer_snapshot=prefer_snapshot)
        trending_env = self.get_solana_trending_pools(page=1, limit=trending_limit, prefer_snapshot=prefer_snapshot)
        new_env = self.get_solana_new_pools(page=1, limit=new_limit, prefer_snapshot=prefer_snapshot)

        seen: dict[str, PoolMarketRecord] = {}
        ordered_mints: list[str] = []

        for raw in list(trending_env.data) + list(new_env.data):
            rec = PoolMarketRecord.model_validate(raw)
            existing = seen.get(rec.base_token_mint)
            if existing is None:
                seen[rec.base_token_mint] = rec
                ordered_mints.append(rec.base_token_mint)
            elif rec.reserve_in_usd > existing.reserve_in_usd:
                # Preserve category if already trending
                if existing.category == "trending":
                    rec.category = "trending"
                seen[rec.base_token_mint] = rec

        pools = [seen[m] for m in ordered_mints]
        data_sources = {sol_env.data_source, trending_env.data_source, new_env.data_source}
        overall_source = "live_api" if data_sources == {"live_api"} else (
            "recorded_mainnet_snapshot" if "recorded_mainnet_snapshot" in data_sources else "mixed"
        )
        return {
            "sol_market": sol_env,
            "trending_envelope": trending_env,
            "new_envelope": new_env,
            "pools": pools,
            "data_source": overall_source,
            "api_tier": self.api_tier,
            "attribution": default_attribution(),
        }
