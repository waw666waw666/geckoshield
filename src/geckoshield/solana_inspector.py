"""Solana Mainnet SPL Token & Token-2022 Security Inspector.

Uses batched `getMultipleAccounts` (1 RPC call for 20-100 mints) to avoid public RPC 429s,
and rate-paced `getTokenLargestAccounts` for deep single-mint holder concentration checks.
Never fabricates holder percentages when public RPC rate-limits.
"""

from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path
from typing import Any, Optional

import httpx
from pydantic import BaseModel, Field

from .coingecko_client import canonical_sha256, utc_now_iso

SPL_TOKEN_PROGRAM_ID = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
TOKEN_2022_PROGRAM_ID = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"
MEMO_PROGRAM_ID = "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr"
DEFAULT_SOLANA_RPC_URL = "https://api.mainnet-beta.solana.com"

BENIGN_EXTENSIONS = {
    "metadataPointer",
    "tokenMetadata",
    "groupPointer",
    "groupMemberPointer",
    "tokenGroup",
    "tokenGroupMember",
}


class ExtensionFinding(BaseModel):
    extension: str
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW, BENIGN
    risk_points: int = 0
    summary: str
    details: dict[str, Any] = Field(default_factory=dict)


class HolderConcentration(BaseModel):
    status: str = "skipped"  # verified, rpc_rate_limited, skipped, unavailable
    top1_pct: Optional[float] = None
    top5_pct: Optional[float] = None
    top10_pct: Optional[float] = None
    largest_accounts_checked: int = 0
    solana_slot: Optional[int] = None
    payload_sha256: Optional[str] = None
    note: str = ""


class SolanaMintInspection(BaseModel):
    mint: str
    exists: bool = True
    token_program: str = "UNKNOWN"  # SPL_TOKEN, TOKEN_2022, UNKNOWN
    owner_program_id: str = ""
    is_token_2022: bool = False
    decimals: int = 0
    supply_raw: str = "0"
    supply_ui: float = 0.0
    is_initialized: bool = False
    mint_authority: Optional[str] = None
    freeze_authority: Optional[str] = None
    mint_authority_revoked: bool = True
    freeze_authority_revoked: bool = True
    extensions: list[ExtensionFinding] = Field(default_factory=list)
    dangerous_extensions: list[str] = Field(default_factory=list)
    transfer_fee_bps: int = 0
    transfer_fee_authority_active: bool = False
    transfer_fee_config_authority: Optional[str] = None
    has_permanent_delegate: bool = False
    permanent_delegate_address: Optional[str] = None
    has_transfer_hook: bool = False
    transfer_hook_program_id: Optional[str] = None
    has_frozen_default_state: bool = False
    has_mint_close_authority: bool = False
    is_non_transferable: bool = False
    token_metadata_name: Optional[str] = None
    token_metadata_symbol: Optional[str] = None
    holder_concentration: HolderConcentration = Field(default_factory=HolderConcentration)
    solana_slot: Optional[int] = None
    rpc_endpoint: str = DEFAULT_SOLANA_RPC_URL
    fetched_at_utc: str = ""
    payload_sha256: str = ""
    data_source: str = "live_solana_rpc"


def classify_token2022_extensions(raw_extensions: list[dict[str, Any]] | None) -> tuple[list[ExtensionFinding], dict[str, Any]]:
    """Inspect Token-2022 parsed extensions and score security vectors deterministically."""
    findings: list[ExtensionFinding] = []
    flags: dict[str, Any] = {
        "dangerous_extensions": [],
        "transfer_fee_bps": 0,
        "transfer_fee_authority_active": False,
        "transfer_fee_config_authority": None,
        "has_permanent_delegate": False,
        "permanent_delegate_address": None,
        "has_transfer_hook": False,
        "transfer_hook_program_id": None,
        "has_frozen_default_state": False,
        "has_mint_close_authority": False,
        "is_non_transferable": False,
        "token_metadata_name": None,
        "token_metadata_symbol": None,
    }

    for entry in raw_extensions or []:
        ext_name = str(entry.get("extension") or "unknown")
        state = entry.get("state") or {}
        if not isinstance(state, dict):
            state = {"raw": state}

        if ext_name == "permanentDelegate":
            delegate = state.get("delegate")
            if delegate:
                flags["has_permanent_delegate"] = True
                flags["permanent_delegate_address"] = str(delegate)
                flags["dangerous_extensions"].append(ext_name)
                findings.append(
                    ExtensionFinding(
                        extension=ext_name,
                        severity="CRITICAL",
                        risk_points=65,
                        summary=(
                            f"Active permanentDelegate ({delegate}) can unilaterally burn or seize "
                            "tokens from any holder wallet."
                        ),
                        details=state,
                    )
                )
            else:
                findings.append(
                    ExtensionFinding(
                        extension=ext_name,
                        severity="BENIGN",
                        risk_points=0,
                        summary="permanentDelegate extension declared with null (revoked) delegate.",
                        details=state,
                    )
                )

        elif ext_name == "transferHook":
            prog_id = state.get("programId")
            hook_auth = state.get("authority")
            if prog_id:
                flags["has_transfer_hook"] = True
                flags["transfer_hook_program_id"] = str(prog_id)
                flags["dangerous_extensions"].append(ext_name)
                findings.append(
                    ExtensionFinding(
                        extension=ext_name,
                        severity="HIGH",
                        risk_points=45,
                        summary=(
                            f"Active transferHook program ({prog_id}) executes arbitrary external logic "
                            "on every transfer (dynamic honeypot / sell-block risk)."
                        ),
                        details=state,
                    )
                )
            elif hook_auth:
                flags["has_transfer_hook"] = True
                flags["dangerous_extensions"].append(ext_name)
                findings.append(
                    ExtensionFinding(
                        extension=ext_name,
                        severity="HIGH",
                        risk_points=35,
                        summary=(
                            f"Mutable transferHook authority ({hook_auth}) can attach an arbitrary "
                            "external program at any time."
                        ),
                        details=state,
                    )
                )
            else:
                findings.append(
                    ExtensionFinding(
                        extension=ext_name,
                        severity="BENIGN",
                        risk_points=0,
                        summary="transferHook extension present with null programId and null authority.",
                        details=state,
                    )
                )

        elif ext_name == "transferFeeConfig":
            newer = state.get("newerTransferFee") or {}
            older = state.get("olderTransferFee") or {}
            newer_bps = int(newer.get("transferFeeBasisPoints") or 0)
            older_bps = int(older.get("transferFeeBasisPoints") or 0)
            bps = max(newer_bps, older_bps)
            fee_auth = state.get("transferFeeConfigAuthority")
            flags["transfer_fee_bps"] = bps
            flags["transfer_fee_authority_active"] = bool(fee_auth)
            flags["transfer_fee_config_authority"] = str(fee_auth) if fee_auth else None

            pct = bps / 100.0
            if bps > 1000:
                flags["dangerous_extensions"].append(ext_name)
                findings.append(
                    ExtensionFinding(
                        extension=ext_name,
                        severity="CRITICAL",
                        risk_points=60,
                        summary=(
                            f"Predatory transferFeeConfig of {bps} bps ({pct:.2f}%)"
                            + (f" with mutable authority ({fee_auth})." if fee_auth else " (immutable).")
                        ),
                        details=state,
                    )
                )
            elif bps > 500:
                flags["dangerous_extensions"].append(ext_name)
                pts = 50 if fee_auth else 40
                findings.append(
                    ExtensionFinding(
                        extension=ext_name,
                        severity="HIGH",
                        risk_points=pts,
                        summary=(
                            f"High transferFeeConfig of {bps} bps ({pct:.2f}%)"
                            + (f" with mutable authority ({fee_auth})." if fee_auth else " (immutable).")
                        ),
                        details=state,
                    )
                )
            elif bps > 0 and fee_auth:
                flags["dangerous_extensions"].append(ext_name)
                findings.append(
                    ExtensionFinding(
                        extension=ext_name,
                        severity="MEDIUM",
                        risk_points=25,
                        summary=(
                            f"Active transferFeeConfig of {bps} bps ({pct:.2f}%) with mutable "
                            f"transferFeeConfigAuthority ({fee_auth}) able to raise fees up to 100%."
                        ),
                        details=state,
                    )
                )
            elif fee_auth:
                flags["dangerous_extensions"].append(ext_name)
                findings.append(
                    ExtensionFinding(
                        extension=ext_name,
                        severity="MEDIUM",
                        risk_points=20,
                        summary=(
                            f"transferFeeConfig currently 0 bps, but mutable transferFeeConfigAuthority "
                            f"({fee_auth}) can activate fees later."
                        ),
                        details=state,
                    )
                )
            elif bps > 0:
                findings.append(
                    ExtensionFinding(
                        extension=ext_name,
                        severity="LOW",
                        risk_points=10,
                        summary=f"Immutable transferFeeConfig of {bps} bps ({pct:.2f}%); config authority revoked.",
                        details=state,
                    )
                )
            else:
                findings.append(
                    ExtensionFinding(
                        extension=ext_name,
                        severity="BENIGN",
                        risk_points=0,
                        summary="transferFeeConfig at 0 bps with revoked authority.",
                        details=state,
                    )
                )

        elif ext_name == "defaultAccountState":
            acct_state = str(state.get("accountState") or state.get("state") or "").lower()
            if acct_state == "frozen":
                flags["has_frozen_default_state"] = True
                flags["dangerous_extensions"].append(ext_name)
                findings.append(
                    ExtensionFinding(
                        extension=ext_name,
                        severity="CRITICAL",
                        risk_points=65,
                        summary="defaultAccountState is FROZEN: all newly created holder accounts start frozen.",
                        details=state,
                    )
                )
            else:
                findings.append(
                    ExtensionFinding(
                        extension=ext_name,
                        severity="BENIGN",
                        risk_points=0,
                        summary=f"defaultAccountState is '{acct_state or 'initialized'}'.",
                        details=state,
                    )
                )

        elif ext_name == "mintCloseAuthority":
            close_auth = state.get("closeAuthority")
            if close_auth:
                flags["has_mint_close_authority"] = True
                flags["dangerous_extensions"].append(ext_name)
                findings.append(
                    ExtensionFinding(
                        extension=ext_name,
                        severity="MEDIUM",
                        risk_points=20,
                        summary=f"Active mintCloseAuthority ({close_auth}) allows closing the mint account.",
                        details=state,
                    )
                )
            else:
                findings.append(
                    ExtensionFinding(
                        extension=ext_name,
                        severity="BENIGN",
                        risk_points=0,
                        summary="mintCloseAuthority declared with null (revoked) authority.",
                        details=state,
                    )
                )

        elif ext_name == "nonTransferable":
            flags["is_non_transferable"] = True
            flags["dangerous_extensions"].append(ext_name)
            findings.append(
                ExtensionFinding(
                    extension=ext_name,
                    severity="HIGH",
                    risk_points=50,
                    summary="nonTransferable extension active: soulbound token cannot be sold or transferred.",
                    details=state,
                )
            )

        elif ext_name in ("pausable", "pausableConfig"):
            pause_auth = state.get("authority")
            if pause_auth or state.get("paused"):
                flags["dangerous_extensions"].append(ext_name)
                findings.append(
                    ExtensionFinding(
                        extension=ext_name,
                        severity="HIGH",
                        risk_points=40,
                        summary=f"Pausable mint authority ({pause_auth}) can halt all token transfers.",
                        details=state,
                    )
                )
            else:
                findings.append(
                    ExtensionFinding(
                        extension=ext_name,
                        severity="BENIGN",
                        risk_points=0,
                        summary="Pausable extension present without active pause authority.",
                        details=state,
                    )
                )

        elif ext_name in BENIGN_EXTENSIONS:
            if ext_name == "tokenMetadata":
                flags["token_metadata_name"] = state.get("name")
                flags["token_metadata_symbol"] = state.get("symbol")
            findings.append(
                ExtensionFinding(
                    extension=ext_name,
                    severity="BENIGN",
                    risk_points=0,
                    summary=f"Standard benign metadata/group extension ({ext_name}).",
                    details=state,
                )
            )
        else:
            findings.append(
                ExtensionFinding(
                    extension=ext_name,
                    severity="LOW",
                    risk_points=5,
                    summary=f"Additional Token-2022 extension detected: {ext_name}.",
                    details=state,
                )
            )

    return findings, flags


def parse_solana_mint_account(
    mint: str,
    account_value: Optional[dict[str, Any]],
    solana_slot: Optional[int],
    rpc_endpoint: str,
    fetched_at_utc: str,
    data_source: str = "live_solana_rpc",
) -> SolanaMintInspection:
    """Parse a Solana RPC jsonParsed account response into a SolanaMintInspection."""
    payload_sha = canonical_sha256({"mint": mint, "slot": solana_slot, "value": account_value})
    if not account_value:
        return SolanaMintInspection(
            mint=mint,
            exists=False,
            token_program="UNKNOWN",
            mint_authority_revoked=False,
            freeze_authority_revoked=False,
            solana_slot=solana_slot,
            rpc_endpoint=rpc_endpoint,
            fetched_at_utc=fetched_at_utc,
            payload_sha256=payload_sha,
            data_source=data_source,
        )

    owner = str(account_value.get("owner") or "")
    if owner == TOKEN_2022_PROGRAM_ID:
        token_program = "TOKEN_2022"
        is_t22 = True
    elif owner == SPL_TOKEN_PROGRAM_ID:
        token_program = "SPL_TOKEN"
        is_t22 = False
    else:
        token_program = "UNKNOWN"
        is_t22 = False

    data = account_value.get("data") or {}
    parsed = data.get("parsed") if isinstance(data, dict) else {}
    info = (parsed or {}).get("info") if isinstance(parsed, dict) else {}
    info = info or {}

    decimals = int(info.get("decimals") or 0)
    supply_raw = str(info.get("supply") or "0")
    try:
        supply_ui = int(supply_raw) / (10**decimals) if decimals >= 0 else float(supply_raw)
    except (ValueError, OverflowError):
        supply_ui = 0.0

    mint_auth = info.get("mintAuthority")
    freeze_auth = info.get("freezeAuthority")
    raw_exts = info.get("extensions") or []
    ext_findings, flags = classify_token2022_extensions(raw_exts)

    return SolanaMintInspection(
        mint=mint,
        exists=True,
        token_program=token_program,
        owner_program_id=owner,
        is_token_2022=is_t22,
        decimals=decimals,
        supply_raw=supply_raw,
        supply_ui=round(supply_ui, 6),
        is_initialized=bool(info.get("isInitialized", True)),
        mint_authority=str(mint_auth) if mint_auth else None,
        freeze_authority=str(freeze_auth) if freeze_auth else None,
        mint_authority_revoked=(mint_auth is None),
        freeze_authority_revoked=(freeze_auth is None),
        extensions=ext_findings,
        dangerous_extensions=flags["dangerous_extensions"],
        transfer_fee_bps=flags["transfer_fee_bps"],
        transfer_fee_authority_active=flags["transfer_fee_authority_active"],
        transfer_fee_config_authority=flags["transfer_fee_config_authority"],
        has_permanent_delegate=flags["has_permanent_delegate"],
        permanent_delegate_address=flags["permanent_delegate_address"],
        has_transfer_hook=flags["has_transfer_hook"],
        transfer_hook_program_id=flags["transfer_hook_program_id"],
        has_frozen_default_state=flags["has_frozen_default_state"],
        has_mint_close_authority=flags["has_mint_close_authority"],
        is_non_transferable=flags["is_non_transferable"],
        token_metadata_name=flags["token_metadata_name"],
        token_metadata_symbol=flags["token_metadata_symbol"],
        solana_slot=solana_slot,
        rpc_endpoint=rpc_endpoint,
        fetched_at_utc=fetched_at_utc,
        payload_sha256=payload_sha,
        data_source=data_source,
    )


class SolanaInspector:
    """Rate-paced Solana Mainnet RPC client with batched mint inspection and snapshot fallback."""

    def __init__(
        self,
        rpc_url: Optional[str] = None,
        snapshot_path: Optional[Path] = None,
        min_interval_sec: float = 0.25,
        timeout_sec: float = 20.0,
        http_client: Optional[httpx.Client] = None,
    ) -> None:
        self.rpc_url = (rpc_url if rpc_url is not None else os.getenv("SOLANA_RPC_URL", DEFAULT_SOLANA_RPC_URL)).strip()
        if not self.rpc_url:
            self.rpc_url = DEFAULT_SOLANA_RPC_URL
        self.min_interval_sec = max(0.0, float(min_interval_sec))
        self.timeout_sec = float(timeout_sec)

        if snapshot_path is None:
            repo_root = Path(__file__).resolve().parents[2]
            snapshot_path = repo_root / "data" / "live_longtail_snapshot.json"
        self.snapshot_path = Path(snapshot_path)

        self._owns_client = http_client is None
        self._client = http_client or httpx.Client(
            timeout=self.timeout_sec, headers={"Content-Type": "application/json"}
        )
        self._rate_lock = threading.Lock()
        self._last_request_ts = 0.0
        self._snapshot_cache: Optional[dict[str, Any]] = None

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def _pace(self) -> None:
        if self.min_interval_sec <= 0:
            return
        with self._rate_lock:
            now = time.monotonic()
            elapsed = now - self._last_request_ts
            if elapsed < self.min_interval_sec:
                time.sleep(self.min_interval_sec - elapsed)
            self._last_request_ts = time.monotonic()

    def _rpc_call(self, method: str, params: list[Any]) -> tuple[dict[str, Any], str]:
        self._pace()
        body = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
        resp = self._client.post(self.rpc_url, json=body)
        if resp.status_code == 429:
            raise httpx.HTTPStatusError("Solana RPC HTTP 429 rate limited", request=resp.request, response=resp)
        resp.raise_for_status()
        payload = resp.json()
        if "error" in payload and payload["error"]:
            raise RuntimeError(f"Solana RPC error ({method}): {payload['error']}")
        return payload, utc_now_iso()

    def _load_snapshot_mints(self) -> dict[str, dict[str, Any]]:
        if self._snapshot_cache is None and self.snapshot_path.exists():
            try:
                self._snapshot_cache = json.loads(self.snapshot_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                self._snapshot_cache = {}
        return (self._snapshot_cache or {}).get("solana_mints", {}) or {}

    def invalidate_snapshot_cache(self) -> None:
        self._snapshot_cache = None

    def inspect_mints_batch(
        self,
        mints: list[str],
        prefer_snapshot: bool = False,
        chunk_size: int = 100,
    ) -> dict[str, SolanaMintInspection]:
        """Inspect multiple Solana mints in a single batched `getMultipleAccounts` RPC call."""
        unique_mints = list(dict.fromkeys(m for m in mints if m))
        if not unique_mints:
            return {}

        results: dict[str, SolanaMintInspection] = {}
        snap_mints = self._load_snapshot_mints()
        missing: list[str] = []

        if prefer_snapshot:
            for mint in unique_mints:
                if mint in snap_mints:
                    insp = SolanaMintInspection.model_validate(snap_mints[mint])
                    insp.data_source = "recorded_mainnet_snapshot"
                    results[mint] = insp
                else:
                    missing.append(mint)
        else:
            missing = unique_mints

        for start in range(0, len(missing), chunk_size):
            chunk = missing[start : start + chunk_size]
            try:
                payload, fetched_at = self._rpc_call(
                    "getMultipleAccounts", [chunk, {"encoding": "jsonParsed"}]
                )
                rpc_result = payload.get("result") or {}
                slot = (rpc_result.get("context") or {}).get("slot")
                values = rpc_result.get("value") or [None] * len(chunk)
                for mint, acc_val in zip(chunk, values):
                    results[mint] = parse_solana_mint_account(
                        mint=mint,
                        account_value=acc_val,
                        solana_slot=slot,
                        rpc_endpoint=self.rpc_url,
                        fetched_at_utc=fetched_at,
                        data_source="live_solana_rpc",
                    )
            except Exception as exc:  # noqa: BLE001
                for mint in chunk:
                    if mint in snap_mints:
                        insp = SolanaMintInspection.model_validate(snap_mints[mint])
                        insp.data_source = "recorded_mainnet_snapshot"
                        results[mint] = insp
                    else:
                        results[mint] = SolanaMintInspection(
                            mint=mint,
                            exists=False,
                            token_program="UNKNOWN",
                            mint_authority_revoked=False,
                            freeze_authority_revoked=False,
                            rpc_endpoint=self.rpc_url,
                            fetched_at_utc=utc_now_iso(),
                            payload_sha256=canonical_sha256({"mint": mint, "error": str(exc)}),
                            data_source="rpc_unavailable",
                        )

        return results

    def inspect_holder_concentration(
        self,
        mint: str,
        supply_raw: str,
        decimals: int,
    ) -> HolderConcentration:
        """Query `getTokenLargestAccounts` with strict honesty on HTTP 429 rate-limits."""
        try:
            supply_int = int(supply_raw)
        except ValueError:
            supply_int = 0

        if supply_int <= 0:
            return HolderConcentration(
                status="unavailable",
                note="Token supply is zero or unavailable; cannot compute holder concentration.",
            )

        try:
            payload, _ = self._rpc_call("getTokenLargestAccounts", [mint])
            rpc_result = payload.get("result") or {}
            slot = (rpc_result.get("context") or {}).get("slot")
            accounts = rpc_result.get("value") or []
            if not accounts:
                return HolderConcentration(
                    status="unavailable",
                    solana_slot=slot,
                    payload_sha256=canonical_sha256(payload),
                    note="RPC returned no largest token accounts.",
                )

            amounts = sorted((int(a.get("amount") or 0) for a in accounts), reverse=True)
            top1 = round(min(100.0, (amounts[0] / supply_int) * 100.0), 2) if amounts else 0.0
            top5 = round(min(100.0, (sum(amounts[:5]) / supply_int) * 100.0), 2)
            top10 = round(min(100.0, (sum(amounts[:10]) / supply_int) * 100.0), 2)
            return HolderConcentration(
                status="verified",
                top1_pct=top1,
                top5_pct=top5,
                top10_pct=top10,
                largest_accounts_checked=len(amounts),
                solana_slot=slot,
                payload_sha256=canonical_sha256(payload),
                note="Verified directly from Solana Mainnet getTokenLargestAccounts.",
            )
        except httpx.HTTPStatusError as exc:
            status_code = exc.response.status_code if exc.response is not None else 429
            if status_code == 429:
                return HolderConcentration(
                    status="rpc_rate_limited",
                    note="Public Solana RPC returned HTTP 429 on getTokenLargestAccounts; percentage intentionally withheld.",
                )
            return HolderConcentration(
                status="unavailable",
                note=f"Solana RPC HTTP {status_code} on getTokenLargestAccounts.",
            )
        except Exception as exc:  # noqa: BLE001
            msg = str(exc)
            if "429" in msg or "Too many requests" in msg or "-32005" in msg:
                return HolderConcentration(
                    status="rpc_rate_limited",
                    note="Public Solana RPC rate-limited getTokenLargestAccounts; percentage intentionally withheld.",
                )
            return HolderConcentration(
                status="unavailable",
                note=f"Holder concentration lookup unavailable: {msg}",
            )

    def inspect_mint(
        self,
        mint: str,
        include_holders: bool = True,
        prefer_snapshot: bool = False,
    ) -> SolanaMintInspection:
        batch = self.inspect_mints_batch([mint], prefer_snapshot=prefer_snapshot)
        inspection = batch[mint]
        if include_holders and inspection.exists and inspection.data_source == "live_solana_rpc":
            inspection.holder_concentration = self.inspect_holder_concentration(
                mint=mint,
                supply_raw=inspection.supply_raw,
                decimals=inspection.decimals,
            )
        elif include_holders and inspection.holder_concentration.status == "skipped":
            inspection.holder_concentration = HolderConcentration(
                status="rpc_rate_limited" if not prefer_snapshot else inspection.holder_concentration.status,
                note=inspection.holder_concentration.note
                or "Holder concentration skipped in snapshot/batch mode; percentage intentionally withheld.",
            )
        return inspection

    def get_latest_blockhash(self) -> dict[str, Any]:
        """Fetch latest Solana Mainnet blockhash + context slot."""
        payload, fetched_at = self._rpc_call("getLatestBlockhash", [{"commitment": "finalized"}])
        result = payload.get("result") or {}
        val = result.get("value") or {}
        slot = (result.get("context") or {}).get("slot")
        return {
            "blockhash": val.get("blockhash"),
            "last_valid_block_height": val.get("lastValidBlockHeight"),
            "solana_slot": slot,
            "fetched_at_utc": fetched_at,
            "data_source": "live_solana_rpc",
        }

    def simulate_transaction(self, tx_base64: str) -> dict[str, Any]:
        """Simulate a base64-encoded Solana transaction via RPC with sigVerify=False."""
        payload, fetched_at = self._rpc_call(
            "simulateTransaction",
            [
                tx_base64,
                {
                    "encoding": "base64",
                    "sigVerify": False,
                    "replaceRecentBlockhash": True,
                    "commitment": "processed",
                },
            ],
        )
        result = payload.get("result") or {}
        val = result.get("value") or {}
        slot = (result.get("context") or {}).get("slot")
        err = val.get("err")
        logs = val.get("logs") or []
        return {
            "ok": err is None,
            "err": err,
            "logs": logs,
            "units_consumed": val.get("unitsConsumed"),
            "solana_slot": slot,
            "fetched_at_utc": fetched_at,
            "payload_sha256": canonical_sha256(payload),
        }
