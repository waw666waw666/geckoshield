"""Solana Actions & Blinks Spec v2 + Real Solana Memo Program Legacy Transaction Builder.

Produces spec-compliant `/actions.json`, risk-gated `GET /api/actions/attest/{mint}`,
and `POST /api/actions/attest/{mint}` returning an unsigned Base64 Solana Legacy
Transaction calling the official Solana Memo Program
(`MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr`) with the cryptographic GeckoShield
audit attestation digest.
"""

from __future__ import annotations

import base64
from typing import Any, Optional

from .forensic_agent import AuditDossier
from .solana_inspector import MEMO_PROGRAM_ID, SolanaInspector

SOLANA_MAINNET_CHAIN_ID = "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp"
SOLANA_ACTIONS_SPEC_VERSION = "2.2"
OFFLINE_FALLBACK_BLOCKHASH = "11111111111111111111111111111111"

_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_MAP = {ch: idx for idx, ch in enumerate(_B58_ALPHABET)}


class ActionBlockedError(Exception):
    """Raised when a Solana Action POST is blocked due to CRITICAL_RUG_ALERT or invalid input."""

    def __init__(
        self,
        message: str,
        status_code: int = 400,
        risk_tier: Optional[str] = None,
        red_flags: Optional[list[str]] = None,
        attestation_sha256: Optional[str] = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.risk_tier = risk_tier
        self.red_flags = red_flags or []
        self.attestation_sha256 = attestation_sha256


def solana_actions_headers() -> dict[str, str]:
    return {
        "X-Action-Version": SOLANA_ACTIONS_SPEC_VERSION,
        "X-Blockchain-Ids": SOLANA_MAINNET_CHAIN_ID,
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type, Authorization, Content-Encoding, Accept-Encoding",
    }


def b58decode(value: str) -> bytes:
    if not value or not isinstance(value, str):
        raise ValueError("Empty Base58 string.")
    num = 0
    for ch in value:
        digit = _B58_MAP.get(ch)
        if digit is None:
            raise ValueError(f"Invalid Base58 character: {ch!r}")
        num = num * 58 + digit

    raw = num.to_bytes((num.bit_length() + 7) // 8, "big") if num > 0 else b""
    leading_zeros = 0
    for ch in value:
        if ch == "1":
            leading_zeros += 1
        else:
            break
    return (b"\x00" * leading_zeros) + raw


def b58encode(data: bytes) -> str:
    num = int.from_bytes(data, "big")
    chars: list[str] = []
    while num > 0:
        num, rem = divmod(num, 58)
        chars.append(_B58_ALPHABET[rem])
    leading_zeros = 0
    for b in data:
        if b == 0:
            leading_zeros += 1
        else:
            break
    return ("1" * leading_zeros) + "".join(reversed(chars))


def decode_solana_pubkey(pubkey: str) -> bytes:
    raw = b58decode(pubkey.strip())
    if len(raw) != 32:
        raise ValueError(f"Solana public key must decode to exactly 32 bytes (got {len(raw)}).")
    return raw


def encode_compact_u16(value: int) -> bytes:
    """Encode an integer in Solana's short_vec / compact-u16 wire format."""
    if value < 0 or value > 65535:
        raise ValueError(f"compact-u16 out of range: {value}")
    out = bytearray()
    rem = value
    while True:
        elem = rem & 0x7F
        rem >>= 7
        if rem == 0:
            out.append(elem)
            break
        out.append(elem | 0x80)
    return bytes(out)


def build_memo_text(dossier: AuditDossier) -> str:
    slot_str = str(dossier.solana.solana_slot) if dossier.solana.solana_slot is not None else "0"
    return (
        f"GeckoShield:v1|mint={dossier.mint}|tier={dossier.risk_tier}"
        f"|safety={dossier.safety_score:.1f}|sha256={dossier.attestation_sha256[:16]}|slot={slot_str}"
    )


def build_memo_transaction_base64(
    fee_payer_pubkey: str,
    memo_text: str,
    recent_blockhash: str,
) -> str:
    """Construct a 100% spec-compliant unsigned Solana Legacy Transaction calling SPL Memo."""
    payer_bytes = decode_solana_pubkey(fee_payer_pubkey)
    memo_prog_bytes = decode_solana_pubkey(MEMO_PROGRAM_ID)
    if payer_bytes == memo_prog_bytes:
        raise ValueError("Fee payer account cannot be the Memo Program ID.")

    blockhash_bytes = decode_solana_pubkey(recent_blockhash)
    memo_bytes = memo_text.encode("utf-8")
    if len(memo_bytes) > 566:
        raise ValueError("Memo payload exceeds single-transaction safe UTF-8 limit (566 bytes).")

    # 1. Signatures section: 1 required signature, unsigned placeholder (64 zero bytes)
    signatures_part = encode_compact_u16(1) + (b"\x00" * 64)

    # 2. Legacy Message header:
    #    num_required_signatures = 1 (fee payer)
    #    num_readonly_signed_accounts = 0
    #    num_readonly_unsigned_accounts = 1 (Memo Program)
    header_part = bytes([1, 0, 1])

    # 3. Account keys: [fee_payer (index 0, writable signer), MemoProgram (index 1, readonly unsigned)]
    accounts_part = encode_compact_u16(2) + payer_bytes + memo_prog_bytes

    # 4. Compiled instructions: 1 instruction invoking program index 1 with signer account index 0
    instruction = (
        bytes([1])  # program_id_index -> MEMO_PROGRAM_ID
        + encode_compact_u16(1)
        + bytes([0])  # account_indices -> [fee_payer]
        + encode_compact_u16(len(memo_bytes))
        + memo_bytes
    )
    instructions_part = encode_compact_u16(1) + instruction

    wire_tx = signatures_part + header_part + accounts_part + blockhash_bytes + instructions_part
    return base64.b64encode(wire_tx).decode("ascii")


def build_actions_json() -> dict[str, Any]:
    """Official Solana Actions discovery document served at GET /actions.json."""
    return {
        "rules": [
            {"pathPattern": "/api/actions/**", "apiPath": "/api/actions/**"},
            {"pathPattern": "/attest/**", "apiPath": "/api/actions/attest/**"},
        ]
    }


def build_attestation_action_get(
    dossier: AuditDossier,
    base_url: str = "",
) -> dict[str, Any]:
    """Build Solana Actions v2 GET metadata for risk-gated on-chain audit attestation."""
    is_critical = dossier.risk_tier == "CRITICAL_RUG_ALERT"
    clean_base = base_url.rstrip("/")
    icon_url = f"{clean_base}/api/evidence/grounding_and_security_scorecard.png" if clean_base else "https://www.coingecko.com/favicon.ico"
    action_href = f"{clean_base}/api/actions/attest/{dossier.mint}"

    top_flag = dossier.red_flags[0] if dossier.red_flags else "No critical authority or Token-2022 backdoor flags."
    description = (
        f"GeckoShield Grounded Security Audit for {dossier.symbol} ({dossier.mint[:8]}...{dossier.mint[-4:]}). "
        f"Verdict: {dossier.risk_tier} | Safety Score: {dossier.safety_score:.1f}/100 | "
        f"Program: {dossier.solana.token_program} | Grounding: {dossier.grounding_verification.grounding_rate_pct:.1f}%. "
        f"{top_flag} Data provided by CoinGecko & GeckoTerminal."
    )

    payload: dict[str, Any] = {
        "type": "action",
        "icon": icon_url,
        "title": f"GeckoShield Audit Attestation: {dossier.symbol} ({dossier.risk_tier})",
        "description": description,
        "label": (
            "Attestation Blocked: Critical Rug Risk"
            if is_critical
            else f"Attest Audit On-Chain ({dossier.safety_score:.0f}/100)"
        ),
        "disabled": is_critical,
        "links": {
            "actions": [
                {
                    "type": "transaction",
                    "label": (
                        "Blocked by Risk Gate"
                        if is_critical
                        else f"Sign Memo Attestation ({dossier.risk_tier})"
                    ),
                    "href": action_href,
                }
            ]
        },
        "geckoshield_verdict": {
            "mint": dossier.mint,
            "symbol": dossier.symbol,
            "risk_tier": dossier.risk_tier,
            "safety_score": dossier.safety_score,
            "overall_risk_score": dossier.overall_risk_score,
            "token_program": dossier.solana.token_program,
            "grounded_ok": dossier.grounding_verification.grounded_ok,
            "grounding_rate_pct": dossier.grounding_verification.grounding_rate_pct,
            "attestation_sha256": dossier.attestation_sha256,
            "solana_slot": dossier.solana.solana_slot,
            "red_flags": dossier.red_flags,
            "memo_preview": build_memo_text(dossier),
        },
    }

    if is_critical:
        payload["error"] = {
            "message": (
                f"GeckoShield Risk Gate blocked clean attestation for {dossier.symbol}: "
                + "; ".join(dossier.red_flags[:3])
            )
        }

    return payload


def build_attestation_action_post(
    dossier: AuditDossier,
    account: str,
    inspector: Optional[SolanaInspector] = None,
    simulate: bool = True,
) -> dict[str, Any]:
    """Validate risk gate and build an unsigned Solana Memo attestation transaction."""
    if not account or not isinstance(account, str):
        raise ActionBlockedError("Missing required 'account' Solana Base58 public key.", status_code=400)

    try:
        decode_solana_pubkey(account)
    except ValueError as exc:
        raise ActionBlockedError(f"Invalid Solana account public key: {exc}", status_code=400) from exc

    if dossier.risk_tier == "CRITICAL_RUG_ALERT":
        reasons = "; ".join(dossier.red_flags) if dossier.red_flags else "Critical rug risk threshold exceeded."
        raise ActionBlockedError(
            message=(
                f"Risk Gate Refusal: GeckoShield refuses to issue a clean on-chain attestation for "
                f"{dossier.symbol} ({dossier.mint}) because verdict is CRITICAL_RUG_ALERT "
                f"(Safety {dossier.safety_score:.1f}/100 [GS-01]). Grounded citations: {reasons}"
            ),
            status_code=400,
            risk_tier=dossier.risk_tier,
            red_flags=dossier.red_flags,
            attestation_sha256=dossier.attestation_sha256,
        )

    memo_text = build_memo_text(dossier)
    recent_blockhash = OFFLINE_FALLBACK_BLOCKHASH
    blockhash_source = "offline_fallback"
    blockhash_slot: Optional[int] = dossier.solana.solana_slot

    if inspector is not None:
        try:
            bh_info = inspector.get_latest_blockhash()
            if bh_info.get("blockhash"):
                recent_blockhash = str(bh_info["blockhash"])
                blockhash_source = "live_solana_rpc"
                blockhash_slot = bh_info.get("solana_slot")
        except Exception:  # noqa: BLE001
            recent_blockhash = OFFLINE_FALLBACK_BLOCKHASH
            blockhash_source = "offline_fallback"

    tx_base64 = build_memo_transaction_base64(
        fee_payer_pubkey=account,
        memo_text=memo_text,
        recent_blockhash=recent_blockhash,
    )

    sim_verified = False
    sim_logs: list[str] = []
    sim_err: Any = None
    sim_slot: Optional[int] = blockhash_slot

    if simulate and inspector is not None and blockhash_source == "live_solana_rpc":
        try:
            sim = inspector.simulate_transaction(tx_base64)
            sim_verified = bool(sim.get("ok"))
            sim_logs = list(sim.get("logs") or [])
            sim_err = sim.get("err")
            sim_slot = sim.get("solana_slot") or blockhash_slot
        except Exception as exc:  # noqa: BLE001
            sim_err = str(exc)

    return {
        "type": "transaction",
        "transaction": tx_base64,
        "message": (
            f"Sign to record GeckoShield {dossier.risk_tier} audit attestation "
            f"(Safety {dossier.safety_score:.1f}/100, SHA-256 {dossier.attestation_sha256[:16]}) on Solana Memo."
        ),
        "memo_text": memo_text,
        "memo_program_id": MEMO_PROGRAM_ID,
        "recent_blockhash": recent_blockhash,
        "blockhash_source": blockhash_source,
        "simulation_verified": sim_verified,
        "simulation_logs": sim_logs,
        "simulation_err": sim_err,
        "simulation_slot": sim_slot,
        "attestation_sha256": dossier.attestation_sha256,
        "risk_tier": dossier.risk_tier,
        "safety_score": dossier.safety_score,
        "grounded_ok": dossier.grounding_verification.grounded_ok,
    }
