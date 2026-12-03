"""Zero-Hallucination Cryptographic Citation Ledger & Memo Verification Gate.

Verifies that every quantitative claim (USD, %, ratio, bps, hours, score, count) AND
every critical on-chain security fact claim (mintAuthority, freezeAuthority,
permanentDelegate, transferHook, defaultAccountState, nonTransferable) in a security
memo cites a valid EvidenceRecord from the immutable ledger and matches its factual value.
"""

from __future__ import annotations

import re
from typing import Any, Optional

from pydantic import BaseModel, Field


class EvidenceRecord(BaseModel):
    id: str
    provider: str  # coingecko, geckoterminal, solana_rpc, geckoshield_engine
    endpoint: str
    metric_key: str
    value: Any
    formatted_value: str
    unit: str = "string"  # usd, pct, ratio, bps, count, hours, score, flag, string
    timestamp_utc: str
    solana_slot: Optional[int] = None
    payload_sha256: str


class ClaimAuditFinding(BaseModel):
    claim_text: str
    sentence: str
    parsed_value: Optional[float] = None
    claim_kind: str  # usd, pct, ratio, bps, hours, score, count, security_fact
    cited_ids: list[str] = Field(default_factory=list)
    status: str  # VERIFIED, FABRICATED_VALUE, MISSING_CITATION, UNKNOWN_CITATION_ID, CONTRADICTED_FACT
    expected_value: Optional[str] = None
    reason: str


class GroundingVerificationResult(BaseModel):
    grounded_ok: bool
    total_claims: int
    verified_claims: int
    ungrounded_claims: int
    grounding_rate_pct: float
    failure_breakdown: dict[str, int] = Field(default_factory=dict)
    findings: list[ClaimAuditFinding] = Field(default_factory=list)
    checked_citation_ids: list[str] = Field(default_factory=list)
    unknown_citation_ids: list[str] = Field(default_factory=list)


_CITATION_RE = re.compile(r"\[([A-Z]{2,4}-\d{2,3})\]")
_SUFFIX_MULT = {"": 1.0, "K": 1e3, "M": 1e6, "B": 1e9, "T": 1e12}

# Patterns for structured quantitative claim extraction
_USD_RE = re.compile(r"\$([0-9][0-9,]*(?:\.[0-9]+)?)\s*([KMBT])?\b", re.IGNORECASE)
_SCORE_RE = re.compile(r"(?<![A-Za-z0-9/.-])(\d+(?:\.\d+)?)\s*/\s*100\b")
_PCT_RE = re.compile(r"(?<![A-Za-z0-9])([+-]?\d+(?:\.\d+)?)%")
_RATIO_RE = re.compile(r"(?<![A-Za-z0-9])(\d+(?:\.\d+)?)x\b", re.IGNORECASE)
_BPS_RE = re.compile(r"(?<![A-Za-z0-9])(\d+(?:\.\d+)?)\s*bps\b", re.IGNORECASE)
_HOURS_RE = re.compile(r"(?<![A-Za-z0-9])(\d+(?:\.\d+)?)\s*(?:hours?|hrs?)\b", re.IGNORECASE)
_COMMA_COUNT_RE = re.compile(r"(?<![A-Za-z0-9$.])(\d{1,3}(?:,\d{3})+)(?!\.\d)(?!\s*(?:bps|hours?|hrs?|%))")
_NAMED_COUNT_RE = re.compile(
    r"(?<![A-Za-z0-9$.])(\d+(?:,\d{3})*)\s+(?:transactions?|txs?|buys|sells|unique\s+traders?|traders?|dangerous\s+extensions?|extensions?|decimals)\b",
    re.IGNORECASE,
)
_SLOT_RE = re.compile(r"\bslot\s*[:=#]?\s*(\d{6,})\b", re.IGNORECASE)

# Strip non-claim structural tokens before numeric scanning
_NON_CLAIM_STRIP_RE = re.compile(
    r"\[[A-Z]{2,4}-\d{2,3}\]"
    r"|\bToken-2022\b"
    r"|\bSPL-Token\b"
    r"|\bSHA-256\b"
    r"|\bTop-(?:1|5|10)\b"
    r"|\b24h\b|\b1h\b|\b6h\b|\b5m\b|\b24-hour\b"
    r"|\b6-dimension(?:al)?\b"
    r"|\bv\d+(?:\.\d+)?\b"
    r"|\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z\b"
    r"|\b[1-9A-HJ-NP-Za-km-z]{32,44}\b"
    r"|\b[0-9a-f]{16,64}\b",
    re.IGNORECASE,
)

# Security boolean/state assertion patterns
_SECURITY_FACT_SPECS: list[dict[str, Any]] = [
    {
        "name": "mint_authority",
        "metric_keys": {"mint_authority_revoked", "mint_authority"},
        "topic_re": re.compile(r"\bmint\s*authority\b|\bmintAuthority\b", re.IGNORECASE),
        "safe_re": re.compile(r"\b(?:revoked|disabled|null|none|renounced|burned|absent)\b", re.IGNORECASE),
        "unsafe_re": re.compile(r"\b(?:active|enabled|retained|present|not\s+revoked|unrevoked|mutable)\b", re.IGNORECASE),
        "expected_safe_bool": True,
    },
    {
        "name": "freeze_authority",
        "metric_keys": {"freeze_authority_revoked", "freeze_authority"},
        "topic_re": re.compile(r"\bfreeze\s*authority\b|\bfreezeAuthority\b", re.IGNORECASE),
        "safe_re": re.compile(r"\b(?:revoked|disabled|null|none|renounced|absent)\b", re.IGNORECASE),
        "unsafe_re": re.compile(r"\b(?:active|enabled|retained|present|not\s+revoked|unrevoked)\b", re.IGNORECASE),
        "expected_safe_bool": True,
    },
    {
        "name": "permanent_delegate",
        "metric_keys": {"has_permanent_delegate"},
        "topic_re": re.compile(r"\bpermanent\s*delegate\b|\bpermanentDelegate\b", re.IGNORECASE),
        "safe_re": re.compile(r"\b(?:none|absent|revoked|not\s+present|no\s+permanent|disabled|null)\b", re.IGNORECASE),
        "unsafe_re": re.compile(r"\b(?:active|detected|present|enabled|found|backdoor)\b", re.IGNORECASE),
        "expected_safe_bool": False,
    },
    {
        "name": "transfer_hook",
        "metric_keys": {"has_transfer_hook"},
        "topic_re": re.compile(r"\btransfer\s*hook\b|\btransferHook\b", re.IGNORECASE),
        "safe_re": re.compile(r"\b(?:none|absent|revoked|not\s+present|no\s+transfer\s*hook|disabled|null)\b", re.IGNORECASE),
        "unsafe_re": re.compile(r"\b(?:active|detected|present|enabled|attached|found)\b", re.IGNORECASE),
        "expected_safe_bool": False,
    },
    {
        "name": "default_account_state",
        "metric_keys": {"has_frozen_default_state"},
        "topic_re": re.compile(r"\bdefault\s*account\s*state\b|\bdefaultAccountState\b", re.IGNORECASE),
        "safe_re": re.compile(r"\b(?:initialized|unfrozen|normal|none|not\s+frozen|absent)\b", re.IGNORECASE),
        "unsafe_re": re.compile(r"\b(?:frozen|honeypot|locked)\b", re.IGNORECASE),
        "expected_safe_bool": False,
    },
    {
        "name": "non_transferable",
        "metric_keys": {"is_non_transferable"},
        "topic_re": re.compile(r"\bnon[-\s]?transferable\b|\bnonTransferable\b|\bsoulbound\b", re.IGNORECASE),
        "safe_re": re.compile(r"\b(?:none|absent|false|not\s+soulbound|transferable)\b", re.IGNORECASE),
        "unsafe_re": re.compile(r"\b(?:active|detected|present|enabled|soulbound|true)\b", re.IGNORECASE),
        "expected_safe_bool": False,
    },
]

_COMPATIBLE_UNITS: dict[str, set[str]] = {
    "usd": {"usd"},
    "pct": {"pct", "bps", "score"},
    "ratio": {"ratio"},
    "bps": {"bps"},
    "hours": {"hours"},
    "score": {"score"},
    "count": {"count", "slot"},
}


def _split_sentences(memo_text: str) -> list[str]:
    """Split memo text into lines and sentence clauses without breaking decimal numbers."""
    sentences: list[str] = []
    for raw_line in memo_text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        # Skip markdown headers that have no numeric or factual claims
        if line.startswith("#") and not any(ch.isdigit() for ch in line):
            continue
        # Split on '. ' followed by uppercase/bracket or '; '
        parts = re.split(r"(?<=[.!?])\s+(?=[A-Z0-9\-\*\[\$])|;\s+", line)
        for part in parts:
            cleaned = part.strip(" -*\t")
            if cleaned:
                sentences.append(cleaned)
    return sentences


def _extract_numeric_claims(sentence: str) -> list[dict[str, Any]]:
    """Extract all quantitative claims with their span offsets inside the sentence."""
    # Mask non-claim tokens in-place with spaces so offsets stay exact!
    masked = _NON_CLAIM_STRIP_RE.sub(lambda m: " " * len(m.group(0)), sentence)
    occupied: list[tuple[int, int]] = []
    claims: list[dict[str, Any]] = []

    def _overlaps(start: int, end: int) -> bool:
        return any(not (end <= s or start >= e) for s, e in occupied)

    def _add(start: int, end: int, text: str, val: float, kind: str) -> None:
        if not _overlaps(start, end):
            occupied.append((start, end))
            claims.append(
                {
                    "start": start,
                    "end": end,
                    "claim_text": text.strip(),
                    "parsed_value": val,
                    "claim_kind": kind,
                }
            )

    for m in _USD_RE.finditer(masked):
        num = float(m.group(1).replace(",", ""))
        mult = _SUFFIX_MULT[(m.group(2) or "").upper()]
        _add(m.start(), m.end(), m.group(0), num * mult, "usd")

    for m in _SCORE_RE.finditer(masked):
        _add(m.start(), m.end(), m.group(0), float(m.group(1)), "score")

    for m in _PCT_RE.finditer(masked):
        _add(m.start(), m.end(), m.group(0), float(m.group(1)), "pct")

    for m in _BPS_RE.finditer(masked):
        _add(m.start(), m.end(), m.group(0), float(m.group(1)), "bps")

    for m in _RATIO_RE.finditer(masked):
        _add(m.start(), m.end(), m.group(0), float(m.group(1)), "ratio")

    for m in _HOURS_RE.finditer(masked):
        _add(m.start(), m.end(), m.group(0), float(m.group(1)), "hours")

    for m in _SLOT_RE.finditer(masked):
        _add(m.start(), m.end(), m.group(0), float(m.group(1)), "count")

    for m in _NAMED_COUNT_RE.finditer(masked):
        _add(m.start(), m.end(), m.group(0), float(m.group(1).replace(",", "")), "count")

    for m in _COMMA_COUNT_RE.finditer(masked):
        _add(m.start(), m.end(), m.group(0), float(m.group(1).replace(",", "")), "count")

    claims.sort(key=lambda c: c["start"])
    return claims


def _citations_for_claim(sentence: str, claim: dict[str, Any], next_claim_start: Optional[int]) -> list[str]:
    """Bind a claim to its immediate inline citations if present, else sentence-level citations."""
    all_cites = _CITATION_RE.findall(sentence)
    if not all_cites:
        return []

    # Check if there are inline citations between claim end and next claim start (or comma/period)
    window_end = next_claim_start if next_claim_start is not None else len(sentence)
    trailing = sentence[claim["end"] : window_end]
    # Stop trailing window at comma if a citation appeared before the comma
    inline_cites = _CITATION_RE.findall(trailing)
    if inline_cites:
        # Take only the first contiguous bracket group right after this claim if multiple claims share a clause
        first_group = re.search(r"(\[[A-Z]{2,4}-\d{2,3}\](?:\s*,?\s*\[[A-Z]{2,4}-\d{2,3}\])*)", trailing)
        if first_group:
            return _CITATION_RE.findall(first_group.group(1))
        return inline_cites

    return all_cites


def _numeric_matches_evidence(claim_val: float, claim_kind: str, record: EvidenceRecord) -> bool:
    """Strict numeric equivalence check respecting unit compatibility and tight formatting rounding."""
    if record.unit not in _COMPATIBLE_UNITS.get(claim_kind, {claim_kind}):
        return False

    raw = record.value
    if raw is None or isinstance(raw, bool):
        return False

    try:
        ev_val = float(raw)
    except (TypeError, ValueError):
        return False

    # Convert bps evidence to percentage if memo writes "1.00%" citing a bps evidence record
    if claim_kind == "pct" and record.unit == "bps":
        ev_val = ev_val / 100.0

    # Strict tolerance rules
    if claim_kind == "bps":
        return abs(claim_val - ev_val) <= 1e-6

    if claim_kind == "score":
        return abs(claim_val - ev_val) <= 0.15

    if claim_kind == "count":
        if abs(ev_val) <= 200:
            return abs(claim_val - ev_val) <= 1e-6
        return abs(claim_val - ev_val) <= max(1.0, abs(ev_val) * 0.005)

    # USD, pct, ratio, hours: allow up to 1.2% display-rounding tolerance (e.g., $3.68M for $3,682,343)
    # and tiny absolute floor for near-zero values (e.g., 0.00% vs 0.004%).
    if abs(ev_val) < 1e-12:
        return abs(claim_val) <= 1e-9

    if claim_kind == "pct" and abs(ev_val) < 1.0:
        return abs(claim_val - ev_val) <= 0.02

    if claim_kind == "ratio" and abs(ev_val) < 1.0:
        return abs(claim_val - ev_val) <= 0.02

    if claim_kind == "hours" and abs(ev_val) < 2.0:
        return abs(claim_val - ev_val) <= 0.06

    rel_err = abs(claim_val - ev_val) / abs(ev_val)
    return rel_err <= 0.012


def _audit_security_fact_claims(
    sentence: str,
    evidence_map: dict[str, EvidenceRecord],
    sentence_cites: list[str],
) -> list[ClaimAuditFinding]:
    """Audit critical on-chain boolean/authority assertions against the SOL evidence ledger."""
    findings: list[ClaimAuditFinding] = []
    # Mask citations before matching text
    clean = _CITATION_RE.sub("", sentence)

    # Find ledger lookup by metric_key
    key_to_record: dict[str, EvidenceRecord] = {rec.metric_key: rec for rec in evidence_map.values()}

    for spec in _SECURITY_FACT_SPECS:
        if not spec["topic_re"].search(clean):
            continue

        # Isolate the sub-clause around the topic mention so another clause's "active/revoked" does not bleed in
        sub_clauses = re.split(r"[,;|]", sentence)
        matching_clauses = [sc for sc in sub_clauses if spec["topic_re"].search(sc)]
        for clause in matching_clauses:
            clause_clean = _CITATION_RE.sub("", clause)
            asserts_safe = bool(spec["safe_re"].search(clause_clean))
            asserts_unsafe = bool(spec["unsafe_re"].search(clause_clean))
            if not asserts_safe and not asserts_unsafe:
                continue
            # If both appear (e.g., "not revoked"), unsafe wins
            if re.search(r"\bnot\s+(?:revoked|disabled|absent)\b", clause_clean, re.IGNORECASE):
                asserts_safe = False
                asserts_unsafe = True
            elif asserts_safe and asserts_unsafe:
                # Disambiguate by which keyword appears closest after topic
                t_match = spec["topic_re"].search(clause_clean)
                tail = clause_clean[t_match.end() :] if t_match else clause_clean
                s_m = spec["safe_re"].search(tail)
                u_m = spec["unsafe_re"].search(tail)
                if s_m and u_m:
                    asserts_safe = s_m.start() < u_m.start()
                    asserts_unsafe = not asserts_safe

            clause_cites = _CITATION_RE.findall(clause) or sentence_cites
            unknown = [cid for cid in clause_cites if cid not in evidence_map]
            if unknown:
                findings.append(
                    ClaimAuditFinding(
                        claim_text=clause_clean.strip(),
                        sentence=sentence,
                        claim_kind="security_fact",
                        cited_ids=clause_cites,
                        status="UNKNOWN_CITATION_ID",
                        reason=f"Security claim references unknown citation ID(s): {', '.join(unknown)}.",
                    )
                )
                continue

            if not clause_cites:
                findings.append(
                    ClaimAuditFinding(
                        claim_text=clause_clean.strip(),
                        sentence=sentence,
                        claim_kind="security_fact",
                        cited_ids=[],
                        status="MISSING_CITATION",
                        reason=f"Security claim about {spec['name']} lacks an EvidenceRecord citation.",
                    )
                )
                continue

            # Resolve factual ground truth from cited records (or ledger key fallback to catch wrong citation)
            matching_rec: Optional[EvidenceRecord] = None
            for cid in clause_cites:
                rec = evidence_map[cid]
                if rec.metric_key in spec["metric_keys"]:
                    matching_rec = rec
                    break
            if matching_rec is None:
                for mk in spec["metric_keys"]:
                    if mk in key_to_record:
                        matching_rec = key_to_record[mk]
                        break

            if matching_rec is None:
                findings.append(
                    ClaimAuditFinding(
                        claim_text=clause_clean.strip(),
                        sentence=sentence,
                        claim_kind="security_fact",
                        cited_ids=clause_cites,
                        status="FABRICATED_VALUE",
                        reason=f"Cited evidence {', '.join(clause_cites)} does not substantiate {spec['name']}.",
                    )
                )
                continue

            # Determine true safe state from ledger record
            actual_val = matching_rec.value
            if isinstance(actual_val, bool):
                actually_safe = (actual_val is spec["expected_safe_bool"])
            else:
                # e.g., mint_authority pubkey string (None = revoked/safe)
                actually_safe = (actual_val is None or str(actual_val).lower() in {"none", "revoked", "false"})

            # Also ensure the cited ID itself actually covers this security metric
            cited_keys = {evidence_map[cid].metric_key for cid in clause_cites}
            if not (cited_keys & spec["metric_keys"]):
                findings.append(
                    ClaimAuditFinding(
                        claim_text=clause_clean.strip(),
                        sentence=sentence,
                        claim_kind="security_fact",
                        cited_ids=clause_cites,
                        status="FABRICATED_VALUE",
                        expected_value=f"{matching_rec.id}: {matching_rec.formatted_value}",
                        reason=(
                            f"Claim cites {', '.join(clause_cites)} instead of matching evidence "
                            f"{matching_rec.id} ({matching_rec.metric_key})."
                        ),
                    )
                )
            elif (asserts_safe and not actually_safe) or (asserts_unsafe and actually_safe):
                findings.append(
                    ClaimAuditFinding(
                        claim_text=clause_clean.strip(),
                        sentence=sentence,
                        claim_kind="security_fact",
                        cited_ids=clause_cites,
                        status="CONTRADICTED_FACT",
                        expected_value=f"{matching_rec.id}: {matching_rec.formatted_value}",
                        reason=(
                            f"Memo assertion contradicts on-chain ledger {matching_rec.id} "
                            f"({matching_rec.metric_key}={matching_rec.formatted_value})."
                        ),
                    )
                )
            else:
                findings.append(
                    ClaimAuditFinding(
                        claim_text=clause_clean.strip(),
                        sentence=sentence,
                        claim_kind="security_fact",
                        cited_ids=clause_cites,
                        status="VERIFIED",
                        expected_value=f"{matching_rec.id}: {matching_rec.formatted_value}",
                        reason=f"Verified against {matching_rec.id} ({matching_rec.metric_key}).",
                    )
                )

    return findings


def verify_memo_grounding(
    memo_text: str,
    evidence_ledger: list[EvidenceRecord],
) -> GroundingVerificationResult:
    """Verify every numeric and security-state claim in `memo_text` against `evidence_ledger`."""
    evidence_map: dict[str, EvidenceRecord] = {rec.id: rec for rec in evidence_ledger}
    findings: list[ClaimAuditFinding] = []
    checked_ids: set[str] = set()
    unknown_ids: set[str] = set()

    for cid in _CITATION_RE.findall(memo_text):
        if cid in evidence_map:
            checked_ids.add(cid)
        else:
            unknown_ids.add(cid)

    for sentence in _split_sentences(memo_text):
        sentence_cites = _CITATION_RE.findall(sentence)
        claims = _extract_numeric_claims(sentence)

        for idx, claim in enumerate(claims):
            next_start = claims[idx + 1]["start"] if idx + 1 < len(claims) else None
            cites = _citations_for_claim(sentence, claim, next_start)
            bad_cites = [cid for cid in cites if cid not in evidence_map]

            if bad_cites:
                findings.append(
                    ClaimAuditFinding(
                        claim_text=claim["claim_text"],
                        sentence=sentence,
                        parsed_value=claim["parsed_value"],
                        claim_kind=claim["claim_kind"],
                        cited_ids=cites,
                        status="UNKNOWN_CITATION_ID",
                        reason=f"Citation ID(s) not found in evidence ledger: {', '.join(bad_cites)}.",
                    )
                )
                continue

            if not cites:
                findings.append(
                    ClaimAuditFinding(
                        claim_text=claim["claim_text"],
                        sentence=sentence,
                        parsed_value=claim["parsed_value"],
                        claim_kind=claim["claim_kind"],
                        cited_ids=[],
                        status="MISSING_CITATION",
                        reason=f"Quantitative claim '{claim['claim_text']}' has no EvidenceRecord citation.",
                    )
                )
                continue

            matched_record: Optional[EvidenceRecord] = None
            for cid in cites:
                rec = evidence_map[cid]
                if _numeric_matches_evidence(claim["parsed_value"], claim["claim_kind"], rec):
                    matched_record = rec
                    break

            if matched_record is not None:
                findings.append(
                    ClaimAuditFinding(
                        claim_text=claim["claim_text"],
                        sentence=sentence,
                        parsed_value=claim["parsed_value"],
                        claim_kind=claim["claim_kind"],
                        cited_ids=cites,
                        status="VERIFIED",
                        expected_value=f"{matched_record.id}: {matched_record.formatted_value}",
                        reason=f"Matched {matched_record.id} ({matched_record.metric_key}={matched_record.formatted_value}).",
                    )
                )
            else:
                expected_preview = "; ".join(
                    f"{cid}={evidence_map[cid].formatted_value}" for cid in cites
                )
                findings.append(
                    ClaimAuditFinding(
                        claim_text=claim["claim_text"],
                        sentence=sentence,
                        parsed_value=claim["parsed_value"],
                        claim_kind=claim["claim_kind"],
                        cited_ids=cites,
                        status="FABRICATED_VALUE",
                        expected_value=expected_preview,
                        reason=(
                            f"Value '{claim['claim_text']}' does not match cited ledger evidence ({expected_preview})."
                        ),
                    )
                )

        # Also audit boolean/state security assertions
        findings.extend(_audit_security_fact_claims(sentence, evidence_map, sentence_cites))

    # Flag stray unknown citation IDs even if they appeared on non-numeric prose
    if unknown_ids and not any(f.status == "UNKNOWN_CITATION_ID" for f in findings):
        for uid in sorted(unknown_ids):
            findings.append(
                ClaimAuditFinding(
                    claim_text=f"[{uid}]",
                    sentence=f"Citation [{uid}]",
                    claim_kind="security_fact",
                    cited_ids=[uid],
                    status="UNKNOWN_CITATION_ID",
                    reason=f"Referenced unknown citation ID [{uid}] not present in ledger.",
                )
            )

    breakdown = {
        "FABRICATED_VALUE": 0,
        "MISSING_CITATION": 0,
        "UNKNOWN_CITATION_ID": 0,
        "CONTRADICTED_FACT": 0,
    }
    verified_count = 0
    for f in findings:
        if f.status == "VERIFIED":
            verified_count += 1
        elif f.status in breakdown:
            breakdown[f.status] += 1

    total = len(findings)
    ungrounded = total - verified_count
    rate = round((verified_count / total) * 100.0, 2) if total > 0 else 100.0
    grounded_ok = (ungrounded == 0) and (len(unknown_ids) == 0)

    return GroundingVerificationResult(
        grounded_ok=grounded_ok,
        total_claims=total,
        verified_claims=verified_count,
        ungrounded_claims=ungrounded,
        grounding_rate_pct=rate,
        failure_breakdown=breakdown,
        findings=findings,
        checked_citation_ids=sorted(checked_ids),
        unknown_citation_ids=sorted(unknown_ids),
    )
