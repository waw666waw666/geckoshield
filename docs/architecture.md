# GeckoShield System Architecture & Technical Specification

> **Attribution**: [Data provided by CoinGecko](https://www.coingecko.com/en/api) | [On-chain data provided by GeckoTerminal](https://www.geckoterminal.com)

This document specifies the end-to-end architecture, mathematical risk scoring engine, Token-2022 security classification matrix, deterministic Hallucination Audit Gate, Solana Legacy Memo transaction wire format, and MCP JSON-RPC 2.0 tool schemas implemented in `GeckoShield` (`src/geckoshield/`).

---

## 1. Architectural Principles

1. **Deterministic Forensic Core**: Risk scoring, Token-2022 extension classification, SHA-256 provenance ledger construction, citation grounding verification, and Solana Legacy Transaction binary encoding execute deterministically in pure Python with zero LLM API dependency.
2. **Cryptographic Provenance First**: Every CoinGecko/GeckoTerminal HTTP response and Solana Mainnet RPC payload is canonicalized (`json.dumps(..., sort_keys=True, separators=(",", ":"))`) and hashed with `SHA-256`. Every factual claim in a generated memo binds to an immutable `EvidenceRecord` ID (`[CG-01..CG-10]`, `[SOL-01..SOL-12]`, `[GS-01..GS-02]`).
3. **Non-Bypassable Security Floor Gates**: Lethal on-chain backdoors (such as active `permanentDelegate`, `defaultAccountState=frozen`, or `transferFeeConfig > 1000 bps`) trigger hard minimum composite risk floors so deep liquidity reserves or high trading volume can never mask a critical rug vector.
4. **Strict Upstream Honesty**: Rate-limited public RPC calls (`getTokenLargestAccounts` HTTP `429`) record `status = "rpc_rate_limited"` and withhold exact holder percentages rather than substituting estimates. CoinGecko HTTP `429` fallbacks transparently disclose `data_source = "recorded_mainnet_snapshot"`.

---

## 2. End-to-End System Pipeline

```mermaid
flowchart TD
    UI["Web Security Console (Vanilla ES2020 + Solflare)"] --> API["FastAPI Server (src/geckoshield/api.py)"]
    MCPClient["AI Agent Client (Claude / Cursor / MCP)"] --> MCP["MCP JSON-RPC 2.0 Server (geckoshield-mcp)"]
    BlinkWallet["Solana Blink Client (Solflare / Actions v2)"] --> ActionsEP["Solana Actions Endpoints (/actions.json, /api/actions/attest)"]

    API --> Agent["GeckoShieldAgent Orchestrator (forensic_agent.py)"]
    MCP --> Agent
    ActionsEP --> Agent

    Agent --> CG["CoinGeckoClient 3-Tier Adapter (Pro / Demo / Public + 429 Snapshot)"]
    Agent --> SOL["SolanaInspector RPC Client (Batched getMultipleAccounts + Holder Pacing)"]

    CG --> CGHash["Canonical SHA-256 Telemetry Hash ([CG-01..CG-10])"]
    SOL --> T22["SPL & Token-2022 Extension Parser ([SOL-01..SOL-12])"]

    CGHash --> Ledger["Immutable EvidenceRecord Ledger (SHA-256 + UTC + Solana Slot)"]
    T22 --> Ledger

    CGHash --> RiskEngine["6-Dimension Risk Engine + Hard Rug/Wash Floor Gates ([GS-01..GS-02])"]
    T22 --> RiskEngine
    RiskEngine --> Ledger

    Ledger --> MemoGen["Citation-Bound Security Memo Generator"]
    MemoGen --> Gate["Hallucination Audit Gate (citation_verifier.py)"]
    Ledger --> Gate

    Gate -->|"ungrounded_claims > 0"| RejectMemo["HALLUCINATION_BLOCKED (Failure Taxonomy Report)"]
    Gate -->|"ungrounded_claims == 0"| Dossier["Verified AuditDossier + Attestation SHA-256"]

    Dossier --> RiskGate{"Risk Tier == CRITICAL_RUG_ALERT?"}
    RiskGate -->|"Yes (Risk >= 75.0)"| Block400["HTTP 400 Risk Gate Refusal (Grounded Citations)"]
    RiskGate -->|"No (SAFE / CAUTION / HIGH_RISK)"| TxBuilder["Pure-Python Legacy TX Builder (MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr)"]
    TxBuilder --> SimRPC["Solana Mainnet simulateTransaction (sigVerify=false)"]
    SimRPC --> BlinkResp["Unsigned Base64 TX + Compute Units + Simulation Logs"]
```

---

## 3. Audit, Grounding & On-Chain Attestation Sequence

```mermaid
sequenceDiagram
    participant Client as User / AI Agent
    participant Core as GeckoShield Core
    participant CG as CoinGecko / GeckoTerminal
    participant RPC as Solana Mainnet RPC
    participant Gate as Hallucination Audit Gate
    participant Wallet as Solflare / Blink Client

    Client->>Core: Audit mint or scan long-tail radar
    par Market Telemetry
        Core->>CG: GET /networks/solana/trending_pools, new_pools, tokens/{mint}/pools, ohlcv
        CG-->>Core: JSON:API pool metrics + HTTP timestamp
        Core->>Core: Canonical JSON SHA-256 -> [CG-01..CG-10]
    and On-Chain Mint Inspection
        Core->>RPC: POST getMultipleAccounts (jsonParsed, up to 100 mints)
        RPC-->>Core: Context slot + owner program + authorities + Token-2022 extensions
        Core->>Core: Classify extensions + SHA-256 -> [SOL-01..SOL-10]
        opt Single-Token Deep Audit
            Core->>RPC: POST getTokenLargestAccounts (rate-paced)
            RPC-->>Core: Top accounts OR HTTP 429 (honest rpc_rate_limited) -> [SOL-11..SOL-12]
        end
    end

    Core->>Core: Compute 6-Dimension Risk + Hard Rug/Wash Floor Gates -> [GS-01..GS-02]
    Core->>Core: Draft Citation-Bound Security Memo + attestation_sha256
    Core->>Gate: verify_memo_grounding(memo_text, evidence_ledger)
    Gate-->>Core: GroundingVerificationResult (grounded_ok=true, ungrounded_claims=0)
    Core-->>Client: Verified AuditDossier + Evidence Ledger

    Client->>Wallet: Preview Blink (GET /api/actions/attest/{mint})
    Wallet->>Core: POST /api/actions/attest/{mint} {account: Base58Pubkey}
    alt risk_tier == CRITICAL_RUG_ALERT
        Core-->>Wallet: HTTP 400 Risk Gate Refusal + grounded [SOL-xx]/[GS-01] citations
    else risk_tier in SAFE / CAUTION / HIGH_RISK
        Core->>RPC: POST getLatestBlockhash (commitment=finalized)
        RPC-->>Core: Recent blockhash + slot
        Core->>Core: Encode unsigned Solana Legacy Memo TX (Base64)
        Core->>RPC: POST simulateTransaction (encoding=base64, sigVerify=false)
        RPC-->>Core: err=null, unitsConsumed, Memo Program logs, simulation_slot
        Core-->>Wallet: Unsigned Base64 TX + simulation proof for wallet signing
    end
```

---

## 4. Mathematical Specification: 6-Dimension Risk Engine & Floor Gates

Implemented in `compute_risk_scores()` (`src/geckoshield/forensic_agent.py`), every audited token receives six bounded sub-scores `D_1 .. D_6 in [0.0, 100.0]`, where higher values indicate higher risk.

### 4.1 Dimension Definitions & Weights

| Index | Dimension | Weight `w_i` | Piecewise Scoring Formula |
|---|---|---|---|
| `D_1` | `authority_risk` | `0.24` | If mint account does not exist: `80.0`. Otherwise: `+55.0` if `mintAuthority != null`, `+55.0` if `freezeAuthority != null`, clamped to `100.0`. |
| `D_2` | `token2022_extension_risk` | `0.24` | `min(100.0, sum(finding.risk_points for finding in solana.extensions))` per Section 5 matrix. |
| `D_3` | `liquidity_depth_risk` | `0.18` | If no active pool: `65.0`. Base points by `reserve_in_usd`: `< $5K -> 95`, `< $15K -> 80`, `< $50K -> 58`, `< $150K -> 36`, `< $500K -> 18`, `>= $500K -> 6`. Add `fdv / reserve` surcharge: `> 50 -> +20`, `> 20 -> +12`, `> 10 -> +6`. Clamped to `100.0`. |
| `D_4` | `wash_volume_risk` | `0.16` | If no active pool: `40.0`. Base points by `turnover_ratio_24h = vol_24h / reserve`: `>= 50x -> 75`, `>= 20x -> 55`, `>= 10x -> 38`, `>= 5x -> 22`, `>= 2x -> 10`, `< 2x -> 0`. Add `tx_per_unique_trader_24h` bot surcharge: `>= 10x -> +25`, `>= 5x -> +15`, `>= 3x -> +8`. Add sell-lock asymmetry: `+35` if `buys >= 20` and `sells == 0`; else `+20` if `tx_total >= 40` and (`buy_sell_ratio > 8.0` or `< 0.15`). Clamped to `100.0`. |
| `D_5` | `holder_concentration_risk` | `0.08` | When `status == "verified"`: `90` if `top1 >= 50%` or `top10 >= 80%`; `68` if `top1 >= 25%` or `top10 >= 60%`; `42` if `top1 >= 12%` or `top10 >= 40%`; `22` if `top1 >= 5%` or `top10 >= 25%`; else `10`. When `rpc_rate_limited` or `skipped`: conservative `45.0` (percentages intentionally withheld). |
| `D_6` | `pool_maturity_volatility_risk` | `0.10` | If no active pool: `50.0`. Age points (`pool_age_hours`): `None -> 25`, `< 2h -> 55`, `< 12h -> 42`, `< 24h -> 30`, `< 72h -> 18`, `< 168h -> 10`, `>= 168h -> 4`. Volatility points (`abs(price_change_24h_pct)`): `>= 80% -> 40`, `>= 50% -> 28`, `>= 25% -> 16`, `>= 10% -> 8`, `< 10% -> 2`. Sum clamped to `100.0`. |

### 4.2 Weighted Composite Score

```text
R_base = 0.24 * D_1 + 0.24 * D_2 + 0.18 * D_3 + 0.16 * D_4 + 0.08 * D_5 + 0.10 * D_6
```

### 4.3 Hard Critical Rug & Behavioral Floor Gates

To prevent high pool liquidity or benign age metrics from diluting lethal contract backdoors, `R_base` is elevated via deterministic floor overrides before tier assignment:

| Priority | Trigger Condition | Minimum Composite Risk Floor | Max Resulting Safety Score |
|---|---|---|---|
| **Floor 1 (Lethal Rug)** | `has_permanent_delegate` OR `has_frozen_default_state` OR `transfer_fee_bps > 1000` OR (`exists` and both `mintAuthority` and `freezeAuthority` active) | `R = max(R, 86.0)` | `<= 14.0 / 100` (`CRITICAL_RUG_ALERT`) |
| **Floor 2 (Severe Lock/Hook)** | (`exists` and active `freezeAuthority`) OR `has_transfer_hook` OR `is_non_transferable` | `R = max(R, 78.0)` | `<= 22.0 / 100` (`CRITICAL_RUG_ALERT`) |
| **Floor 3 (High Supply/Tax)** | (`exists` and active `mintAuthority`) OR `transfer_fee_bps > 500` | `R = max(R, 64.0)` | `<= 36.0 / 100` (`HIGH_RISK`) |
| **Floor 4 (Behavioral Honeypot)** | `tx_buys_24h >= 20` AND `tx_sells_24h == 0` | `R = max(R, 78.0)` | `<= 22.0 / 100` (`CRITICAL_RUG_ALERT`) |
| **Floor 5 (Extreme Wash)** | `D_4 >= 85.0` OR (`D_4 >= 70.0` AND `D_3 >= 55.0`) | `R = max(R, 56.0)` | `<= 44.0 / 100` (`HIGH_RISK`) |
| **Floor 6 (Micro-Cap Launch Volatility)** | `reserve_in_usd < $5,000` AND `D_6 >= 60.0` | `R = max(R, 52.0)` | `<= 48.0 / 100` (`HIGH_RISK`) |

### 4.4 Final Score & Risk Tier Mapping

```text
overall_risk_score = round(min(100.0, max(0.0, R)), 1)
safety_score       = round(100.0 - overall_risk_score, 1)
```

| Composite Risk Range | Safety Score Range | Risk Tier | Solana Blink Attestation Gate |
|---|---|---|---|
| `>= 75.0` | `<= 25.0` | `CRITICAL_RUG_ALERT` | **BLOCKED** (`GET disabled=true`, `POST HTTP 400`) |
| `50.0 <= R < 75.0` | `25.0 < S <= 50.0` | `HIGH_RISK` | Permitted with explicit `HIGH_RISK` Memo tier tag |
| `28.0 <= R < 50.0` | `50.0 < S <= 72.0` | `CAUTION` | Permitted with explicit `CAUTION` Memo tier tag |
| `< 28.0` | `> 72.0` | `SAFE` | Permitted with `SAFE` Memo tier tag |

---

## 5. Token-2022 Extension & Mint Authority Security Matrix

Implemented in `classify_token2022_extensions()` and `parse_solana_mint_account()` (`src/geckoshield/solana_inspector.py`):

| Control / Extension | Condition Evaluated | Severity | Risk Points | Dangerous Flag | Floor Override | Ledger ID |
|---|---|---|---|---|---|---|
| `permanentDelegate` | Non-null `delegate` pubkey | `CRITICAL` | `65` | Yes | `86.0` | `[SOL-06]` |
| `permanentDelegate` | Null (revoked) `delegate` | `BENIGN` | `0` | No | None | `[SOL-06]` |
| `defaultAccountState` | `accountState == "frozen"` | `CRITICAL` | `65` | Yes | `86.0` | `[SOL-08]` |
| `defaultAccountState` | `initialized` / non-frozen | `BENIGN` | `0` | No | None | `[SOL-08]` |
| `transferHook` | Non-null `programId` | `HIGH` | `45` | Yes | `78.0` | `[SOL-07]` |
| `transferHook` | Null `programId`, non-null mutable `authority` | `HIGH` | `35` | Yes | `78.0` | `[SOL-07]` |
| `transferHook` | Null `programId` and null `authority` | `BENIGN` | `0` | No | None | `[SOL-07]` |
| `transferFeeConfig` | `max(newer_bps, older_bps) > 1000` (`> 10%`) | `CRITICAL` | `60` | Yes | `86.0` | `[SOL-05]` |
| `transferFeeConfig` | `500 < bps <= 1000` (`5%–10%`) | `HIGH` | `50` (mutable) / `40` (immutable) | Yes | `64.0` | `[SOL-05]` |
| `transferFeeConfig` | `0 < bps <= 500` AND mutable `transferFeeConfigAuthority` | `MEDIUM` | `25` | Yes | None | `[SOL-05]` |
| `transferFeeConfig` | `bps == 0` AND mutable `transferFeeConfigAuthority` | `MEDIUM` | `20` | Yes | None | `[SOL-05]` |
| `transferFeeConfig` | `0 < bps <= 500` AND revoked authority (immutable) | `LOW` | `10` | No | None | `[SOL-05]` |
| `transferFeeConfig` | `bps == 0` AND revoked authority | `BENIGN` | `0` | No | None | `[SOL-05]` |
| `nonTransferable` | Present (soulbound mint) | `HIGH` | `50` | Yes | `78.0` | `[SOL-09]` |
| `pausable` / `pausableConfig` | Active `authority` or `paused == true` | `HIGH` | `40` | Yes | None | `[SOL-04]` |
| `mintCloseAuthority` | Non-null `closeAuthority` | `MEDIUM` | `20` | Yes | None | `[SOL-04]` |
| `mintAuthority` | Non-null pubkey | `CRITICAL` | `55` (in `D_1`) | Authority active | `64.0` (`86.0` with freeze) | `[SOL-02]` |
| `freezeAuthority` | Non-null pubkey | `CRITICAL` | `55` (in `D_1`) | Authority active | `78.0` (`86.0` with mint) | `[SOL-03]` |
| Metadata / Group Extensions | `metadataPointer`, `tokenMetadata`, `groupPointer`, `groupMemberPointer`, `tokenGroup`, `tokenGroupMember` | `BENIGN` | `0` | No | None | `[SOL-04]` |

---

## 6. Hallucination Audit Gate: Formal Verification Specification

Implemented in `src/geckoshield/citation_verifier.py`, `verify_memo_grounding(memo_text, evidence_ledger)` enforces zero-hallucination guarantees over every generated or externally edited due-diligence memo.

### 6.1 Evidence Ledger Schema (`EvidenceRecord`)

Each dossier builds an immutable list of `EvidenceRecord` items containing `{id, provider, endpoint, metric_key, value, formatted_value, unit, timestamp_utc, solana_slot, payload_sha256}`:

- **CoinGecko / GeckoTerminal (`CG-01..CG-10`)**: `price_usd`, `reserve_in_usd`, `volume_24h_usd`, `turnover_ratio_24h`, `price_change_24h_pct`, `tx_total_24h`, `unique_traders_24h`, `tx_per_unique_trader_24h`, `pool_age_hours` (when available), `fdv_usd` (when available).
- **Solana Mainnet RPC (`SOL-01..SOL-12`)**: `token_program`, `mint_authority_revoked`, `freeze_authority_revoked`, `dangerous_extensions_count`, `transfer_fee_bps`, `has_permanent_delegate`, `has_transfer_hook`, `has_frozen_default_state`, `is_non_transferable`, `solana_slot`, `top1_holder_pct` (or `holder_concentration_status` when rate-limited/skipped), `top10_holder_pct` (when verified).
- **GeckoShield Scoring Engine (`GS-01..GS-02`)**: `safety_score`, `overall_risk_score`.

The dossier-level `attestation_sha256` hashes `{version: "GeckoShield:v1", mint, pool_address, risk_tier, safety_score, overall_risk_score, solana_slot, evidence_hashes, grounded_ok}`.

### 6.2 Quantitative Extraction, Citation Binding & Tolerance Rules

1. **Sentence & Structural Masking**: Lines are split without breaking decimal numbers. Non-claim structural tokens (`[XX-00]`, `Token-2022`, `SPL-Token`, `SHA-256`, `Top-1/5/10`, `24h/1h/6h/5m`, `6-dimension`, `v1`, ISO-8601 UTC timestamps, 32–44 char Base58 addresses, 16–64 char hex digests) are masked in-place with spaces so character spans remain exact.
2. **Typed Claim Extraction**: Non-overlapping spans are extracted for `usd` (`$...` with `K/M/B/T` multipliers), `score` (`X/100`), `pct` (`±X%`), `bps` (`X bps`), `ratio` (`Xx`), `hours` (`X hours/hrs`), `slot` (`slot NNNNNN+`), and `count` (named counts or comma-separated integers).
3. **Inline-First Citation Binding**: For each claim, the verifier looks first for an inline citation bracket group (`[A-Z]{2,4}-\d{2,3}`) occurring between the end of the claim and the start of the next claim; if absent, it falls back to sentence-level citations.
4. **Unit Compatibility & Numeric Equivalence**:

| Claim Kind | Compatible Ledger Units | Equivalence Tolerance |
|---|---|---|
| `bps` | `bps` | Exact: `|c - e| <= 1e-6` |
| `score` | `score` | `|c - e| <= 0.15` |
| `count` | `count`, `slot` | Exact (`<= 1e-6`) when `|e| <= 200`; else `|c - e| <= max(1.0, 0.005 * |e|)` |
| `pct` citing `bps` | `bps` | Converts `e_pct = e_bps / 100.0`, then applies `pct` tolerance |
| `usd`, `pct`, `ratio`, `hours` | Matching unit (`pct` also accepts `bps`, `score`) | Zero guard: `|c| <= 1e-9` if `|e| < 1e-12`. Small-value floors: `<= 0.02` (`pct`/`ratio` with `|e| < 1.0`), `<= 0.06` (`hours` with `|e| < 2.0`). General display-rounding bound: relative error `|c - e| / |e| <= 0.012` (`1.2%`) |

### 6.3 On-Chain Boolean Fact Contradiction Verification

For every sub-clause mentioning `mintAuthority`, `freezeAuthority`, `permanentDelegate`, `transferHook`, `defaultAccountState`, or `nonTransferable`:

- The clause is isolated on `[,;|]` boundaries so polarity adjectives from neighboring clauses cannot bleed across topics.
- Lexical polarity detects safe assertions (`revoked`, `absent`, `initialized`, `transferable`) vs. unsafe assertions (`active`, `detected`, `frozen`, `soulbound`), with explicit negation precedence (`not revoked` -> unsafe) and nearest-token disambiguation.
- The verifier validates that (a) a valid citation ID is present, (b) the cited record's `metric_key` matches that security topic, and (c) the asserted safe/unsafe state agrees with the ledger ground truth.

### 6.4 Failure Taxonomy & Pass Criterion

Every finding receives one of five statuses:

- `VERIFIED`: Valid citation ID, compatible unit/topic, and value matches ledger truth within tolerance.
- `FABRICATED_VALUE`: Valid citation ID, but numeric value diverges beyond tolerance or cited ID does not cover the asserted topic.
- `MISSING_CITATION`: Numeric claim or security-state assertion lacks any `[XX-00]` citation.
- `UNKNOWN_CITATION_ID`: Referenced citation ID does not exist in `evidence_ledger`.
- `CONTRADICTED_FACT`: Security-state polarity contradicts the on-chain Solana ledger record.

```text
grounded_ok = (ungrounded_claims == 0) AND (len(unknown_citation_ids) == 0)
```

---

## 7. Solana Legacy Transaction Wire Format & Blinks Spec v2

### 7.1 Pure-Python SPL Memo Legacy Transaction (`src/geckoshield/solana_actions.py`)

`build_memo_transaction_base64(fee_payer_pubkey, memo_text, recent_blockhash)` encodes an unsigned Solana Legacy Transaction directly to bytes without Rust/C bindings, targeting the official SPL Memo Program (`MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr`):

| Byte Offset | Field | Encoding | Exact Value / Rule |
|---|---|---|---|
| `0` | Signature Count | `compact-u16` | `0x01` (`1` required signature) |
| `1..64` | Unsigned Signature Slot | `64` raw bytes | `0x00 * 64` (placeholder for wallet signing) |
| `65..67` | Message Header | `3` raw bytes | `[0x01, 0x00, 0x01]` (`1` required sig, `0` readonly signed, `1` readonly unsigned) |
| `68` | Account Key Count | `compact-u16` | `0x02` (`2` account keys) |
| `69..100` | Account Key `0` | `32` bytes (Base58 decoded) | `fee_payer_pubkey` (writable signer) |
| `101..132` | Account Key `1` | `32` bytes (Base58 decoded) | `MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr` (readonly unsigned) |
| `133..164` | Recent Blockhash | `32` bytes (Base58 decoded) | Live finalized Mainnet blockhash via `getLatestBlockhash` |
| `165` | Instruction Count | `compact-u16` | `0x01` (`1` compiled instruction) |
| `166` | `program_id_index` | `u8` | `0x01` (points to Account Key `1`: SPL Memo Program) |
| `167..168` | Account Indices | `compact-u16(1)` + `u8` | `[0x01, 0x00]` (passes Fee Payer at index `0` as signer) |
| `169..` | Instruction Data | `compact-u16(len)` + UTF-8 bytes | Deterministic Memo payload (`<= 566` UTF-8 bytes) |

**Attestation Memo Payload Schema**:

```text
GeckoShield:v1|mint=<BASE58_MINT>|tier=<RISK_TIER>|safety=<SAFETY_1DP>|sha256=<FIRST_16_HEX>|slot=<SOLANA_SLOT>
```

**Verified Live Mainnet Simulation Results**:

- **Benchmark Cohort Verification** (`CATE`, `Ai66LHZG9MCzg1WKdawwqduVAXpNDUuV8M3uyq5ppump`, `SAFE`, `91.8/100`): `396`-char Base64 TX (`125`-byte Memo payload), simulated live on Solana Mainnet at **Slot `476,957,083`**, consuming **`59,248 CU`**, returning **`err=null`**.
- **Interactive Web Console Blink Verification**: Live Mainnet `simulateTransaction` returned **`err=null`** at **Slot `476,960,081`**, consuming **`60,870 CU`**.

### 7.2 Solana Actions / Blinks HTTP Contract

All Actions responses include:

- `X-Action-Version: 2.2`
- `X-Blockchain-Ids: solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp`
- Permissive Actions CORS headers (`Access-Control-Allow-Origin: *`, `GET,POST,OPTIONS`)

| Route | Behavior |
|---|---|
| `GET /actions.json` | Returns Solana Actions discovery rules mapping `/api/actions/**` and `/attest/**` to `/api/actions/attest/**`. |
| `GET /api/actions/attest/{mint}` | Returns Blink card metadata (`icon`, `title`, `description`, `label`, `links.actions`, `geckoshield_verdict`). Sets `disabled: true` and attaches grounded `error.message` if `risk_tier == "CRITICAL_RUG_ALERT"`. |
| `POST /api/actions/attest/{mint}` | Validates Base58 `account`. If `risk_tier == "CRITICAL_RUG_ALERT"`, returns **HTTP `400`** with `risk_tier`, `red_flags`, `attestation_sha256`, and grounded refusal message. Otherwise builds the unsigned SPL Memo Legacy TX, runs Mainnet `simulateTransaction`, and returns `{type: "transaction", transaction, memo_text, simulation_verified, simulation_slot, simulation_logs}`. |

---

## 8. MCP JSON-RPC 2.0 Protocol & Tool Schemas

Implemented in `src/geckoshield/mcp_server.py` (protocol version `2024-11-05`, server name `geckoshield-mcp`, version `0.1.0`), accessible both via line-delimited stdio (`geckoshield-mcp`) and the FastAPI bridge (`GET /api/mcp/tools`, `POST /api/mcp/call`).

### Supported JSON-RPC 2.0 Methods

- `initialize` -> Returns protocol version `2024-11-05`, `serverInfo`, and `capabilities.tools`.
- `notifications/initialized` -> Notification acknowledgment (no response emitted).
- `ping` -> Health liveness check (`{}`).
- `tools/list` -> Returns JSON Schema definitions for all 5 tools.
- `tools/call` -> Executes a named tool and returns both formatted `content[0].text` and machine-readable `structuredContent` with `isError`.

### Exposed Tool Schemas

| Tool Name | Required Args | Optional Args & Defaults | Return Contract |
|---|---|---|---|
| `scan_solana_long_tail_pools` | *(none)* | `limit: int = 15` (`1..30`), `category: "all" \| "trending" \| "new" = "all"`, `refresh: bool = false` | Ranked pool list with 6-dimension scores, `token_program`, `dangerous_extensions`, `transfer_fee_bps`, turnover metrics, summary counts, and CoinGecko attribution. |
| `audit_solana_token` | `mint: string` | `include_ohlcv: bool = true`, `include_holders: bool = true`, `refresh: bool = false` | Complete `AuditDossier` including `risk_dimensions`, `solana` inspection, `ohlcv`, `evidence_ledger`, `security_memo`, `grounding_verification`, and `attestation_sha256`. |
| `verify_memo_grounding` | `mint: string`, `memo_text: string` | *(none)* | `{mint, symbol, verification}` containing `grounded_ok`, `verified_claims`, `ungrounded_claims`, `failure_breakdown`, and per-claim `findings`. |
| `detect_wash_volume_anomalies` | *(none)* | `min_turnover_ratio: number = 5.0`, `limit: int = 15` (`1..30`) | Pools sorted descending by `turnover_ratio_24h` and `tx_per_unique_trader_24h`, flagging wash-volume and bot-burst candidates. |
| `build_audit_attestation_blink` | `mint: string` | `account: string`, `base_url: string = "http://127.0.0.1:8000"` | Returns `action_metadata` (Actions v2 GET payload), `blocked: bool`, and either `transaction_result` (unsigned Base64 Memo TX) or grounded `block_reason` + `red_flags`. |

---

## 9. FastAPI HTTP Surface

Hosted by `src/geckoshield/api.py`:

| Method & Path | Role |
|---|---|
| `GET /` | Serves the single-screen Web Security Console (`web/index.html`, `/styles.css`, `/app.js`) |
| `GET /api/health` | Service health, active CoinGecko tier, Solana RPC URL, snapshot mint count, benchmark availability, and attribution |
| `GET /api/radar` | Combined live trending + newly launched long-tail Solana pool radar (`?refresh=false&category=all&limit=30`) |
| `GET /api/audit/{mint}` | Deep single-mint forensic dossier (`?refresh=false&include_ohlcv=true&include_holders=true`) |
| `POST /api/verify-memo` | Runs the Hallucination Audit Gate against a mint's ledger or supplied `evidence_ledger` |
| `GET /api/benchmark` | Returns verified benchmark JSON (`longtail-audit-benchmark.json`) + chart URLs |
| `GET /api/evidence/{filename}` | Serves sanitized evidence artifacts from `docs/evidence/` |
| `GET /api/mcp/tools` | Lists the 5 MCP tool JSON Schemas |
| `POST /api/mcp/call` | Executes any MCP tool over HTTP for the interactive MCP Lab |
| `GET /actions.json` | Solana Actions v2 discovery manifest |
| `OPTIONS/GET/POST /api/actions/attest/{mint}` | Risk-gated Solana Blink metadata & unsigned SPL Memo transaction issuer |
