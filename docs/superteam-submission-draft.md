# Superteam Earn Submission Draft — GeckoShield

> Copy-paste ready submission package for **Long Tail: A CoinGecko API Hackathon on Solana**.
> Replace ONLY the three clearly marked upload placeholders (`https://github.com/waw666waw666/geckoshield`, `https://raw.githubusercontent.com/waw666waw666/geckoshield/main/demo/demo-video.mp4`, `https://github.com/waw666waw666/geckoshield`) prior to final submission.

---

## 1. Superteam Earn Form Fields

- **Target Listing**: `https://superteam.fun/earn/listing/long-tail-ai-agents-with-coingecko-data`
- **Track**: `AI Agents with CoinGecko Data`
- **Project Name**: `GeckoShield`
- **Builder Handle**: `BAClark`
- **Tagline (125 / 140 chars)**:
  `Zero-hallucination Solana token due-diligence agent: CoinGecko telemetry, Token-2022 backdoor detection, MCP & Solana Blinks.`
- **GitHub Repository URL**: `https://github.com/waw666waw666/geckoshield`
- **Demo Video URL (< 3:00)**: `https://raw.githubusercontent.com/waw666waw666/geckoshield/main/demo/demo-video.mp4`
- **Optional Live Demo URL**: `https://github.com/waw666waw666/geckoshield`
- **License**: `MIT`
- **Mandatory Attribution**:
  - [Data provided by CoinGecko](https://www.coingecko.com/en/api)
  - [On-chain data provided by GeckoTerminal](https://www.geckoterminal.com)

---

## 2. Short Project Description (Elevator Pitch Field)

**GeckoShield** is a zero-hallucination Solana long-tail token and pool due-diligence agent that fuses live CoinGecko/GeckoTerminal DEX telemetry with direct Solana Mainnet SPL and Token-2022 bytecode inspection, cryptographic SHA-256 citation verification, an MCP server (`geckoshield-mcp` + `SKILL.md`), and risk-gated Solana Actions/Blinks.

Every quantitative figure and on-chain authority claim in a GeckoShield Security Memo is cryptographically bound to an immutable `EvidenceRecord` (`[CG-01..CG-10]`, `[SOL-01..SOL-12]`, `[GS-01..GS-02]`) and enforced by a deterministic Hallucination Audit Gate that caught **50/50 (100%)** adversarial fabrications with **0% false positives** across 30 live Solana Mainnet pools (`707/707` verified claims). When lethal Token-2022 backdoors are found (`25/25` synthetic detection, plus 2 live trending Mainnet tokens caught with mutable `transferFeeConfig`), GeckoShield blocks clean attestation Blinks with HTTP `400`; for verified non-critical tokens, it builds pure-Python unsigned SPL Memo transactions verified live on Solana Mainnet via `simulateTransaction`.

*Data provided by CoinGecko (`https://www.coingecko.com/en/api`). On-chain data provided by GeckoTerminal (`https://www.geckoterminal.com`).*

---

## 3. Full Technical Writeup (Aligned to All 5 Official Judging Criteria)

### 3.1 Usefulness — Solving Real Daily Losses for Traders & Autonomous Agents

Solana's long-tail DEX ecosystem launches thousands of tokens daily across PumpSwap, Raydium, Meteora, and Pump.fun. Both human traders and autonomous AI agents face two urgent, recurring problems:

1. **Silent LLM Hallucinations**: Naive LLM token-research agents routinely fabricate spot prices, exaggerate pool liquidity, misquote wash-volume ratios, or claim `mintAuthority` is revoked when it is still active.
2. **Hidden Token-2022 Backdoors & Wash-Turnover Traps**: In our live Mainnet cohort of 30 pools (`15` trending + `15` newly launched at Slot `476,957,067`), **26 of 30 tokens** were deployed on Token-2022 (`TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb`). Checking only `mintAuthority` and `freezeAuthority` misses lethal Token-2022 extensions—such as `permanentDelegate`, `transferHook`, mutable `transferFeeConfig`, `defaultAccountState=frozen`, and `nonTransferable`—as well as wash-trading anomalies reaching **113.085x** 24h volume-to-liquidity turnover.

GeckoShield is immediately usable across three production workflows:
- **AI Agents & Developer IDEs**: Install `geckoshield-mcp` + `SKILL.md` in Claude Desktop, Claude Code, or Cursor to call 5 deterministic security tools before quoting or executing a swap.
- **Security Analysts & Traders**: Launch the single-screen Web Security Console to monitor the Long-Tail Pool Radar, inspect arbitrary mints, test memo grounding interactively, and preview Solana Blinks.
- **On-Chain Verifiable Attestations**: Issue risk-gated Solana Actions/Blinks v2 cards that refuse `CRITICAL_RUG_ALERT` tokens and anchor verified audit digests to the Solana SPL Memo Program.

---

### 3.2 CoinGecko Data at Work — Deep Long-Tail Telemetry & Cryptographic Provenance

CoinGecko and GeckoTerminal data directly drive GeckoShield's radar discovery, 4 of its 6 risk scoring dimensions, wash-turnover anomaly detection, OHLCV forensics, and immutable provenance ledger:

- **3-Tier Seamless Adapter (`src/geckoshield/coingecko_client.py`)**:
  - **Tier 1 (`pro_analyst`)**: Uses `COINGECKO_PRO_API_KEY` against `pro-api.coingecko.com/api/v3` and `pro-api.coingecko.com/api/v3/onchain`.
  - **Tier 2 (`demo_hybrid`)**: Uses `COINGECKO_DEMO_API_KEY` against `api.coingecko.com/api/v3` paired with `api.geckoterminal.com/api/v2`.
  - **Tier 3 (`public_zero_key`)**: Runs out of the box with zero API keys required.
- **7 Integrated Endpoints**: `/simple/price` (live SOL benchmark `$64.27`, `$5.04B` 24h volume, `-10.95%` 24h change), `/search/trending`, `/networks/solana/trending_pools`, `/networks/solana/new_pools`, `/networks/solana/tokens/{mint}/pools`, `/networks/solana/pools/{pool}/ohlcv/hour`, and `/networks/solana/pools/{pool}/trades`.
- **SHA-256 Grounded Ledger (`[CG-01..CG-10]`)**: Every CoinGecko/GeckoTerminal response is canonicalized and SHA-256 hashed into typed `EvidenceRecord` entries (price, reserve liquidity, 24h volume, turnover ratio, 24h price change, transaction count, unique traders, tx-per-trader ratio, pool age, FDV).
- **Live Long-Tail Discoveries Driven by CoinGecko/GeckoTerminal**: Across 30 live Mainnet pools, GeckoShield flagged **8 wash-turnover anomalies (`>= 10x`)**, led by `ishoespeed` (**`113.085x`** turnover: `$1,211,382.12` 24h vol on `$10,712.16` liquidity) and `Jellykit` (**`92.583x`** turnover: `$3,399,791.94` 24h vol on `$36,721.56` liquidity, `-85.89%` 24h price change).
- **Resilience & Brand Attribution**: Built-in rate pacing, bounded HTTP `429` retry with exponential backoff, and verified Mainnet snapshot fallback ensure evaluators never hit unhandled rate-limit failures. Both **[Data provided by CoinGecko](https://www.coingecko.com/en/api)** and **[On-chain data provided by GeckoTerminal](https://www.geckoterminal.com)** are prominently displayed in the Web UI, README, generated memos, API responses, and Blink descriptions.

---

### 3.3 Execution — End-to-End Verified Benchmarks & Reproducibility

GeckoShield is shipped with zero mocked outcomes, zero fabricated numbers, and a one-command zero-key setup (`pip install -e ".[dev]"`):

| Verification Benchmark | Measured Ground Truth |
|---|---|
| Live Solana Mainnet Cohort (`Slot 476,957,067`) | `30` live pools (`15` trending + `15` new), `26` Token-2022 / `4` SPL, mean Safety Score `66.42/100` (`17 SAFE`, `1 CAUTION`, `12 HIGH_RISK`, `0 CRITICAL_RUG_ALERT`) |
| Live Memo Grounding Verification | **`707 / 707` claims verified (`100.0%`)**, `0` ungrounded claims across all 30 live memos |
| Adversarial Hallucination Audit Gate | **`50 / 50` hallucinations caught (`100.0%`)** across 7 attack categories (`8` altered spot price, `8` spoofed liquidity, `8` altered wash turnover, `8` uncited numeric claims, `6` unknown citation IDs, `6` contradicted on-chain facts, `6` spoofed safety scores); **`0 / 30` (`0.0%`)** clean false positives |
| Synthetic Token-2022 & Authority Backdoor Suite | **`25 / 25` malicious backdoors detected (`100.0% TPR`)**, **`0 / 5` benign controls flagged (`0.0% FPR`)** across `permanentDelegate`, `transferHook`, `transferFeeConfig`, `defaultAccountState=frozen` / `nonTransferable`, and active mint/freeze authorities |
| Deterministic Offline Unit & Integration Tests | **`15 / 15` `pytest` PASS** (zero network dependency, full FastAPI + MCP + BOM + Actions + Base58 validation + Parser + Verifier coverage) |
| Headless Browser UI QA (`1920x1080` Playwright) | **`0` console / page / HTTP errors** across all 4 dark/light console views (`scrollWidth == 1920`, `scrollHeight == 1080`) |

---

### 3.4 Solana Integration — Protocol-Level Token-2022 Forensics, Actions/Blinks v2 & Live Mainnet Memo Simulation

Solana is central to GeckoShield's verification engine and user action surface:

1. **Batched Mainnet `getMultipleAccounts` (`jsonParsed`) Forensics**: Audits all 30 radar mints in a single Solana Mainnet RPC call at Slot `476,957,067`, parsing SPL and Token-2022 authorities and extensions deterministically. Even with revoked mint/freeze authorities, GeckoShield flagged **2 live trending tokens (`TERMINUS` and `SI`)** with active `transferFeeConfig` (`100 bps` / `1.00%`) and **mutable `transferFeeConfigAuthority`**. When public RPC rate-limits `getTokenLargestAccounts` (`HTTP 429`), GeckoShield strictly reports `rpc_rate_limited` and withholds holder shares rather than fabricating percentages.
2. **Risk-Gated Solana Actions / Blinks v2**: Serves spec-compliant `GET /actions.json` and `GET/POST/OPTIONS /api/actions/attest/{mint}` (`X-Action-Version: 2.2`, `X-Blockchain-Ids: solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp`). Any `CRITICAL_RUG_ALERT` token disables the Blink card (`disabled: true`) and triggers a hard **HTTP `400`** refusal containing grounded `[GS-01]` and `[SOL-xx]` citations.
3. **Pure-Python SPL Memo Legacy Transaction Builder & Live Mainnet `simulateTransaction`**: Encodes spec-compliant unsigned Base64 Solana Legacy Transactions targeting `MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr` with a live finalized blockhash and compact SHA-256 audit payload (`GeckoShield:v1|mint=...|tier=...|safety=...|sha256=...|slot=...`). Verified live on Solana Mainnet RPC (`simulateTransaction`, `sigVerify=false`):
   - **Benchmark Verification (`CATE`, `SAFE`, `91.8/100`)**: **PASS** at Slot **`476,957,083`** (`59,248 CU`, `err=null`, `396`-char Base64 TX).
   - **Live UI Blink Verification**: **PASS** at Slot **`476,960,081`** (`60,870 CU`, `err=null`).
4. **Solflare Wallet Standard Support**: Browser console detects `window.solflare` / `window.solana.isSolflare` for live transaction signing while providing zero-friction Read-Only Simulation Mode when no browser wallet extension is present.

---

### 3.5 Design & Demo — Crisp Single-Screen Terminal & Full Visual Proof

- **Zero-Dependency Institutional Console (`web/`)**: Built in pure vanilla ES2020 and semantic CSS with dark/light theme parity, `100dvh` zero-outer-scroll desktop ergonomics (`1920x1080`), zero emojis, zero native modal/select defects, and `0` console, page, or HTTP errors verified via headless Playwright across all views.
- **4 Purpose-Built Views**:
  1. `Long-Tail Pool Radar` (live risk-ranked pool table, SOL CoinGecko ticker, wash-turnover badges, one-click audit).
  2. `Token Forensic Dossier` (arbitrary mint search, SPL/Token-2022 authority & extension matrix, 6-dimension risk breakdown, citation-highlighted memo, and SHA-256 Evidence Ledger; backend `/api/audit/{mint}` and MCP also return 24h hourly OHLCV candles).
  3. `Hallucination Gate & MCP Lab` (one-click hallucination injection proving instant interception + live MCP tool runner).
  4. `Solana Blinks & Benchmarks` (interactive Blink card preview, live Mainnet `simulateTransaction` output, and cohort charts).
- **Evidence Assets Included in Repo**: 4 live `1920x1080` console screenshots (`demo/screenshots/01..04`), 2 `1600x900` publication-grade benchmark charts (`docs/evidence/`), full architecture specification (`docs/architecture.md`), and `< 3:00` narrated demo video (`https://raw.githubusercontent.com/waw666waw666/geckoshield/main/demo/demo-video.mp4`).

---

## 4. Pre-Submission Verification & Compliance Checklist

| Requirement | Status | Evidence / Notes |
|---|---|---|
| MIT Open-Source License | Ready | `LICENSE` present in repository root |
| `.env.example` Provided & Zero Leaked Secrets | Ready | `.env.example` contains placeholders only; `.env` excluded in `.gitignore`; zero real API keys or personal credentials anywhere in repo |
| Mandatory CoinGecko Attribution | Ready | `Data provided by CoinGecko` (`https://www.coingecko.com/en/api`) in UI, `README.md` header & footer, generated memos, API payloads, and this draft |
| Mandatory GeckoTerminal Attribution | Ready | `On-chain data provided by GeckoTerminal` (`https://www.geckoterminal.com`) in UI, `README.md` header & footer, generated memos, API payloads, and this draft |
| Mandatory `README.md` Sections (`How CoinGecko API is Used` & `How Solana is Used`) | Ready | Present with exact endpoints, 3-tier adapter, Token-2022 findings, Actions/Blinks v2, and live simulation proofs |
| 2–4 Real UI Screenshots + Benchmark Charts in `README.md` | Ready | 4 real `1920x1080` UI screenshots + 2 `1600x900` benchmark charts embedded with verified relative links |
| Zero Fabricated Data / Grounded Evidence | Ready | All metrics directly match `docs/evidence/longtail-audit-benchmark.json`, live UI simulation, and offline `pytest` (`15/15`) |
| Demo Video Length `< 3:00` | Pending Upload | Confirm uploaded video at `https://raw.githubusercontent.com/waw666waw666/geckoshield/main/demo/demo-video.mp4` is strictly under `3:00` before submitting |
| Final Public Links Inserted | Pending Upload | Replace `https://github.com/waw666waw666/geckoshield`, `https://raw.githubusercontent.com/waw666waw666/geckoshield/main/demo/demo-video.mp4`, and `https://github.com/waw666waw666/geckoshield` on Superteam Earn form |
