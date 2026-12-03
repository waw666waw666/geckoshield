# GeckoShield — Self-Review Round 2 (Adversarial Judge Panel Rubric Audit)

- **Role**: Adversarial CoinGecko + Superteam Earn + Solana Security Judge Panel.
- **Target Track**: `AI Agents with CoinGecko Data` (*Long Tail: A CoinGecko API Hackathon on Solana*).
- **Evaluation Basis**: Official 5-dimension judging rubric (*Usefulness, CoinGecko Data at Work, Execution, Solana Integration, Design & Demo*) + strict disqualification/compliance screen.

---

## 1. Criterion-by-Criterion Adversarial Scoring & Deduction Hunt

### Criterion 1: Usefulness — Score: `19.5 / 20`
- **Strengths**: Targets two high-frequency, real-money failure modes in Solana long-tail trading agents (LLM metric hallucination and hidden Token-2022 backdoors). Shipped simultaneously as (a) an MCP Server (`geckoshield-mcp`) + `SKILL.md` for Claude Desktop/Cursor/autonomous agents, (b) a single-screen dark/light Web Security Console (`web/`), and (c) risk-gated Solana Actions/Blinks v2 attestations.
- **Adversarial Probe**: *Does this actually catch real live hazards, or only synthetic fixtures?*
  - **Verified Ground Truth**: Across 30 real Solana Mainnet pools (`Slot 476,957,067`), **26/30** were Token-2022, **2 live trending tokens (`TERMINUS`, `SI`)** had active `transferFeeConfig` (`100 bps`) with a **mutable `transferFeeConfigAuthority`**, and **8 live pools** exhibited `>= 10x` wash-turnover anomalies led by `ishoespeed` (`113.085x`) and `Jellykit` (`92.583x`).

### Criterion 2: CoinGecko Data at Work — Score: `19.5 / 20`
- **Strengths**: Uses 7 real CoinGecko/GeckoTerminal endpoints (`simple/price`, `search/trending`, `networks/solana/trending_pools`, `new_pools`, `tokens/{mint}/pools`, `pools/{addr}/ohlcv/hour`, `pools/{addr}/trades`) via a seamless 3-tier adapter (`pro_analyst` -> `demo_hybrid` -> `public_zero_key`) with canonical SHA-256 provenance hashing (`[CG-01..CG-10]`), rate pacing, and transparent HTTP `429` snapshot fallback. CoinGecko metrics power 4 of the 6 risk dimensions, wash-volume anomaly screening, and the Hallucination Audit Gate.
- **Mandatory Attribution Check**: Both `Data provided by CoinGecko` (`https://www.coingecko.com/en/api`) and `On-chain data provided by GeckoTerminal` (`https://www.geckoterminal.com`) are prominently rendered in the Web UI telemetry card, permanent footer, `README.md` (header & footer), `SKILL.md`, generated memos, API payloads, Blink descriptions, benchmark charts, and every scene of `demo/demo-video.mp4`.

### Criterion 3: Execution — Score: `19.0 / 20`
- **Strengths**: Zero-key out-of-the-box setup (`pip install -e ".[dev]"`), `15/15` deterministic offline tests (`pytest`), `707/707` verified claims (`0` ungrounded) across 30 live memos, `50/50` (`100%`) adversarial hallucination catch rate (`0%` clean FPR), `25/25` (`100%` TPR) Token-2022 backdoor suite (`0/5` FPR), live MCP stdio JSON-RPC 2.0 verified on Windows with UTF-8 BOM resilience, and full `docs/architecture.md` with valid Mermaid diagrams and mathematical risk formulas.
- **Round-2 Cross-Artifact Consistency Catch & Fix**:
  - **Finding**: After expanding the offline pytest suite from `14` to `15` tests during Round-1 security hardening (`test_api_input_validation_actions_preflight_and_mcp_bom`), the first render of `demo/demo-video.mp4`, `demo-video.srt`, `demo-script.md`, Scene 07 header pill, and Scene 08 closing card still cited `14/14` offline tests while `README.md` and `docs/superteam-submission-draft.md` cited `15/15`.
  - **Fix**: Synchronized `generate_tts.py`, `render_slides.py`, and `build_video.py` to `15/15`, regenerated the Scene 07 voiceover segment + updated slides, and re-encoded `demo/demo-video.mp4` (`163.433s`, `-14.04 LUFS`, `1920x1080 @ 30fps`) + `demo-video.srt` + `demo-script.md`. Visually verified `keyframe_140s.png` and `08_closing.png` confirming `15/15` everywhere.

### Criterion 4: Solana Integration — Score: `19.5 / 20`
- **Strengths**: Deep protocol-level Solana integration rather than a superficial ticker wrapper:
  1. Single-batch `getMultipleAccounts` (`jsonParsed`) inspecting 30 Mainnet SPL/Token-2022 mints at Slot `476,957,067` + honest HTTP `429` `rpc_rate_limited` disclosure on `getTokenLargestAccounts`.
  2. Full Solana Actions / Blinks v2.2 server (`/actions.json` GET+OPTIONS, `/api/actions/attest/{mint}` GET/POST/OPTIONS, `X-Action-Version: 2.2`, `X-Blockchain-Ids`, hard HTTP `400` refusal on `CRITICAL_RUG_ALERT`).
  3. Pure-Python Solana Legacy Transaction binary serializer targeting the official SPL Memo Program (`MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr`) verified live via Mainnet `simulateTransaction`:
     - Benchmark (`CATE`, `SAFE`, `91.8/100`): **PASS** at Slot `476,957,083` (`59,248 CU`, `err=null`).
     - Live UI Blink (`ishoespeed`, `HIGH_RISK`, `44.0/100`): **PASS** at Slot `476,960,081` (`60,870 CU`, `err=null`).
  4. Solflare Wallet Standard browser detection with Read-Only Simulation fallback.

### Criterion 5: Design & Demo — Score: `19.5 / 20`
- **Strengths**: Zero-dependency vanilla ES2020 institutional terminal (`#09090B` obsidian + `#10B981` emerald + full light-theme polarity closure), exact `1920x1080` single-screen zero-scroll ergonomics across all 4 views, 4 real UI screenshots + 2 `1600x900` publication charts embedded in `README.md`, and a broadcast-grade **`02:43.4` (`163.433s < 180s` cap)** narrated `1080p` demo video (`-14.04 LUFS`, synced `.srt`, non-occluding highlight boxes, zero emojis).

---

## 2. Composite Judge Panel Score & Disqualification Screen

- **Total Projected Rubric Score**: **`97.0 / 100`**
- **Disqualification / Compliance Screen**:
  - Leaked CoinGecko or RPC API keys / `.env` committed: **NONE (PASS)**
  - Unverified submission counts or fabricated claims in public copy: **NONE (PASS)**
  - Demo video duration exceeding `3:00` (`180s`): **NONE (`163.433s` = `16.57s` margin — PASS)**
  - Missing CoinGecko / GeckoTerminal brand attribution: **NONE (PASS)**
  - Missing `How CoinGecko API is Used` or `How Solana is Used` README sections: **NONE (PASS)**
- **Proceeding to Round 3 (Holistic Final Release Gate)**.
