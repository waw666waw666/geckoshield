# GeckoShield — Official Hackathon Demo Video Script

- **Project**: `GeckoShield` — Zero-Hallucination Solana Long-Tail Security Agent, MCP Server & Risk-Gated Solana Blinks
- **Track**: `AI Agents with CoinGecko Data` (*Long Tail: A CoinGecko API Hackathon on Solana*)
- **Runtime**: `02:43` (`163.43s`, strictly under the 3:00 / 180s hackathon cap)
- **Format**: `1920x1080` @ `30 fps`, H.264 (`yuv420p`, CRF 20, `faststart`), AAC `48 kHz` `192 kbps`, EBU R128 `-14 LUFS`
- **Voiceover**: Neural TTS (`en-US-AndrewNeural`, rate `+4%`), synced subtitles in [`demo-video.srt`](./demo-video.srt)
- **Attribution**: Data provided by CoinGecko (`https://www.coingecko.com/en/api`) | On-chain data provided by GeckoTerminal

---

## Scene-by-Scene Timeline & Narration

| Scene | Window | Duration | Primary Visual Asset |
| --- | --- | --- | --- |
| 01 / 08  INTRODUCTION | `00:00 - 00:15` | `14.8s` | GeckoShield: Zero-Hallucination Solana Long-Tail Security Agent |
| 02 / 08  LIVE POOL RADAR | `00:15 - 00:36` | `21.5s` | Live CoinGecko + GeckoTerminal Solana Long-Tail Pool Radar |
| 03 / 08  TOKEN-2022 FORENSIC DOSSIER | `00:36 - 01:01` | `24.2s` | Deep On-Chain Token-2022 Forensic Dossier (TERMINUS) |
| 04 / 08  HALLUCINATION GATE & MCP LAB | `01:01 - 01:23` | `22.7s` | Deterministic Citation Verifier & 5-Tool geckoshield-mcp Server |
| 05 / 08  SOLANA BLINKS & MAINNET SIMULATION | `01:23 - 01:49` | `25.3s` | Risk-Gated Solana Actions/Blinks v2 & Live Mainnet Memo Simulation |
| 06 / 08  LIGHT THEME & WALLET STANDARD | `01:49 - 02:01` | `11.9s` | Dark/Light Theme Parity & Solflare Wallet Standard Simulation |
| 07 / 08  MAINNET RISK LANDSCAPE | `02:01 - 02:12` | `11.9s` | Live Solana Mainnet Risk Landscape (30 Real Pools) |
| 07 / 08  VERIFICATION SCORECARD | `02:12 - 02:27` | `14.8s` | Grounding, Token-2022 Backdoor & Offline Verification Scorecard |
| 08 / 08  ARCHITECTURE & QUICKSTART | `02:27 - 02:43` | `16.2s` | Zero-Key Quickstart & CoinGecko Attribution |

---

### 01 / 08  INTRODUCTION — GeckoShield: Zero-Hallucination Solana Long-Tail Security Agent (`00:00 - 00:15`)

- **Visuals**: Custom 1080p Title Card (problem statement, architecture overview, 4 verified KPIs, CoinGecko + GeckoTerminal attribution).
- **Narration (14.33s spoken)**:

> AI trading agents on Solana hallucinate long-tail prices and miss Token-2022 backdoors. GeckoShield is a zero-hallucination security agent, MCP server, and risk-gated Blinks engine powered by CoinGecko and GeckoTerminal.

### 02 / 08  LIVE POOL RADAR — Live CoinGecko + GeckoTerminal Solana Long-Tail Pool Radar (`00:15 - 00:36`)

- **Visuals**: Live UI screenshot `01-longtail-pool-radar-dark.png` with guided panel highlights on live KPI strip and Wash-Volume Watchlist.
- **Narration (21.24s spoken)**:

> Pool Radar streams 30 live Mainnet pools zero-key with SOL at $64.27. At slot 476,957,067, it flags 26 Token-2022 mints, 18 anomalies, plus wash spikes: ishoespeed at 113.1x and Jellykit at 92.6x.

### 03 / 08  TOKEN-2022 FORENSIC DOSSIER — Deep On-Chain Token-2022 Forensic Dossier (TERMINUS) (`00:36 - 01:01`)

- **Visuals**: Live UI screenshot `02-token-forensic-dossier-dark.png` (`TERMINUS`) with guided highlights on Token-2022 `transferFeeConfig`, 6-dimension risk breakdown, grounded memo, and SHA-256 ledger.
- **Narration (23.93s spoken)**:

> Opening TERMINUS runs single-batch Solana RPC getMultipleAccounts. Mint and freeze authorities are revoked, yet GeckoShield catches an active Token-2022 transferFeeConfig at 100 basis points with mutable fee authority. Alongside the 6-dimension risk breakdown, the 100 percent grounded memo binds every claim with clickable citations to cryptographic SHA-256 ledger digests.

### 04 / 08  HALLUCINATION GATE & MCP LAB — Deterministic Citation Verifier & 5-Tool geckoshield-mcp Server (`01:01 - 01:23`)

- **Visuals**: Live UI screenshot `03-hallucination-gate-mcp-lab-dark.png` highlighting `HALLUCINATION_BLOCKED` (5/5 fabrications) and live `geckoshield-mcp` 5-tool runner (`HTTP 200 OK`, `50 ms`).
- **Narration (22.39s spoken)**:

> Our deterministic Citation Verifier checks every memo. Injecting five fake price and liquidity claims triggers `HALLUCINATION_BLOCKED`, catching all five fabrications. Across 50 adversarial cases, it scores 50 out of 50 with zero false positives over 30 live memos. Right: geckoshield-mcp exposes five tools and SKILL.md for Claude and Cursor.

### 05 / 08  SOLANA BLINKS & MAINNET SIMULATION — Risk-Gated Solana Actions/Blinks v2 & Live Mainnet Memo Simulation (`01:23 - 01:49`)

- **Visuals**: Live UI screenshot `04-solana-blinks-benchmarks-dark.png` highlighting Solana Actions/Blinks v2 attestation, live Mainnet `simulateTransaction` PASS (`Slot 476,960,081`, `60,870 CU`), and benchmark scorecards.
- **Narration (25.03s spoken)**:

> Solana Actions and Blinks v2 endpoints enforce HTTP 400 refusal on critical rug alerts. Cleared tokens build an unsigned SPL Memo attestation carrying the audit SHA-256 digest — verified live via Mainnet simulateTransaction at slot 476,960,081 with 60,870 compute units and zero errors.

### 06 / 08  LIGHT THEME & WALLET STANDARD — Dark/Light Theme Parity & Solflare Wallet Standard Simulation (`01:49 - 02:01`)

- **Visuals**: Live UI screenshot `05-radar-light-theme-wallet-popover.png` showcasing Light Theme parity and Solflare Wallet Standard Read-Only Simulation popover.
- **Narration (11.64s spoken)**:

> The console delivers full dark and light theme parity with Solflare Wallet Standard, plus zero-friction Read-Only Simulation mode to verify live Mainnet Memo transactions without any browser extension.

### 07 / 08  MAINNET RISK LANDSCAPE — Live Solana Mainnet Risk Landscape (30 Real Pools) (`02:01 - 02:12`)

- **Visuals**: Publication chart `docs/evidence/longtail_risk_landscape.png` (native `1600x900` framed on `#0B1120` `1920x1080` canvas).
- **Narration (11.62s spoken)**:

> Our live Mainnet chart maps all 30 audited pools: 26 Token-2022 mints, two live transferFeeConfig traps, and eight extreme wash-turnover anomalies above 10 times.

### 07 / 08  VERIFICATION SCORECARD — Grounding, Token-2022 Backdoor & Offline Verification Scorecard (`02:12 - 02:27`)

- **Visuals**: Publication chart `docs/evidence/grounding_and_security_scorecard.png` (native `1600x900` framed on `#0B1120` `1920x1080` canvas).
- **Narration (14.52s spoken)**:

> Full verification scorecard: 50 of 50 hallucinations caught, 30 of 30 live memos clean, 25 of 25 Token-2022 backdoors detected with zero false positives, and 15 of 15 offline tests passing.

### 08 / 08  ARCHITECTURE & QUICKSTART — Zero-Key Quickstart & CoinGecko Attribution (`02:27 - 02:43`)

- **Visuals**: Custom 1080p Closing Architecture & CTA Card (verified proof metrics, 3-command zero-key quickstart, MIT License, CoinGecko & GeckoTerminal attribution).
- **Narration (15.14s spoken)**:

> Launch zero-key with `pip install -e .`, geckoshield-api, and geckoshield-mcp, MIT licensed. Data provided by CoinGecko at `coingecko.com/en/api`; on-chain data provided by GeckoTerminal.

---

## Verified Evidence & Attribution Summary

- **Live Mainnet Cohort** (`docs/evidence/longtail-audit-benchmark.json`, Solana Mainnet Slot `476,957,067`, SOL spot `$64.27` on `public_zero_key` tier): `30` live pools (`15` trending + `15` new), `26` Token-2022 mints, `2` live `transferFeeConfig` detections (`TERMINUS` `100 bps` mutable fee authority, `SI` `100 bps`), `18` flagged alerts, `8` wash-turnover anomalies `>= 10x` (`ishoespeed` `113.1x`, `Jellykit` `92.6x`), `30/30` live memos `100%` grounded (`707` verified claims, `0` ungrounded).
- **Hallucination Audit Gate**: `50/50` (`100%`) adversarial catch rate across 7 attack categories, `0%` false positives across `30/30` clean live memos.
- **Token-2022 Security Suite**: `25/25` (`100%` TPR) backdoor detection across `permanentDelegate`, `transferHook`, `transferFeeConfig`, frozen/soulbound, and active mint/freeze authorities, `5/5` (`0%` FPR) benign controls clean.
- **Solana Actions / Blinks v2**: Hard `HTTP 400` refusal on `CRITICAL_RUG_ALERT`; live Solana Mainnet `simulateTransaction` PASS on SPL Memo Program (`MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr`) at Slot `476,960,081` (`60,870 CU`, `err=null`) and benchmark attestation on `CATE` at Slot `476,957,083` (`59,248 CU`, `err=null`).
- **Offline Test Suite**: `15/15` deterministic `pytest` tests passing.
- **Mandatory Attribution**: Data provided by CoinGecko (`https://www.coingecko.com/en/api`). On-chain data provided by GeckoTerminal (`https://www.geckoterminal.com`).
