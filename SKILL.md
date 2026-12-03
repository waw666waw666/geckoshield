---
name: geckoshield
description: Zero-hallucination Solana long-tail token and pool due-diligence agent powered by CoinGecko/GeckoTerminal DEX telemetry, Solana Mainnet SPL/Token-2022 inspection, cryptographic citation verification, and risk-gated Solana Actions/Blinks attestations.
---

# GeckoShield Agent Skill

Use this skill whenever auditing Solana long-tail tokens, detecting Token-2022 contract backdoors (`permanentDelegate`, `transferHook`, `transferFeeConfig`, `defaultAccountState=frozen`, `nonTransferable`), screening wash-volume turnover anomalies, verifying due-diligence memos for hallucinations, or building risk-gated Solana Memo attestation Blinks.

## 1. Quick Installation & Environment

```bash
pip install -e .
```

Optional environment variables in `.env` (works zero-key out of the box via public CoinGecko v3 + GeckoTerminal v2 + verified Mainnet snapshot fallback):

```env
COINGECKO_PRO_API_KEY=        # Tier 1: CoinGecko Analyst/Pro API (500 RPM + /onchain)
COINGECKO_DEMO_API_KEY=       # Tier 2: Free CoinGecko Demo API key
SOLANA_RPC_URL=https://api.mainnet-beta.solana.com
```

## 2. MCP Server Registration (Claude Code / Cursor / Windsurf)

Add `geckoshield-mcp` to your MCP client configuration:

```json
{
  "mcpServers": {
    "geckoshield": {
      "command": "geckoshield-mcp",
      "args": []
    }
  }
}
```

Or invoke directly via Python:

```json
{
  "mcpServers": {
    "geckoshield": {
      "command": "python",
      "args": ["-m", "geckoshield.mcp_server"]
    }
  }
}
```

## 3. Exposed MCP Tools

1. **`scan_solana_long_tail_pools(limit=15, category="all", refresh=False)`**
   - Scans live Solana trending and newly launched pools via CoinGecko/GeckoTerminal and batch-inspects all mints in one Solana Mainnet RPC `getMultipleAccounts` call.
   - Returns pools ranked by 6-dimension risk score and wash-volume anomalies.

2. **`audit_solana_token(mint, include_ohlcv=True, include_holders=True, refresh=False)`**
   - Performs deep SPL Token / Token-2022 inspection + DEX market telemetry + hourly OHLCV + immutable SHA-256 `EvidenceRecord` ledger + citation-bound Security Memo + `grounding_verification` gate verdict.

3. **`verify_memo_grounding(mint, memo_text)`**
   - Runs GeckoShield's deterministic **Hallucination Audit Gate** over `memo_text` against the mint's factual `EvidenceRecord` ledger.
   - Flags `FABRICATED_VALUE`, `MISSING_CITATION`, `UNKNOWN_CITATION_ID`, and `CONTRADICTED_FACT`.

4. **`detect_wash_volume_anomalies(min_turnover_ratio=5.0, limit=15)`**
   - Ranks pools with extreme `24h volume / reserve_in_usd` turnover ratios, high `tx / unique_traders` bot bursts, or buy/sell honeypot imbalances.

5. **`build_audit_attestation_blink(mint, account=None, base_url="http://127.0.0.1:8000")`**
   - Produces Solana Actions/Blinks v2 metadata and, for non-critical tokens when `account` is provided, constructs an unsigned Base64 Solana Legacy Transaction invoking the SPL Memo Program (`MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr`).
   - Automatically blocks `CRITICAL_RUG_ALERT` tokens with grounded risk citations.

## 4. Zero-Hallucination Operating Rules

1. **Cite Every Fact**: Every numeric figure (price, liquidity, volume, turnover ratio, basis points, pool age, holder percentage, score) and every contract authority assertion (`mintAuthority`, `freezeAuthority`, `permanentDelegate`, `transferHook`, `defaultAccountState`) MUST carry an explicit `[CG-xx]`, `[SOL-xx]`, or `[GS-xx]` citation tag from the dossier's `evidence_ledger`.
2. **Mandatory Gate Pass**: Always run `verify_memo_grounding` on any newly drafted or edited memo before presenting it to a user. Reject any output where `grounded_ok` is `false` or `ungrounded_claims > 0`.
3. **Strict RPC Honesty**: If public Solana RPC returns HTTP 429 on `getTokenLargestAccounts`, report `holder_concentration.status = "rpc_rate_limited"` and withhold exact holder percentages. Never estimate or fabricate holder shares.
4. **Risk-Gate Respect**: Never bypass `CRITICAL_RUG_ALERT` blocks on attestation Blinks.

## 5. Mandatory CoinGecko Attribution

Any report, UI view, or response powered by GeckoShield market or pool telemetry MUST include visible attribution:

- `Data provided by CoinGecko` (`https://www.coingecko.com/en/api`)
- `On-chain data provided by GeckoTerminal` (`https://www.geckoterminal.com`)
