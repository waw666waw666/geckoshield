# Long Tail: A CoinGecko API Hackathon on Solana — 交付清单任务书（Step 5）

- **项目名称**：`GeckoShield` — *Zero-Hallucination Solana Long-Tail Token & Pool Security Due-Diligence Agent, Cryptographic Citation Verifier, MCP Server & Risk-Gated Solana Actions/Blinks*
- **目标赛道**：**`Long Tail: AI Agents with CoinGecko Data`**（https://superteam.fun/earn/listing/long-tail-ai-agents-with-coingecko-data）
- **赛道奖金**：`$6,250 USDC` 纯现金（1st `$3,000` / 2nd `$2,000` / 3rd `$1,250`）+ 1 年 CoinGecko Lite/Analyst API 套餐
- **仓库目录**：`D:\contests\long-tail-coingecko-solana`
- **硬截止时间**：`2026-12-15 23:59 UTC`（**北京时间 `2026-12-16 07:59 CST`**）；免费 Analyst API 申请截止 `2026-12-13 07:59 CST`
- **agy1 计划交回时间**：**`2026-12-08 20:00 CST`**（提前 7.5 天交回，给 Muse 留足视频上传、Superteam Earn 提单与可选第二赛道缓冲，随后立即转战 `$400,000` Google PLE）

---

## 1. 背景、问题、方法、预期结果与创新点

- **背景**：Solana 每天诞生数千个长尾 DEX 代币（Raydium / PumpSwap / Meteora / Orca），散户与自主交易 Agent 频繁踩中四类致命陷阱：Token-2022 隐蔽后门（`permanentDelegate` 随时抽币、`transferHook` 蜜罐锁卖、`transferFeeConfig` 99% 隐形税）、未弃权 `mintAuthority`/`freezeAuthority`、极高 Top-10 大户集中度、以及极端刷量洗盘（如本机 12-03 实测热门池 `Jellykit/SOL` 流动性仅 `$37.5k` 却刷出 `$3.82M` 24h 成交，高达 `101.8x` 换手比）。更糟的是，普通 LLM 查币 Agent 经常编造价格、流动性与持仓百分比。
- **方法**：构建三层可验证架构 `GeckoShield`：
  1. **多级 CoinGecko + Solana Mainnet 实盘取证层**：无缝支持 CoinGecko Analyst Pro API -> Demo API / GeckoTerminal Solana Onchain API -> 实盘主网快照兜底；并行直连 Solana Mainnet RPC 解析 SPL Mint 与 **Token-2022 扩展字段**、权限位、供应量与持仓集中度；
  2. **零幻觉加密引证引擎（Grounded Citation & Audit Gate）**：每次工具调用落盘一条不可篡改的 `EvidenceRecord`（源端点、HTTP 时间戳 / Solana Slot、原始载荷 `SHA-256`、精确字段值与引证 ID `[CG-01]`/`[SOL-01]`），由结构化尽调 Agent 生成 6 维风险评估与人类可读安全备忘录，并强制经过 **Citation Verification Gate** 逐一校验备忘录中每个数字均有真实证据绑定（`ungrounded_claims == 0`），另附合成幻觉注入对抗测试证明 100% 拦截编造数字；
  3. **三端直连交付**：标准 **MCP Server + `SKILL.md`**（供 Claude Code / Cursor / 任意 Agent 调用 5 个核心安全工具）+ **Solana Actions / Blinks 规范端点**（`/actions.json`、`/api/actions/audit-attest`，高危代币拒绝放行并返回引证告警，低风险代币生成标准未签名 **Solana Memo Program `MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr`** 审计存证交易，附带哈希摘要供 Solflare/Phantom 签名上链）+ **Solflare 兼容工业级单屏指挥台 Web UI**（醒目合规署名 `Data provided by CoinGecko` + `On-chain data provided by GeckoTerminal`）。
- **预期结果**：
  - 采集 >= 20 个真实 Solana Mainnet 长尾热门池 + 新建池（含 Token-2022 与 SPL Token 样本），跑出真实 6 维安全评分、刷量/换手异常识别、Token-2022 扩展检出与 100% 零幻觉引证验证基准；
  - 完整自动化 `pytest`（覆盖 Token-2022 危险扩展解析、洗盘指标计算、零幻觉引证门禁拦截合成幻觉、MCP 工具调用协议、Solana Actions/Blinks 规范与 Memo 交易构造、FastAPI 全路由与 HTTP 429 降级）100% PASS；
  - 交付 `wawlove` 严检 0/0 的 `1920x1080` Web UI + `<= 3:00` 高清演示视频（`-14 LUFS`，配字幕）+ 含 2–4 张实屏图和完整合规署名的 `README.md` + Superteam Earn 即贴提交草稿。

---

## 2. 必须实现的交付清单（验收基线）

### 模块 A：多源 CoinGecko + Solana Mainnet 取证与零幻觉引证核心 (`src/geckoshield/`)
- [ ] `coingecko_client.py`：3 级适配器（`COINGECKO_PRO_API_KEY` -> `COINGECKO_DEMO_API_KEY` -> 公开 CoinGecko v3 + GeckoTerminal Solana v2 + 实测快照防 429 回放），覆盖 `trending_pools`、`new_pools`、池子详情、`OHLCV`、近期 `trades`、全网 `simple/price` 与 `search/trending`；
- [ ] `solana_inspector.py`：直连 Solana Mainnet RPC（支持 `getAccountInfo(jsonParsed)`、批量 `getMultipleAccounts`、`getTokenSupply`、速率节流 `getTokenLargestAccounts`），精准检测 SPL Token 与 **Token-2022** 全部高危扩展（`permanentDelegate`、`transferHook`、`transferFeeConfig`、`mintCloseAuthority`、`defaultAccountState`、`nonTransferable`）及 `mintAuthority` / `freezeAuthority`；
- [ ] `forensic_agent.py` & `citation_verifier.py`：6 维确定性安全评分（权限安全、Token-2022 扩展风险、流动性深度、洗盘/换手异常、持有者集中度、池龄与价格波动）、`SHA-256` 证据账本、结构化尽调备忘录生成器，以及 **Hallucination Audit Gate**（自动校验文本中每个 `$`/百分比/bps/数量均匹配引用 ID，对抗测试验证 100% 检出注入幻觉）；
- [ ] `solana_actions.py`：符合 **Solana Actions & Blinks Spec v2** 的 `/actions.json`、`GET /api/actions/attest/{mint}`（返回规范 icon/title/description/label/links）与 `POST /api/actions/attest/{mint}`（高危拦截报错，安全代币构造真实可签名 Base64 Solana Legacy 交易调用官方 Memo Program `MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr` 写入 `GeckoShield` 审计 `SHA-256` 摘要，真实通过 Solana RPC `simulateTransaction` 验证！）；
- [ ] `mcp_server.py` + `SKILL.md`：符合 JSON-RPC / MCP stdio 规范的 `geckoshield-mcp` 服务，暴露 5 个工具（`scan_solana_long_tail_pools`、`audit_solana_token`、`verify_memo_grounding`、`detect_wash_volume_anomalies`、`build_audit_attestation_blink`），配套即用 `SKILL.md`。

### 模块 B：实盘主网长尾样本基准测试与 FastAPI 后端 (`benchmarks/`, `src/geckoshield/api.py`, `tests/`)
- [ ] `benchmarks/run_longtail_audit_benchmark.py`：实时抓取 >= 20 个 Solana 长尾热门/新池（含真实 Token-2022 样本），运行全量链上取证 + 零幻觉对抗测试（注入 50 条伪造数值幻觉，验证 50/50 拦截、0 漏放），产出 `docs/evidence/longtail-audit-benchmark.json/.csv` 与两张 1600x900 暗黑风高清量化图；
- [ ] FastAPI 后端（`api.py`）：提供 `/api/health`、`/api/radar`、`/api/audit/{mint}`、`/api/verify-memo`、`/api/benchmark`、`/actions.json`、`/api/actions/attest/{mint}` 及静态 Web UI；
- [ ] 全套离线确定性 `pytest` 测试套件 100% PASS。

### 模块 C：Solflare 兼容工业级安全指挥台 Web UI (`web/`)
- [ ] 严格满足 `wawlove` 10 条硬红线（`lint_ui.py --strict` `ERROR=0 WARN=0`），`100dvh` 桌面单屏无外滚、暗/亮双极主题闭合、零 Emoji、零原生弹窗/下拉框；
- [ ] **强制合规署名**：顶部/数据区醒目展示带超链接的 `Data provided by CoinGecko` (`https://www.coingecko.com/en/api`) 与 `On-chain data provided by GeckoTerminal`（字体 >= 11px）；
- [ ] 4 视图：1) **Long-Tail Pool Radar**（实时热门池 & 新建池、换手/流动性比异常告警、点击即审）；2) **Token Forensic Dossier**（任意 Mint 实查、SPL/Token-2022 扩展与权限矩阵、6 维雷达评分、逐句带 `[CG-xx]/[SOL-xx]` 高亮溯源引证的尽调备忘录）；3) **Hallucination Gate & MCP Lab**（一键注入伪造数值测试引证校验器实时拦截 + MCP 工具实时试跑）；4) **Solana Actions / Blinks & Benchmarks**（交互预览 Solana Blink 卡片、生成可验证 Memo 审计存证交易 + 实测基准图表）；
- [ ] Playwright `1920x1080` 全视图视觉验收，0 报错。

### 模块 D：文档、<= 3:00 高清演示视频、提交草稿与 3 轮深度自查 (`README.md`, `demo/`, `docs/`)
- [ ] `README.md`（必含一步复现步骤、`.env.example` 说明、**How CoinGecko API is used**、**How Solana is used**、显著 CoinGecko/GeckoTerminal 署名、2–4 张实屏截图、基准图与 MIT 许可）；
- [ ] `demo/demo-video.mp4`（严格 **< 3:00**，目标 `2:25–2:45`，`1920x1080 @ 30fps h264/aac`，`-14 LUFS`，配 `demo-video.srt` 与 `demo-script.md`，视觉抽帧 QA）；
- [ ] `docs/superteam-submission-draft.md`（即贴 Superteam Earn 提单文案）+ 3 轮自查记录（`docs/review-round-1..3.md`）+ 干净本地提交与 ZIP 备份。

---

## 3. 倒推时间表（北京时间，12-08 20:00 交回，提前 7.5 天）

| 日期 | 阶段 | 关键产出 |
|---|---|---|
| **12-03（今天）** | Step 2–5 完工 + 发 Muse 确认选题与 Superteam/Analyst 表单提醒 | 完成 `docs/01~03`、`进度.md`，更新 `candidates.md`，获确认后立刻并行施工 |
| **12-04 – 12-05** | 模块 A + B + C 并行施工与实盘联调 | 完成多源取证引擎、Token-2022 审计、零幻觉引证校验、MCP Server/`SKILL.md`、Solana Actions/Blinks + Memo `simulateTransaction` 实证、20+ 长尾池基准与 Playwright 视觉验收 |
| **12-06 – 12-07** | 模块 D 视频（<3:00）+ README/提交草稿 + 3 轮深度自查 | 完成 `demo-video.mp4`、文档与 `review-round-1..3.md`、本地提交与 ZIP 归档 |
| **12-08** | 20:00 CST 前交回 Muse 提交，同时无缝启动 `$400,000` **Google PLE**（01-06 截止） | 双大赛错峰连打，冲刺更高现金预期收益 |
