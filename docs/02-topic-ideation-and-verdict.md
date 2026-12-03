# Long Tail: A CoinGecko API Hackathon on Solana — 选题发散与五维审判（Step 3 & Step 4）

---

## Step 3：选题发散（结合安全研究本行，5 个独立方向）

### 方向 1（AI Agents 赛道）：`GeckoShield` — 零幻觉可溯源 Solana 长尾代币安全尽调 Agent + MCP Server + 风控门控 Solana Actions/Blinks
- **做什么**：打造一个专为 Solana 长尾新池/热门代币设计的**端到端安全尽调与防 Rug-Pull 自主智能体**，三位一体交付：
  1. **多源实盘取证引擎**：融合 CoinGecko API / GeckoTerminal Solana 长尾池数据（`trending_pools`、`new_pools`、`OHLCV`、24h 买卖比/交易人数/成交流动性比、历史波动与池龄）与 **Solana Mainnet RPC 链上二进制/JSON 权限审计**（SPL Token vs **Token-2022 危险扩展检测**：`permanentDelegate`、`transferHook`、`transferFeeConfig`、`mintCloseAuthority`、`defaultAccountState=Frozen`、`mintAuthority`、`freezeAuthority`、Top-10 大户持仓集中度与池子深度比）；
  2. **加密可验证零幻觉引用引擎（Grounded Citation Verifier）**：每条尽调结论、每个价格/流动性/权限/集中度数值都绑定带 `SHA-256` 原文摘要的引证编号（如 `[CG-01]`、`[SOL-02]`），内置自动化 **Hallucination Audit Gate** 对生成的结构化安全备忘录逐数核验（任意未绑定原始 API/RPC 证据的数字自动拦截标红，并输出 `100% Grounded` 审计回执）；
  3. **双原生执行接口**：提供标准 **MCP Server + `SKILL.md`**（可直接接入 Claude Code / Cursor / 任意 AI Agent），外加 **Solana Actions / Blinks 安全门控接口**（`/api/actions/safe-inspect` 与 `/api/actions/attest`，高危 Rug 代币硬拦截生成交易并返回具体风险引证；安全代币可生成供 Solflare/Phantom 签名的链上 Solana Memo 安全审计存证交易）+ 单屏 `100dvh` 工业级安全指挥台 Web UI（显著位置嵌入 CoinGecko + GeckoTerminal 合规署名）。
- **为什么能赢**：
  - **正中 `AI Agents` 赛道靶心**：该赛道当前仅 `1` 份提交，且官方页面逐字写出两大最高权重诉求——*Grounded Agents（每个数字可溯源防幻觉）* + *Token due-diligence agents crawling security flags, holder concentration, and price history to draft structured memos*；
  - **深度 Solana + 长尾 CoinGecko 缺一不可**：仅靠 CoinGecko 查不到 Token-2022 的 `permanentDelegate` / `transferHook` 致命后门，仅靠 Solana RPC 拿不到 5,100 万长尾池的历史 OHLCV、跨池流动性与换手率异动——两者融合产生真实不可替代的实用价值；
  - **零 API 付费门槛且评委开箱即跑**：完整支持 `COINGECKO_PRO_API_KEY`（免费 Analyst）、`COINGECKO_DEMO_API_KEY`（`$0` 免卡）、免 Key 公开接口与实测主网快照确定性兜底，自带 `pytest` + 真实长尾代币对抗回测基准。
- **难在哪**：Solana 公共 RPC 对 `getTokenLargestAccounts` 易 429 限流，需要设计优雅的限速重试与多源降级；Token-2022 扩展字段复杂，须确保每个高危扩展解析 100% 精准不误报。

### 方向 2（Trading & Financial Markets 赛道）：`SurviveDEX` — 零幸存者偏差的 Solana 长尾池回测与无常损失/滑点风控台
- **做什么**：拉取 CoinGecko 历史分钟级 OHLCV（含已归零死池）对 Raydium/Orca/Meteora 长尾 LP 与趋势策略做零幸存者偏差回测，模拟 MEV 滑点与无常损失。
- **为什么能赢**：切中 Trading 赛道官方示例 #1 与 #2。
- **难在哪**：深度历史已死池分钟级数据强依赖 Analyst/Pro 高配额历史端点；若评委在无 Pro Key 环境下运行难以实时回放长历史；且不直接发挥安全研究与 Token-2022 攻防壁垒。

### 方向 3（AI Agents 赛道）：`SquadsWatch` — Squads 多签 DAO 金库跑道监控与异常转出预警 Agent
- **做什么**：结合 CoinGecko 价格/波动率与 Solana Squads v4 金库余额，自动计算 DAO 稳定币跑道并生成再平衡提案草稿。
- **为什么能赢**：贴合官方示例 #3（Treasury management for Squads multisigs）。
- **难在哪**：演示需要真实活跃 DAO 金库地址，难以展现 CoinGecko **长尾 5,100 万代币**覆盖优势（大多数 DAO 金库只拿 SOL/USDC/JUP 等大市值主流币，违背“Long Tail”主题核心！）。

### 方向 4（Analytics, Data & Media 赛道）：`TailPulse` — Solana 长尾刷量与洗盘池实时图谱看板
- **做什么**：纯数据分析看板，按 24h 成交/流动性比（如实盘抓到的 `101.8x`）、买卖地址熵、新池存活曲线给 Solana 长尾池排风险榜。
- **为什么能赢**：视觉冲击强，直接暴露长尾生态刷量乱象。
- **难在哪**：Analytics 赛道极易卷成纯前端看板；缺少 AI Agent 推理、MCP 工具链与 Solana Actions 交易交互，在“Solana Integration”项容易比不过链上工具。

### 方向 5（Consumer Apps 赛道）：`SafeBlink` — 面向散户的 Solana 代币“扫雷”浏览器小工具 / Telegram 查币机器人
- **做什么**：输入任意 Solana 合约地址或链接，3 秒弹出红黄绿安全卡和一键安全 Blink。
- **为什么能赢**：Consumer Apps 当前 `0` 提交，竞争看似空旷。
- **难在哪**：散户工具对移动端打磨、社交传播、品牌美术要求高，但技术纵深不如 MCP + 加密引证验证 + Token-2022 深度审计，且一旦最后 48 小时涌入大量精美消费 App，护城河不如硬核安全 Agent 稳固。

---

## Step 4：五角度对抗审判（评委 / 对手 / 可行性 / 奖金 / 风险，每项 1–5 分）

| 方向 | 评委匹配度 | 对手差异化 | 工程可行性 | 奖金 EV | 合规与风控 | 总分 (/25) | 结论 |
|---|---:|---:|---:|---:|---:|---:|---|
| **方向 1：`GeckoShield`（AI Agents）** | **5.0** | **5.0** | **5.0** | **4.8** | **5.0** | **24.8** | **锁定胜出（唯一主攻）** |
| 方向 2：`SurviveDEX`（Trading） | 4.2 | 3.8 | 3.5 | 4.0 | 4.8 | 20.3 | 淘汰（强依赖 Pro 历史死池数据，无 Key 易退化） |
| 方向 3：`SquadsWatch`（AI Agents） | 3.5 | 3.5 | 4.2 | 3.8 | 4.8 | 19.8 | 淘汰（偏头部主流币，浪费 Long Tail 长尾主题） |
| 方向 4：`TailPulse`（Analytics） | 4.0 | 3.4 | 4.8 | 4.0 | 5.0 | 21.2 | 淘汰（易沦为被动看板，Solana 交互纵深偏弱） |
| 方向 5：`SafeBlink`（Consumer） | 4.2 | 3.6 | 4.5 | 4.3 | 4.8 | 21.4 | 淘汰（可保留作二赛道备选，技术护城河次于方向 1） |

### 最终锁定结论
- **唯一主攻**：**方向 1 — `GeckoShield`（`Long Tail: AI Agents with CoinGecko Data` 赛道）**。
- **选它理由**：
  1. 100% 精准命中 `AI Agents` 赛道官方首推范例（Token Due-Diligence Agent）与最核心的评委痛点（**100% Grounded、零幻觉加密引证**）；
  2. 深度融合 **CoinGecko/GeckoTerminal 长尾 Solana 池数据** + **Solana Mainnet Token-2022 / SPL 链上安全审计** + **MCP Server / `SKILL.md`** + **Solana Actions/Blinks 链上安全存证交易**，五项评分标准（Usefulness / CoinGecko Data / Execution / Solana Integration / Design & Demo）无任何短板；
  3. 美国加州单人完全合规（纯开源只读取证 + 安全风控存证 Memo，零托管、零代客交易），且可在 3–4 天内交付顶配成品，提前一周交回 Muse，无缝衔接 `$400,000` `Google PLE`！
