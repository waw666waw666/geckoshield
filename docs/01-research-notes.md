# Long Tail: A CoinGecko API Hackathon on Solana — 一手规则与调研笔记（Step 2）

- **调研时间**：`2026-12-03 19:10 CST`
- **官方主页**：https://superteam.fun/earn/long-tail
- **四大赛道官方入口**：
  - **AI Agents**：https://superteam.fun/earn/listing/long-tail-ai-agents-with-coingecko-data
  - **Consumer Apps**：https://superteam.fun/earn/listing/long-tail-consumer-apps-with-coingecko-data
  - **Trading & Financial Markets**：https://superteam.fun/earn/listing/long-tail-trading-financial-markets-with-coingecko-data
  - **Analytics, Data & Media**：https://superteam.fun/earn/listing/long-tail-analytics-data-media-with-coingecko-data
- **主办与平台**：CoinGecko（Gecko Labs Pte. Ltd.，新加坡注册，非国内厂商）+ Superteam（Solana 生态，Superteam Earn 平台）

---

## 1. 截止时间（精确换算北京时间）

| 节点 | UTC 时间 | 北京时间（CST, UTC+8） | 剩余时间（自 12-03） |
|---|---|---|---|
| 开赛时间 | `2026-12-01 00:00 UTC` | `2026-12-01 08:00 CST` | 已开赛第 3 天 |
| 免费 CoinGecko Analyst API 申请截止 | `2026-12-12 23:59 UTC` | **`2026-12-13 07:59 CST`** | 约 9.5 天 |
| 作品提交硬截止 | `2026-12-15 23:59 UTC` | **`2026-12-16 07:59 CST`** | 约 12.5 天 |
| 公布获奖结果 | `2026-12-22` | `2026-12-22` | 赛后 1 周 |

---

## 2. 真实奖金池与多赛道叠加规则

- **名义总池**：`$100,000+`（`$109,240`）= **`$25,000 USDC` 纯现金** + `$84,240` 一年期 CoinGecko API 订阅。
- **4 条赛道完全平权（每条赛道 `$6,250 USDC` 纯现金，共 12 个 USDC 现金名额）**：
  - **第 1 名**：**`$3,000 USDC`** + 1 年 CoinGecko Lite 套餐
  - **第 2 名**：**`$2,000 USDC`** + 1 年 CoinGecko Lite 套餐
  - **第 3 名**：**`$1,250 USDC`** + 1 年 CoinGecko Lite 套餐
  - 第 4–5 名：1 年 CoinGecko Analyst 套餐（无现金）
- **多赛道规则（官网 FAQ 核实）**：同一参赛者可报多个赛道，**每赛道须交不同独立项目**，每赛道最多获奖一次（可跨赛道叠加赢取 USDC）。

---

## 3. 合规、免绑卡、AI 政策与当前竞争密度

1. **免费无绑卡**：
   - Superteam Earn 注册免费（Privy 登录支持 Email 验证码 / Google + 绑定自托管 Solana 钱包，**不强制 X/Twitter 登录**）。
   - CoinGecko 为参赛者提供免费 **Analyst API 套餐**（50 万次调用、500 RPM、Onchain Megafilter、WebSockets，有效期至 2026-12-31，通过页面表单于 `12-13 07:59 CST` 前申请、邮件发 Key）；另经本机实测，官方 **Demo API**（`$0` 永久免绑卡）与公开 `api.coingecko.com/api/v3` + `api.geckoterminal.com/api/v2` 均已直接返回 HTTP 200。
2. **AI 政策（官方明确拥抱）**：
   - 官方专门提供 **CoinGecko MCP Server**、**Docs MCP** 与面向 Claude Code / Cursor 的 **`SKILL.md` Agent Skills**，并单设 **AI Agents** 赛道。
   - **明确取消资格红线**：公开仓库泄露真实 API Key、编造数据/结果、刷多个免费 Key、直接套用 12-01 前旧项目且无独立新增功能。
3. **地区与 KYC 合规**：
   - 支持单人参赛；CoinGecko 禁区清单仅含 OFAC 制裁地区，**明确允许美国（Sacramento, CA）个人参赛**，Superteam 设有美国分部。
   - 报名与提交 **零前置 KYC**；获奖发放 USDC 前须完成常规身份与居住证明核验（赛后领奖环节由 Muse 统一按规走流程）。
4. **当前实测竞争密度（Day 3，2026-12-03 实扫 `superteam.fun`）**：
   - `AI Agents`：**仅 1 份提交**（争 3 个 USDC 现金名额！）
   - `Consumer Apps`：**0 份提交**
   - `Trading & Financial Markets`：**2 份提交**
   - `Analytics, Data & Media`：**2 份提交**
   - **全赛 4 赛道合计仅 5 份提交争 12 个 USDC 现金位**（虽临近 12-15 会冲量，但早期切入 + 工程深度优势极大）。

---

## 4. 官方提交物、强制署名规范与 5 项评分标准

### 强制提交物
1. **可运行的在线演示链接 / Demo URL**（若为无传统 UI 的 Agent/MCP 工具则交仓库链接，提供 Web 控制台 + MCP 双形态更占优）；
2. **公开 GitHub 仓库**（2026-12-01 至 12-15 原创，含可照跑的 `README.md`、`.env.example`、*How CoinGecko API is used*、*How Solana is used*、2–4 张截图或 GIF）；
3. **演示视频（<= 3 分钟）**，托管在 YouTube、Loom 或 X（非强制发 X 帖，YouTube/Loom 即可）；
4. **强制数据署名（CoinGecko Brand Attribution Guide，遗漏必扣分）**：
   - UI 与 README 显著位置（字体 >= 10px，紧邻数据展示区）必须注明 **`Data provided by CoinGecko`**（超链接指向 `https://www.coingecko.com/en/api`）及链上 DEX 数据署名 **`On-chain data provided by GeckoTerminal`**；
5. **实质性 Solana 集成**：链上数据（SPL Mint / Token-2022 权限解析）、钱包（Solflare/Wallet Standard）、支付、程序、**Solana Actions / Blinks**，官方明文允许 Mainnet / Devnet / Paper Trading。

### 5 项官方评分标准（CoinGecko + Superteam 内部评审）
1. **Usefulness**：是否解决具体用户的真实刚需（下周就会用吗？）；
2. **CoinGecko Data at Work**：数据是否真正驱动核心决策并发挥长尾覆盖优势（2.1 万+ 币种、5,100 万+ 链上代币、Solana DEX 池、历史 OHLCV、交易流）；
3. **Execution**：端到端真实跑通，按 `README.md` 一步可复现；
4. **Solana Integration**：有深度的 Solana 集成而非贴标签；
5. **Design and Demo**：交互利落、3 分钟视频讲清故事。

### AI Agents 赛道官方明确强调（核心提分锚点）
- **Grounded Agents（零幻觉可溯源）**：*"every metric or price point cited must be traceable back to factual data rather than hallucinated/invented"*；
- **官方首推范例 #1**：*"Token due-diligence agents that crawl security flags, holder concentration, and price history to draft structured memos"*。

---

## 5. 本机免 Key 实盘接口探测实证（2026-12-03 19:09 CST）

- `https://api.coingecko.com/api/v3/ping` -> `HTTP 200` (`(V3) To the Moon!`)
- `https://api.coingecko.com/api/v3/simple/price?ids=solana&vs_currencies=usd` -> `HTTP 200` (`SOL = $64.41`, 24h 成交 `$4.66B`)
- `https://api.coingecko.com/api/v3/search/trending` -> `HTTP 200`
- `https://api.geckoterminal.com/api/v2/networks/solana/trending_pools?include=base_token` -> `HTTP 200`（实盘抓到 `Jellykit / SOL`，Mint `As3rxG4S3zAfWiKfxdJmZNP2YERkif94yio9MZ7Jpump`，池子流动性 `$37,492`，24h 成交 `$3.82M` 即 **101.8x 换手/流动性异常比**，`65,395` 笔交易）
- `https://api.geckoterminal.com/api/v2/networks/solana/new_pools` -> `HTTP 200`（实时新上线 Solana 池流）
- `https://api.mainnet-beta.solana.com` `getAccountInfo(jsonParsed)` -> `HTTP 200`（实盘解出上述代币归属 **Token-2022 `TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb`**，解析出 `mintAuthority`、`freezeAuthority`、精确 `supply` 与 `extensions: ['metadataPointer', 'tokenMetadata']`）
- **工程防坑实测**：公共 Solana Mainnet RPC 连续高频调用 `getTokenLargestAccounts` 会触发 `HTTP 429` -> 架构必须内置速率节流、批量 `getMultipleAccounts`、CoinGecko 3 级源无缝切换（Analyst Pro -> Demo/GeckoTerminal -> 实测快照回放）确保评委实测 0 报错。
