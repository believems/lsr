# lsr 个人层与上游基座合成机制设计（国外 AI 防风控统一出口）

版本：r3（r1 评审 REJECT 15 条全处置→r2 复验 REJECT 2 Critical＋2 Important＋2 Minor 全处置；R8 口径经 BOSS 纠正为「锁定设置的那个组」）
日期：2026-12-26
状态：复验二轮修订完毕，待复验确认

## 1. 需求基准

| # | 需求 | 来源 |
|---|------|------|
| R1 | 用国外 AI 不触发风控封号（统一出口、免误杀、防跳 IP） | BOSS 2026-12-26 |
| R2 | AI 面＝上游 ai.list 全家桶＋第三方共用链路，不止 OpenAI/Claude 两家 | BOSS 2026-12-26 澄清 |
| R3 | 不改 ClashBarX app 代码（方案必须纯规则/配置层落地） | BOSS 2026-12-26 明令 |
| R4 | 多端共用：Mac ClashBarX（mihomo 内核）＋ iOS Loon | BOSS 2026-12-26 |
| R5 | 上游基座自动跟随，个人层不漂移（「在上游基础上加自己的」） | BOSS 2026-12-26 |
| R6 | 机场订阅 URL 不入 public 仓库 | BOSS 拍板 D4 |
| R7 | 国内服务不进 AI 层（z.ai 等国内直连使用；DeepSeek 同属国内服务一并适用） | BOSS 2026-12-26 |
| R8 | AI 出口锁定在 BOSS **设置的那个组/地区**内，不跨组跨国家跳变（BOSS 选美国就锁美国面，改选日本就锁日本面；地区由 BOSS 在 overlay 指定，改地区＝改一行） | BOSS 2026-12-26（「怕选了美国跳到新加坡」→「不是锁死美国，是我设置了那个组就在哪个组里」） |
| D1 | 第三方共享域：遥测域收进 AI 前置层，支付/登录域（stripe/auth0/paypal）不收 | BOSS 拍板 |
| D2 | claude.ai 从 proxy.txt 迁入 AI 前置层（出口统一国外AI） | BOSS 拍板 |

## 2. 现状事实（全部带证据锚点，评审可抽验；r2 已按评审修正两处不实陈述）

- **F1 apex 缺陷（已修复待推送）**：mihomo domain 规则集 `.d` 前缀仅匹配子域不含裸域（源码 `component/trie/domain.go` Foreach 注释明写 "a leading '.' for subdomain-only matching"，`+.d` 才同时插裸域与子域）。实证：`bigmodel.cn`（2026-10-18 加入 domains/direct.txt）内核日志命中 `direct-lite` 而非 `direct@custom`（`~/.config/clashbar/logs/mihomo.log` 2026-12-05）；修复后产物经 `mihomo convert-ruleset` 转换＋临时实例（`-d` 隔离目录）实测裸域/子域双命中 DIRECT。
- **F2 非法 CIDR 静默丢弃（已修复）**：`10.0.0/8` 此前被 converter 静默丢弃；修复后规范化为 `10.0.0.0/8` 出现在 classical 与 ipcidr 产物。
- **F3 domain 产物 TOTAL 虚高（已修复）**：IP 条目被计入 domain 格式头 TOTAL（direct 组 11 vs 实际 8 行）；修复后分别计数。
- **F4 keyword 条目 domain 格式无效（已加警告）**：`cnpc`/`petrochina`/`github` 在 domain.mrs 仅精确匹配同名裸主机名；关键词语义只在 classical/adblock/sing-box 产物生效。
- **F5 IP 段直连失效（本设计配置侧修）**：domains/direct.txt 的 4 个 CIDR 只进 `ipcidr.mrs`，而本机配置 `direct@custom` provider 为 `behavior: domain`（ClashBar.yaml:143）——IP 段从未被加载；BOSS 为此在 rules 顶部手工加了 `IP-CIDR,122.51.209.123/32,直接连接,no-resolve`（ClashBar.yaml:161）。
- **F6 ads 误杀 AI 依赖链（本设计配置侧修；r2 按评审修正行号与家族表述）**：echs-top ads.list 实证含 `api.statsig.com`(:8580)、`statsigapi.net`(:11643)、`+.api.amplitude.com`/`+.api2`/`+.api.eu`/`+.api.lab.amplitude.com`(:2899-2902)、`+.cdn.segment.com`、`+.cloudflareinsights.com`(:3778)、`+.browser-http-intake.logs.datadoghq.com`、`+.rum-http-intake.logs.datadoghq.com`、`+.intercom-clicks.com`(:5694)、以及 `+.sentry.*` 家族多条（第三方各家的 Sentry 部署端点）。本机配置 dns.nameserver-policy 对 `rule-set:ads` 返回 `rcode://name_error`（解析即失败，ClashBar.yaml:117）。**边界陈述（r2 精确化）：`stripe.com` 不在 ads.list（此前误判已向 BOSS 更正）；`intercom.io` 主域与 `sentry.io` 裸域不在 ads.list，但其点击/家族子域（如 `+.intercom-clicks.com`、各家 `+.sentry.*`）确在 ads.list——ai.txt 已相应收编 `intercom-clicks.com`；`+.sentry.*` 为各公司专属部署子域，`sentry.io` 裸域收进 AI 层即可覆盖 AI 站自家 ingest。auth0/paypal/launchdarkly/cookielaw/onetrust 不在 ads。**
- **F7 出口分裂**：`claude.ai` 在 domains/proxy.txt（2026-12-26 取证），而 rules 序 `proxy@custom`(:168) 在 `ai`(:169) 之前（ClashBar.yaml:160-181）→ claude.ai 走代理连接、anthropic.com 走国外AI，同一服务双出口。运行态 `国外AI` 组 now=`美国|故障转移`（fallback 组，节点故障会跳 IP；/proxies 2026-12-26 实测）；`代理连接` now=`中转线路1-香港01`。
- **F8 上游 ai.list（253 域）已收各家 AI 自有域（OpenAI/Claude/Gemini/Grok/Perplexity/Cursor/Copilot/Kimi/Qwen 等），但不含第三方共用遥测/风控链路，也未收录 DeepSeek（r2 修正：grep deepseek 零命中）**。
- **F9 上游模板 2026-07-02 至今未更新**；本机 ClashBar.yaml 为其手改 fork（文件头 2026-11-29）。上游模板的 provider/锚体系为 `link1~link4`＋`area1`/`area2`/`download`/`use` 四锚（上游 mihomo.yaml:8-19），与本机 fork 的 `jf_link`＋`area` 单锚形态不同——overlay 必须对上游形态声明（F 增补自评审 P0-1）。
- **F10 lsr 已给本机供货**：`direct@custom`/`proxy@custom`/`block@custom` 三个 provider URL 指向 believems/lsr raw（ClashBar.yaml:143-145）。
- **F11 本机 URL 真实值**：机场订阅 URL（jfdddy.net）只存在于本机配置文件，从未入库；lsr 仓库无任何敏感值。
- **F12（r2 增补，评审 P0-3 实核）**：mihomo 的 `dns.nameserver-policy` 按 YAML 声明序构建并 **first-match-wins**（源码 `dns/resolver.go` matchPolicy for 循环首中即返；`config/config.go:246` OrderedMap＋`parseNameServerPolicy` 按 Oldest() 迭代）。上游模板 policy 首键＝`'rule-set:ads': [rcode://name_error]`——任何追加在末尾的 AI 策略键对 ads∩AI 重叠域（statsigapi/amplitude/datadog/intercom-clicks 等）**永远不生效**，DNS 层即 NXDOMAIN；规则层前置（SUB-RULE 先于 ads）与 DNS 层是两个独立匹配通道，互不替代。
- **F13（r2 增补）**：`dns.fake-ip-filter`（fake-ip-filter-mode: rule）同为按序 first-match；上游列表以 `- MATCH,fake-ip` 兜底收尾——追加在 MATCH 之后的 real-ip 行永不命中，注入位必须在首个 MATCH 行之前。
- **F14（r2 增补）**：ClashBarX `SubscriptionMergeService.apply()` 的顶层块替换为**原位替换**（`replaceSubrange`，源码注释：保锚点与引用的相对顺序，覆写锚后模板前部引用仍可用）——「删除＋追加尾部」会使前部 alias 悬空，合成算法必须采用原位替换。

## 3. 机制设计

### 3.1 三层结构

```
基座层  上游 echs-top mihomo.yaml（GitHub raw，main 分支，不手搬不 fork）
个人层  lsr 仓库（本设计新增/修改）
  ├─ domains/ai.txt          AI 增强域清单（§3.4）
  ├─ domains/proxy.txt       移除 claude.ai / huggingface.co / githubcopilot.com（均迁入 ai.txt，D2＋R2）
  ├─ overlay/overlay.yaml    个人化声明（§3.2）
  └─ build-config.py         合成脚本（§3.3）
合成层  产物 mihomo.yaml 提交进 lsr 仓库 main，raw URL 一份多端分发：
        Mac ClashBarX 配置目录直接放它；Loon 不吃 mihomo 配置，引用 lsr 的
        classical.txt 产物（DOMAIN-SUFFIX 语法为 Surge/Loon 风格；+. 前缀是
        mihomo 专用语法，Loon 不可用）——Loon 端为待验证项（见 §5），不写「零改动」
CI     现有 ci.yml 增「合成＋校验＋mihomo -t」步骤，每日 cron 与 push 触发照旧
```

### 3.2 overlay.yaml 规格（声明式；语义对齐 ClashBarX inject-rulesets＋定位能力扩展）

```yaml
# —— provider 体系：对上游模板形态声明（F9/P0-1）——
# 上游为 link1~link4 ＋ area1/area2/download/use 四锚；BOSS 实际只有一个订阅链接，
# 故收敛为单 provider 并把四个锚全部显式覆写重定义（锚标签保留，模板 20+ 组的
# <<: *area1 / <<: *area2 引用全部落回 link1，无悬空）：
proxy-providers:
  link1: { <<: *providers, url: '订阅链接1', path: ./providers/link1.yaml }
area1: &area1 { use: [link1] }
area2: &area2 { use: [link1] }
download: &download { use: [link1] }
use: &use { use: [link1] }

# —— 个人键（占位符，本地替换，不入仓库）——
secret: '控制器密码'
external-controller: 127.0.0.1:9090

# —— 规则集注入（六处联动＋DNS 定位）——
inject-rulesets:
  # AI 增强层：rules 插在 ads 之前（规则层免误杀）；nameserver-policy 插在
  # rule-set:ads 之前（DNS 层免 NXDOMAIN，F12）——两个通道都要前置，缺一不可。
  # 复用上游已有 sub-ai 组（MATCH,国外AI），不新增组；策略值用字面量 ['rcode://success']
  # （等价于本机 fork 的 fakeip-dns 锚——该锚上游模板不存在，不可引用，复验 C2）。
  - name: ai@custom
    behavior: domain
    url: 'https://raw.githubusercontent.com/believems/lsr/main/rules/ai/domain.mrs'
    insert-before: 'RULE-SET,ads,REJECT'
    rules: ['SUB-RULE,(RULE-SET,ai@custom),sub-ai']
    fake-ip: fake-ip
    nameserver-policy: ['rcode://success']
    nameserver-policy-insert-before: 'rule-set:ads'
    skip-domain: true
  # 既有三个 custom 槽位（上游模板没有，全部由 overlay 声明；修复后裸域真正生效）
  - name: block@custom
    behavior: domain
    url: 'https://raw.githubusercontent.com/believems/lsr/main/rules/block/domain.mrs'
    insert-after: 'RULE-SET,ads,REJECT'
    rules: ['RULE-SET,block@custom,REJECT']
    skip-domain: true
  - name: direct@custom
    behavior: domain
    url: 'https://raw.githubusercontent.com/believems/lsr/main/rules/direct/domain.mrs'
    insert-after: 'RULE-SET,ads,REJECT'
    rules: ['RULE-SET,direct@custom,直接连接']
    fake-ip: real-ip
    # inject 段不允许引用模板锚（ClashBarX parseRulesets 同款约束，段内独立 compose），
    # direct-dns 锚值按上游模板行 72 展开为字面量
    nameserver-policy: ['119.29.29.29#直接连接', '223.5.5.5#直接连接']
    skip-domain: true
  - name: proxy@custom
    behavior: domain
    url: 'https://raw.githubusercontent.com/believems/lsr/main/rules/proxy/domain.mrs'
    insert-after: 'RULE-SET,ads,REJECT'
    rules: ['SUB-RULE,(RULE-SET,proxy@custom),sub-custom-proxy']
    sub-rules:
      sub-custom-proxy: ['MATCH,代理连接']
    fake-ip: fake-ip
    nameserver-policy: ['rcode://success']
    skip-domain: true
  # IP 段直连（修复 F5：ipcidr behavior；no-resolve 置顶不依赖 DNS）
  - name: direct-ip@custom
    behavior: ipcidr
    url: 'https://raw.githubusercontent.com/believems/lsr/main/rules/direct/ipcidr.mrs'
    insert-at-top: true
    rules: ['RULE-SET,direct-ip@custom,直接连接,no-resolve']

# —— 分组注入（R8：AI 出口锁定在 BOSS 设置的那个组/地区）——
inject-groups:
  # 国外AI 原位替换：唯一选项收窄为「AI出口」池——守护恢复遍历 selector 组时，
  # 组内没有其他候选可切（AppViewModel+ProxyGuard.swift 组内 bestUsableOption
  # 只在组内挑），永不跨组/跨国家跳。
  # BOSS 想换地区：只改下面「AI出口」池的 filter 一行（美国正则→日本正例……），
  # 重新合成即可；机制锁的永远是「BOSS 设置的那个面」，不硬编码任何国家。
  - name: 国外AI
    definition: { name: 国外AI, type: select, proxies: [AI出口], icon: 'https://mihomo.echs.top/img/Painted/Fitness/Chat.png' }
  # 新增隐藏 fallback 池：filter 由 BOSS 指定（当前＝美国，对应 BOSS 现选「美国|故障转移」）；
  # 池内主备切换仅同地区换 IP（风控权重低）。
  # inject 段不允许引用模板锚（段内独立 compose，与 inject-rulesets 同约束），
  # *fall 按上游模板行 176 展开为显式字段：
  - name: AI出口
    definition: { name: AI出口, type: fallback, empty-fallback: REJECT, hidden: true, use: [link1], filter: '(?i)美国|\bUS\b|\bunitedstates\b|\bunited\s?states\b' }
```

规则定位语义（合成脚本实现，均按规则行原文锚定，找不到锚即合成失败）：
- `insert-before` / `insert-after`：在锚行前/后插入
- `insert-at-top`：rules 列表最前
- 无定位字段：保持 ClashBarX 现语义＝插在首个 MATCH 之前

多规则集同锚插入时按声明顺序保持稳定序：`ai@custom` → `block@custom` → `direct@custom` → `proxy@custom`（ai 最前，保证 AI 链路优先于 block@custom 的自定义拦截，其余相对序与 BOSS 现行配置一致）。

DNS 两面的注入位（F12/F13，缺省行为对齐 ClashBarX 现实现，显式定位字段可前置）：
- `nameserver-policy`：缺省追加映射末尾；`nameserver-policy-insert-before` 指定锚键时插在该键之前
- `fake-ip-filter`：统一插在**首个 MATCH 行之前**（追加尾部在 F13 语义下为静默空操作，不做 append 语义）

### 3.3 合成脚本 build-config.py 规格

- 输入：上游模板（默认 `https://raw.githubusercontent.com/echs-top/proxy/main/mihomo.yaml`，`--base` 可覆盖为本地文件）＋ `overlay/overlay.yaml`。
- 合并算法（r2 按评审 P0-2 修正）：**原位替换**（同 ClashBarX `apply()` 语义）——模板中被覆写的同名顶层块在其原位置整块替换，保锚点与引用的相对顺序；覆写新增的顶层块追加文档尾部；随后全文一次 YAML compose 解析锚点。禁止「删除＋追加尾部」形态（前部 alias 会悬空）。
- 注入实现形态：文本层原位插入（provider/rule/sub-rule/DNS/sniffer 行插进模板对应块内，锚引用 `<<: *domain` / `*ip` / `*direct-dns` / `*fall` 天然可用并自动跟随上游演进——上游仅 `direct-dns`/`proxy-dns` 两个 DNS 锚，`fakeip-dns` 是本机 fork 独有、不可引用，复验 C2）：
  - rule-providers 注入行形态：`  name: { <<: *domain, url: '...', path: ./rules/name.mrs }`（behavior 为 ipcidr 时用 `<<: *ip`）——merge-key 引模板锚自动携带 `proxy: 代理连接`/`interval` 等字段（评审 P1-4：不写 proxy 字段会导致规则池经 DIRECT 拉取失败，个人层停滞）
  - rules/sub-rules/fake-ip-filter/nameserver-policy/sniffer.skip-domain 六处按 §3.2 定位语义插入
  - `inject-groups`：按组名在 proxy-groups 列表内定位原位替换（已存在）或追加（不存在）
- 校验（全过才写盘，任一失败退出码非零不产产物）：
  1. YAML compose 通过；模板被引用锚未被覆写删除（无悬空 alias）
  2. rules/sub-rules 引用的全部 rule-provider 与策略组存在
  3. 规则层不变量：`SUB-RULE,(RULE-SET,ai@custom),sub-ai` 行位于 `RULE-SET,ads,REJECT` 行之前
  4. DNS 层不变量：`'rule-set:ai@custom'` 策略键在 nameserver-policy 声明序中位于 `'rule-set:ads'` 之前（F12）
  5. 产物中不含 `jfdddy` 等真实订阅域（防误入真值，模式表可扩充）；`订阅链接1`/`控制器密码` 占位符字面量仍在
  6. 输出 diff 摘要（相对上游模板的变更行数）

### 3.4 domains/ai.txt 清单 v1（D1：遥测收、支付不收；D2＋R2：claude.ai/huggingface.co/githubcopilot.com 迁入；R7：国内服务不收）

**AI 共用第三方遥测/风控域**（ads 实拦或 AI 站依赖；纯分析/客服/同意管理域，改道对其他站无害）：

```
statsigapi.net
api.statsig.com
statsig.com
featureassets.org
prodregistryv2.org
featuregates.org
amplitude.com
segment.io
segment.com
cloudflareinsights.com
intercom.io
intercomcdn.com
intercom-clicks.com
launchdarkly.com
cookielaw.org
onetrust.com
sentry.io
datadoghq.com
browser-intake-datadoghq.com
browser-http-intake.logs.datadoghq.com
rum-http-intake.logs.datadoghq.com
```

**AI 自有域兜底**（防上游漏收＋修复后裸域语义统一；与上游 ai.list 重叠无妨，前置层先命中同出口）：

```
chatgpt.com
openai.com
ai.com
oaistatic.com
oaiusercontent.com
oaistatsig.com
searchgpt.com
sora.com
chat.com
chatgpt.livekit.cloud
livekit.cloud
claude.ai
claude.com
anthropic.com
claudeusercontent.com
claudemcpclient.com
claudemcpcontent.com
clau.de
claude.dev
gemini.google.com
aistudio.google.com
notebooklm.google.com
jules.google.com
x.ai
grok.com
groq.com
perplexity.ai
perplexity.com
pplx.ai
cursor.com
cursor.sh
cursorapi.com
copilot.microsoft.com
githubcopilot.com
qwen.ai
qwenlm.ai
kimi.ai
moonshot.ai
mistral.ai
meta.ai
suno.ai
midjourney.com
elevenlabs.io
openrouter.ai
codeium.com
windsurf.com
trae.ai
devin.ai
huggingface.co
hf.co
```

**不收**（明确排除，防止范围蔓延）：
- `stripe.com`/`auth0.com`/`paypal.com` 等支付登录共享域（D1；未被 ads 拦，全局改道影响其他站支付登录）
- `z.ai`/`bigmodel.cn`/`deepseek.com` 等国内服务（R7；r2 修订：deepseek.com 从 v1 清单移除，此前误收系设计稿越权，评审 P1-1 抓出；BOSS 若希望 DeepSeek 走代理可在 ai.txt 自行加回）
- **国产 AI 边界说明（复验 I1）**：`qwen.ai`/`kimi.ai`/`moonshot.ai` 等国产 AI 由**上游 ai.list 决定**走 AI 层（R2 全家桶覆盖，上游已收录），兜底清单保留它们仅作冗余、不改变运行时行为；R7 的排除边界适用于**上游未收**的国内 AI 服务（如 z.ai/bigmodel.cn/deepseek.com）——将来若再发现上游未收的国内 AI，不进 ai.txt
- `google.com` 留 proxy.txt（GOOGLE 组分流已覆盖 google 主链路，BOSS 现行意图保留）

### 3.5 CI 变更

现有 ci.yml 的 converter＋mrs/srs 转换步之后追加：
1. `python build-config.py`（合成＋六项校验）
2. **mihomo -t 校验产物**（评审 P1-6）：CI 已下载 mihomo 二进制，先 `sed` 将 `订阅链接1`→`https://example.com/sub`、`控制器密码`→`test-secret`（占位符不是合法 URL/值，直接 -t 会误报），再 `./mihomo -t -f mihomo.yaml -d <隔离目录>`
3. `git add mihomo.yaml rules/*/*`（产物一并提交，raw URL 稳定）

失败即 CI 红、不提交（不产坏产物）。

### 3.6 出口锁定＋切换面收窄（overlay 组注入，R8）

- overlay `inject-groups` 已把国外AI 组收窄为唯一选项「AI出口」（隐藏 fallback 池，filter＝**BOSS 在 overlay 指定的地区正则**，当前值＝美国，对应 BOSS 现选「美国|故障转移」）——三重锁死：
  1. 守护恢复在 selector 组内挑最快可用（AppViewModel+ProxyGuard.swift），组内无其他候选可切 → **永不跨组/跨国家跳**；
  2. fallback 池内部主备切换仅在 BOSS 所选地区的节点间（同地区换 IP，风控权重远低于跨国家跳）；
  3. 池为 fallback 类型，守护遍历本就过滤掉 selector 之外类型，双保险。
- **换地区＝改 overlay 一行**（「AI出口」池的 filter 正则，美国→日本/新加坡……），重新合成即可；机制锁的永远是「BOSS 设置的那个面」，不硬编码任何国家（BOSS 2026-12-26 纠正口径）。
- 代价如实：所选地区节点全挂时国外AI 断着（不跳别国保可用）；订阅自愈＋桌面通知兜底恢复该地区面。**BOSS 已拍板锁死语义（2026-12-26）**——风控优先于可用，不加非所选地区备选。
- 出口 IP 信誉（机场共享 IP）规则侧无解，属选节点范畴，如实呈报。

## 4. 验收口径（可执行，逐条对应）

- **V1 合成合法性**：产物过 YAML compose＋`mihomo -t`（CI 与本地 `-d` 隔离目录双跑；CI 中占位符先 sed 为合法 dummy 值）。
- **V2 规则层不变量**：产物中 `SUB-RULE,(RULE-SET,ai@custom),sub-ai` 行号 < `RULE-SET,ads,REJECT` 行号（脚本断言＋人工复核双证）。
- **V3 临时实例行为实测**（`-d` 隔离目录＋test 配置＋产物 rules 全量）：
  - `chatgpt.com` / `claude.ai` / `statsigapi.net` → 命中 `ai@custom` → 国外AI（不再 REJECT）
  - DNS 通道抽验：`statsigapi.net` 的 DNS 解析不再 NXDOMAIN（nameserver-policy 定位生效，F12）
  - `bigmodel.cn` / `z.ai` → `direct@custom` → 直接连接
  - `11.0.0.0/8` 内地址 → `direct-ip@custom` → 直接连接 no-resolve
  - `deepseek.com` → **不**命中 `ai@custom`（R7 防回归断言，评审 P1-9）
  - `github.com`（裸域）→ `proxy@custom` → 代理连接（断言已固化：评审复验实证上游 `proxy@direct.list` 295 行 grep -i github＝0，不含 github.com，P1-10 无需再等实施期）
  - `www.baidu.com` → 上游 direct-lite → 直接连接（上游行为未被扰动）
- **V4 CI**：lsr CI 全绿且绿内含 `mihomo -t` 步（评审 P1-6），产物 `mihomo.yaml` 已提交且 raw URL 可拉取。
- **V5 本机切换后**：`/rules` 断言新序；`/connections` 抽验 chatgpt.com 链路=国外AI；拉取 `/proxies` 核对「AI出口」池内节点名单全部属目标地区（复验 N1）；BOSS 真机验收。
- **V6 泄密防线**：产物与仓库全文 grep `jfdddy`＝0 命中；`secret: '控制器密码'` 为占位符字面量；`url: '订阅链接1'` 占位符字面量仍在产物中（评审 P2-2）。
- **V7 出口锁定静态断言（R8）**：产物中「国外AI」组 `proxies` 恰为单一选项 `AI出口`（不含任何地区组/裸节点/下载轮询等上游原选项）；「AI出口」组 type=fallback、hidden=true、filter 与 overlay 声明一致、**`use` 或 `proxies` 字段存在且非空**（复验 I2：缺节点来源时组为空、empty-fallback: REJECT 会让 AI 全断，且 mihomo -t 与 CI 均不拦截，必须在静态断言兜住）。

## 5. 风险与边界

- 合成产物含占位符（`订阅链接1`/`控制器密码`），BOSS 本地与各端各自替换——README 给出替换指引。
- **Loon 端为待验证项（评审 P1-2，r2 不再写「零改动」）**：Loon 引用 classical.txt（DOMAIN-SUFFIX 语法）理论可行，但需在 Loon 实机验证 RULE-SET 引用与策略组对接后才能确认；+. 前缀为 mihomo 专用，Loon 不可用。Loon 端不在本设计实施范围，验证动作由 BOSS 或后续批承担。
- 上游模板未来若改分组名（如 `sub-ai` 消失）或规则序大调，合成校验断言失败卡 CI——按设计这是「人工过目」入口而非静默翻车。
- 本机 fork 与上游模板在 DNS 键组织方式上有差异（如 `fakeip-dns` 锚仅存在于 fork；ai 组的 policy 键在上游为组合键而 fork 为独立键，复验 M1）——合成产物以上游模板原样为准，本机 fork 的历史漂移不带入。
- **「AI出口」池的 filter 按节点名匹配（复验 N1）**：订阅中若存在跨地区混命名节点（如「香港|美国中转」）会被正则误收进池，击穿「池内同地区」保证——该风险与上游地区组同源、非本设计引入；换地区或机场换命名规范时应核对池内节点名单（V5 已列核对步）。
- lsr 为个人 Python 仓库，无 lint 基线；converter/build-config 改动以本地实测＋CI 绿为口径。

## 6. 评审处置记录（r1→r2，requesting-code-review → receiving-code-review）

评审 verdict：**REJECT**（3 Critical＋10 Important＋2 Minor）。处置原则：先验证再改，逐条亲核证据；15 条全部采纳，零反驳；P1-10 部分采纳（不赌前提，实施期实核后固化断言）。

| 编号 | 级 | 处置 | r2 落点 |
|------|----|------|---------|
| P0-1 | Critical | 采纳（亲验上游模板行 8-19） | §3.2 provider 体系对上游 4 锚全覆写收敛（area1/area2/download/use 带标签重定义）；F9 增补 |
| P0-2 | Critical | 采纳（亲验 ClashBarX 源码 155-160） | §3.3 合并算法改原位替换；F14 增补 |
| P0-3 | Critical | 采纳（亲验 mihomo dns/resolver.go＋config/config.go） | §3.2 nameserver-policy 增 `nameserver-policy-insert-before` 定位；fake-ip-filter 统一插首个 MATCH 前；F12/F13 增补；校验 4 增 DNS 层不变量；V3 增 DNS 抽验 |
| P1-1 | Important | 采纳 | §3.4 移除 deepseek.com；R7 备注扩充；「不收」段记明误收更正 |
| P1-2 | Important | 采纳 | §3.1/§5 Loon 改「待验证」，引用 classical.txt 口径，+.\ 标 mihomo 专用 |
| P1-3 | Important | 采纳 | §3.1 移除清单补全 huggingface.co/githubcopilot.com |
| P1-4 | Important | 采纳 | §3.3 provider 注入改 merge-key 引模板锚（自动携 proxy/interval） |
| P1-5 | Important | 采纳 | fake-ip-filter 注入位统一「首个 MATCH 前」；F13 增补 |
| P1-6 | Important | 采纳 | §3.5 CI 增 mihomo -t 步（占位符先 sed）；V4 口径同步 |
| P1-7 | Important | 采纳 | F6 精确化（intercom-clicks.com:5694 在 ads、sentry 家族在 ads）；ai.txt 增补 intercom-clicks.com |
| P1-8 | Important | 采纳 | F8 移除 DeepSeek 声明 |
| P1-9 | Important | 采纳 | V3 增 deepseek.com 不命中 ai@custom 断言 |
| P1-10 | Important | 部分采纳（不赌前提） | V3 github.com 用例改「实施期反解 proxy@direct.mrs 后固化断言」 |
| P2-1 | Minor | 采纳 | F6 行号交换（statsigapi.net:11643 / api.statsig.com:8580） |
| P2-2 | Minor | 采纳 | V6 增订阅占位符字面量断言 |
| R8（新需求） | BOSS 拍板 | — | §3.6 出口锁定＋切换面收窄（inject-groups）；V7 静态断言 |

**复验轮（r2→r3）**：复验裁定 REJECT——r1 三个 Critical 的修复框架全部成立，但 r2 引入 2 个回归＋若干新发现，全部采纳处置：

| 编号 | 级 | 处置 | r3 落点 |
|------|----|------|---------|
| C2 | Critical | 采纳（复验亲验上游 grep fakeip-dns＝0） | ai@custom/proxy@custom 的 nameserver-policy 改回字面量 `['rcode://success']`（r2 从 r1 正确的字面量误改为 fork 独有锚，回归）；§3.3 锚清单移除 *fakeip-dns 并注明缘由 |
| C1 | Critical | 采纳（复验亲验上游 *fall 仅 3 字段无 use） | 「AI出口」池 definition 补 `use: [link1]`——缺节点来源时组恒空＋empty-fallback: REJECT＝AI 全断 |
| I1 | Important | 采纳 | §3.4 补国产 AI 边界说明（qwen/kimi/moonshot 由上游 ai.list 决定，R7 边界适用于上游未收的国内 AI） |
| I2 | Important | 采纳 | V7 补「use/proxies 存在且非空」断言 |
| M1 | Minor | 采纳 | §5 dnsmasq-china-lite 表述按实证精确化 |
| M2 | Minor | 采纳 | 两处「+.\\」笔误改「+.」 |
| R8 口径 | BOSS 纠正 | — | §1 R8／§3.2／§3.6／V7 全部从「锁死美国」泛化为「锁定 BOSS 设置的那个组/地区」（AI出口池，filter 由 BOSS 指定，换地区改一行） |
| P1-10 固化 | 正面反馈 | 采纳 | V3 github.com 断言即刻固化（复验实证 proxy@direct.list 不含 github） |
