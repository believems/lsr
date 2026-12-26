# Loon/双端规则面对齐设计方案（r4）

日期：2026-12-26　作者：小M　状态：r3 复审 APPROVE_WITH_FIXES（1P0+5P1+6P2）→ 全量处置，待复验

## 0. 修订史

- r1 镜像独立集（6I+6M）→ r2 合并单源（REJECT 3P0）→ r3 全量处置（复审 APPROVE_WITH_FIXES）→ **r4＝r3 复审 P0/P1/P2 全量处置＋揭出存量 CI 缺陷（Clean up 连删 mihomo.yaml，仓库现无此文件）一并修复**。

## 1. 需求基准（R）＝r3 不变

R1 零上游 URL（含 dnsmasq-china-lite）｜R2 单源不漂移｜R3 自定义只编 domains/*.txt 且 classical 顶部｜R4 不改 app｜R5 AI 防风控不弱化（DNS 层 rcode 前置＋冲突动态剔除）｜R6 FINAL 走代理｜R7 QUIC 不拦｜R8 多形态同发｜R9 保留 Loon 个人件。

## 2. 事实基准（F）

- F1～F12 与 r3 相同（Mac 22 条序／上游形态／DNS 同语义／冲突源级 6 条／现管线实况／Loon 现状／订阅同源／DEST-PORT／合并后 17 条基准序）。
- **F13（r3 复审新增）：现 CI `Clean up` 步 `rm -rf mihomo*` 把合成产物 mihomo.yaml 一并删除**（1bfff12 自动提交实证 mihomo.yaml 232 行整删；`git ls-files mihomo.yaml` 空）——存量缺陷，本方案 CI 改造一并修复。

## 3. 机制设计

### 3.1 lsr 合并管线（merge-upstream.py 独立直产，converter 退出 CI）

- 输入 15 件（**完整 URL 表**，domain/ip 前缀不同防同名混拉——P1-3）：
  domain＝`https://raw.githubusercontent.com/echs-top/proxy/main/list/domain/{ads,ai,direct-lite,dnsmasq-china-lite,download,google,media,proxy-lite,proxy@direct,safe}.list`；ip＝`.../list/ip/{direct,google,media,safe,telegram}.list`。拉取 timeout 120s＋失败重试 1 次（P2-5）。
- 合并规则（自定义优先，动态全量）：异策略交集整体剔除（运行时输出清单）；同策略去重；归类 ai→ai／block→ads／direct 域→direct-lite／proxy→proxy-lite／direct IP→direct ip 集。
- 转换表：
  - classical：`+.x`→`DOMAIN-SUFFIX,x`｜含点裸域→`DOMAIN,x`｜**无点裸词→`DOMAIN-KEYWORD,x`**｜`*.x`/`.x`→`DOMAIN-SUFFIX,x`＋warning｜CIDR→`IP-CIDR,<cidr>,no-resolve`
  - **domain.yaml payload（P1-4）**：`+.x`→`'+.x'`｜含点裸域→`'x'`（精确，不扩 apex）｜无点裸词→不进 domain.yaml（classical-only 语义，附 warning）｜CIDR 不进 domain.yaml
  - adblock.txt：全部 `||x^` 形态（`+.x`/含点裸域/无点裸词/CIDR 均按现 converter adblock 语义 `||d^` 产出，N4 写死）
  - domain.txt：与 domain.yaml 同规则（裸词不进，N5）
- 子域折叠：合并后按现 converter remove_subdomains 同语义折叠；计数锁按折叠后产物计。
- 产物：domain 品类（10）＝domain.yaml/domain.txt/domain.mrs/classical.txt/adblock.txt/singbox.srs/singbox.json；ip 品类（5）＝ipcidr.yaml/ipcidr.mrs/ipcidr-classical.txt（ip 品类不发 singbox，D10）。header 对齐 generate_header 格式。品类目录用上游原名（`proxy@direct` 保留 `@`）。
- **清理与提交（P2-1/P1-2）**：merge 产前清空各品类目录旧文件（按品类名单精确清理，**保留 `rules/skip-proxy.lpr`**）；删除 `rules/block`、`rules/proxy` 遗留目录；CI `git add -A rules/ mihomo.yaml`（含删除语义）。
- **CI 步序（含存量缺陷修复）**：Checkout→Setup Python→**Merge upstream rule-sets**（merge-upstream.py）→Convert YAML to MRS（吃 rules/*/domain.yaml＋ipcidr.yaml）→Convert SRS（domain 品类，step timeout 相应调大）→**Compose final config（build-config）**→Verify（**find-based**：有 domain.yaml 才校 domain 族、有 ipcidr.yaml 才校 ipcidr 族）→Commit and push→**Clean up 改 `rm -f ./mihomo`（精确文件名，修复 F13 连删 mihomo.yaml）**。

### 3.2 Mac 配置改造（overlay＋build-config）

- **providers URL 改写（D8 定案，P1-1 修正）＝build-config 新增 `provider-url-replacements` 处理分支**：`parse_overlay` 识别该键提取映射字典（不再落入 replacement_blocks）；主流程对产物文本逐 URL `str.replace(old,new)`，**任一 old 未命中（替换次数=0）→SystemExit fail loud**。映射 15 条（P2-2）：domain 10 条 `echs-top/.../mrs/domain/<X>.mrs→lsr rules/<X>/domain.mrs`（X＝ads/ai/direct-lite/dnsmasq-china-lite/download/google/media/proxy-lite/proxy@direct/safe）；ip 5 条 `.../mrs/ip/<X>.mrs→lsr rules/<X>/ipcidr.mrs`（X＝direct/google/media/safe/telegram；provider 名 telegram_ip 对应品类目录 telegram）。
- overlay 删除 inject-rulesets 五件及规则行、fake-ip-filter 三行、skip-domain、DNS 三条自定义策略；组合键 `'rule-set:ai,download,safe,google,media,proxy-lite'` 中 ai 移除＝**text-replacements 泛化文本替换实现**（D8：同一机制承载 15 条 URL 映射＋组合键旧串→新串，任一条目未命中 fail loud）。
- **DNS 注入保留条目 overlay 形态（P2-3）**：`inject-rulesets` 单条 `{name: ai, url: <lsr ai domain.mrs>, rules: []（不注入规则行）, nameserver-policy: ['rcode://success'], nameserver-policy-insert-before: 'rule-set:ads'}`。
- **build-config 校验器改造（P0-1 修正）**：
  - 规则层＝**存在性断言**（合并版 ai 在 ads 之后，不再要求先后）：
    ```python
    ai_idx = next((i for i, r in enumerate(rule_texts) if r == "SUB-RULE,(RULE-SET,ai),sub-ai"), None)
    ads_idx = next((i for i, r in enumerate(rule_texts) if r == "RULE-SET,ads,REJECT"), None)
    if ai_idx is None or ads_idx is None:
        raise SystemExit(f"规则层不变量失败: ai({ai_idx})/ads({ads_idx}) 不存在")
    ```
  - DNS 层不变量保持 `'rule-set:ai'` 先于 `'rule-set:ads'`（注入产生，防风控语义）；V7 地区池断言不变。
- 净效果：providers 20→15、规则 22→17（F11 序）、DNS 策略 7→5；direct_ip 移 #15 无 no-resolve 无实质影响（纯 IP 连接不走 DNS，V3 对照含）。

### 3.3 Loon 配置改造（default.lcf）

- [Proxy Group] 新增（**完整段落文本**，P2-6）：
  ```
  TELEGRAM = select,兜底后备策略,DIRECT,img-url = https://raw.githubusercontent.com/Orz-3/mini/master/Color/Telegram.png
  GOOGLE = select,兜底后备策略,DIRECT,img-url = https://raw.githubusercontent.com/Orz-3/mini/master/Color/Google.png
  海外媒体 = select,兜底后备策略,DIRECT,img-url = https://raw.githubusercontent.com/Orz-3/mini/master/Color/ForeignMedia.png
  风控安全 = select,兜底后备策略,DIRECT,img-url = https://raw.githubusercontent.com/Orz-3/mini/master/Color/Account.png
  下载相关 = select,兜底后备策略,DIRECT,img-url = https://raw.githubusercontent.com/Orz-3/mini/master/Color/Drive.png
  ```
  （D4 已拍＝两选项简化；img-url 若 404 仅影响图标不影响功能，实施时以可用 URL 为准。）
- [Rule]：删「请勿修改远程CN REGION规则」注释；`DEST-PORT,5228-5230,DIRECT`→`DOMAIN,missav.ws,日本时延优选`→`FINAL,兜底后备策略`；skip-proxy/bypass-tun 不动。
- [Remote Rule] 14 条＝r3 不变（telegram ipcidr-classical→ads→proxy@direct→ai→download→safe→google→media→proxy-lite→direct-lite→safe_ip→google_ip→media_ip→direct_ip）。
- 删全部 kelee 服务规则；`block-quic=true`→`false`。
- **Apple 域行为变化记录（P1-5）**：删 kelee Apple.lsr/AppleAccount.lsr/AppStore.lsr（→DIRECT）后，Apple 域在合并集无直连条目（上游 direct-lite 不含真 Apple 域）→走代理。**对齐 Mac 现状（Mac 本无 Apple 直连集），不弱于 Mac**；BOSS 若要求 Apple 直连，可将关键 Apple 域补入 domains/direct.txt（另案）。V5 增 App Store 下载连通性抽验。
- DNS：Loon 维持 dns-server=system＋Prevent_DNS_Leaks，不纳入本次对齐（另案）。
- 体积风险：合并后 ads≈12231 行/direct-lite≈32489 行/proxy-lite≈18488 行——V5 真机验证项，超限另案拆分。

## 4. 决策点（D）

D1 合并单源（已拍）｜D2 direct 的 ip/域名拆分＋no-resolve（已定）｜D3 ip 类统一 no-resolve（已定）｜D4 Loon 服务组两选项（已拍）｜D5 QUIC 不拦（已定）｜D6 `*.x`/`.x` 放宽＋warning（已定）｜D7 verify find-based（已定）｜D8 providers URL 改写＝build-config 新增 text-replacements 泛化文本替换分支（含 15 条 URL 映射＋组合键 ai 移除），未命中 fail loud（P1-1 修正定案，N3 写死）｜D9 converter 退出 CI（已定）｜D10 ip 品类不发 singbox（已定）｜D11 Apple 域不直连（对齐 Mac 默认；BOSS 可另案补 direct.txt）。

## 5. 验证计划（V）

- V1：merge 产物齐全（domain 10＋ip 5）、计数锁＝运行时输出（折叠后）、custom-first 断言、禁 `+.`/`*` 残留、剔除清单人工过目（含 F7 六条）。
- V2：CI 绿（merge→mrs→srs→build-config→find-based verify→push→**Clean up 不再删 mihomo.yaml**），15 件 raw 200（含 %40），`git ls-files mihomo.yaml` 非空。
- V3：Mac 重合成后 `mihomo -t` 过；`/rules` 逐字对照 F11（**映射规则：`type:"DstPort"+payload:"5228-5230"`↔`DST-PORT,5228-5230`；`type:"SubRules"+payload:"(RULE-SET,x)"`↔`RULE-SET,x`；`type:"RuleSet"`↔`RULE-SET`；`type:"AND"+payload:"((Network,udp) && (DstPort,443))"`↔`AND,((NETWORK,udp),(DST-PORT,443))`；`type:"Match"`↔`MATCH`——N2 补全 17 条全覆盖**）；乐读/cnpc（KEYWORD）/z.ai/statsig（含 api.statsig.com）/datadog intake 在合并集（convert-ruleset 解码）。
- V4：语义抽验（curl -x＋/connections rule 字段）：chatgpt/api.statsig.com/datadog intake→国外AI；google→GOOGLE；telegram IP→TELEGRAM；ads 域→REJECT；乐读/cnpc→DIRECT；未知外国域→FINAL 代理。
- V5：Loon 真机：重载＋更新远程规则全绿（%40／DEST-PORT／大文件体积）；抽验 AI/直连/未知外国域/国内连通/**App Store 下载**；地区池切换。
- V6：回滚＝default.lcf.bak-20261226＋ClashBar.yaml.bak-*。

## 6. 处置表

### r2→r3（已闭环）
P0-1/P0-2/P0-3、P1-1~6、P2-1~6 全采纳（见 r3）。

### r3 复审→r4（本轮）
| # | 级别 | 处置 |
|---|---|---|
| P0-1 校验器 ai/ads 先后锚与 F11 自相矛盾 | P0 | 采纳→规则层改存在性断言（含代码骨架），DNS 层 ai 前于 ads 保持 |
| P1-1 apply_replacements 非字符串替换 | P1 | 采纳→D8 修正：build-config 新增 provider-url-replacements 分支，逐 URL 替换＋未命中 fail loud |
| P1-2 CI Clean up 连删 mihomo.yaml | P1 | 采纳→Clean up 改 `rm -f ./mihomo`；列 F13 存量缺陷一并修复；V2 增 `git ls-files mihomo.yaml` 非空 |
| P1-3 15 条 URL 清单缺失 | P1 | 采纳→§3.1 完整 URL 表（domain/ip 前缀区分） |
| P1-4 domain.yaml 映射不完整 | P1 | 采纳→转换表补 domain.yaml 列（裸词不进 domain.yaml 附 warning） |
| P1-5 Apple 域行为变化未记录 | P1 | 采纳→§3.3 记录＋D11＋V5 App Store 抽验 |
| P2-1 rules/ 清理范围 | P2 | 采纳→按品类精确清理＋保留 skip-proxy.lpr＋`git add -A rules/` |
| P2-2 URL 映射清单未提供 | P2 | 采纳→§3.2 15 条映射明示（telegram_ip→rules/telegram/ipcidr.mrs） |
| P2-3 DNS 注入 overlay 形态未定义 | P2 | 采纳→§3.2 字段清单 |
| P2-4 V3 映射规则未写 | P2 | 采纳→V3 补 API 形态映射 |
| P2-5 拉 list timeout/编译耗时 | P2 | 采纳→120s+1 重试；srs step timeout 调大 |
| P2-6 select 组文本段落 | P2 | 采纳→§3.3 完整文本（img-url 以可用为准） |
