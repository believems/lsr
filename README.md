# LSR (Lightweight Split Routing)

轻量级分流规则生成工具，用于将原始域名列表转换为多种格式的分流规则文件。

## 功能特性

- 将原始域名列表转换为多种格式的分流规则
- 自动去重和去除子域名
- 支持并行处理提高效率
- 通过 GitHub Actions 自动生成 MRS 和 SRS 文件
- 支持 sing-box 规则格式
- 定期自动更新（每天 UTC 00:00）

## 项目结构

```
lsr/
├── domains/           # 原始域名列表
│   ├── block.txt      # 需拦截的域名
│   ├── direct.txt     # 直连域名
│   └── proxy.txt      # 需代理的域名
├── rules/             # 生成的规则文件
│   ├── block/         # 拦截规则
│   ├── direct/        # 直连规则
│   └── proxy/         # 代理规则
├── converter.py       # 规则转换脚本
└── .github/workflows/ # GitHub Actions 配置
    └── ci.yml         # CI 工作流配置
```

## 支持的规则格式

### 由 converter.py 直接生成：
- `adblock.txt` - AdBlock 拦截规则格式
- `classical.yaml` - Clash Classical YAML 格式（包含文件头和 payload 前缀）
- `classical.txt` - Clash Classical 文本格式（不包含文件头）
- `domain.yaml` - Domain YAML 格式（仅包含域名）
- `domain.txt` - Domain 文本格式（仅包含域名）
- `ipcidr.yaml` - IPCIDR YAML 格式（仅包含 IP 地址和 CIDR 范围）
- `ipcidr.txt` - IPCIDR 文本格式（仅包含 IP 地址和 CIDR 范围）
- `singbox.json` - sing-box JSON 格式（支持 version 3）

### 由 GitHub Actions 自动生成：
- `domain.mrs` - Domain 格式的 MRS 文件
- `ipcidr.mrs` - IPCIDR 格式的 MRS 文件
- `singbox.srs` - sing-box SRS 格式（二进制规则集）

## MRS 和 SRS 文件生成

MRS 和 SRS 文件是通过 GitHub Actions 自动生成的，生成流程如下：

1. 每当有代码推送到 main 分支、创建 Pull Request 或定期（每天 UTC 00:00）
2. CI 工作流自动运行 converter.py 生成基础规则文件（包含 classical.yaml、domain.yaml、ipcidr.yaml 和 singbox.json）
3. 下载并使用 Mihomo 工具将 domain.yaml 转换为 domain.mrs
4. 下载并使用 Mihomo 工具将 ipcidr.yaml 转换为 ipcidr.mrs
5. 下载并使用 sing-box 工具将 singbox.json 转换为 singbox.srs
6. 验证生成的所有规则文件（YAML、JSON、MRS、SRS）
7. 提交并推送更改到仓库

## 使用方法

### 直接使用规则文件

您可以直接使用 `rules/` 目录下的规则文件，根据您使用的客户端选择合适的格式。

### 本地生成规则

如果您想在本地生成规则文件，可以运行以下命令：

```bash
python converter.py
```

## 合成配置（多端使用）

CI 会在规则产物之外，用 `build-config.py` 把上游模板与本仓库个人层（`overlay/overlay.yaml` + 规则集）合成为根目录 `mihomo.yaml`，提交到 main。机制设计见 `MERGE-DESIGN.md`（已过两轮评审闭环）。

产物内含两处占位符（真实值不入仓库），使用前本地替换：

| 占位符 | 替换为 |
|--------|--------|
| `订阅链接1` | 你的机场订阅地址（Clash 格式） |
| `控制器密码` | 面板/控制器 secret（如 ClashBarX 使用） |

```bash
# 本地合成（可选，CI 每天自动合成）
python3 build-config.py
# 本地替换占位符后即可投喂 mihomo 系客户端（Mac ClashBarX 等）
```

- 换 AI 出口地区：改 `overlay/overlay.yaml` 里「AI出口」组的 `filter` 一行，重新合成。
- iOS Loon 不吃 mihomo 配置：引用 `rules/ai/classical.txt` 等列表产物挂规则集。
- 自定义域名单：`domains/{ai,proxy,direct,block}.txt`，converter 自动生成多格式规则。

## 更新频率

- 代码更新时自动触发
- 每天 UTC 00:00 自动更新（上游模板与规则集更新自动吸收）
