#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
配置合成器 (build-config.py)
=====================================
功能: 上游 echs-top 模板 + overlay/overlay.yaml 个人层 → 合成仓库根 mihomo.yaml

合并算法（MERGE-DESIGN.md §3.3，r3 已过两轮评审闭环）:
  - 顶层块「原位替换」: 保锚点与引用的相对顺序（同 ClashBarX SubscriptionMergeService.apply），
    覆写锚后模板前部引用仍可用；模板中不存在的顶层块追加文档尾部。
  - inject-rulesets 六处联动文本层原位插入: rule-providers / rules / sub-rules /
    dns.fake-ip-filter / dns.nameserver-policy / sniffer.skip-domain
  - inject-groups: 按组名在 proxy-groups 内原位替换（已存在）或追加（新增），
    definition 先经 YAML construct（merge key 展开）再流式序列化，产物自足不依赖锚。
  - 全部定位按行原文锚定，锚不存在即失败退出（不产坏产物）。

校验（全过才写盘，任一失败退出码非零）:
  1. YAML compose + safe_load 通过（悬空 alias / 语法错误在此拦截）
  2. rules/sub-rules 引用的 rule-provider 与策略目标存在
  3. 规则层不变量: SUB-RULE,(RULE-SET,ai),... 与 RULE-SET,ads,REJECT 均存在（合并版 ai 在 ads 后，存在性断言）
  4. DNS 层不变量: 'rule-set:ai' 策略键位于 'rule-set:ads' 之前
     （mihomo nameserver-policy 按声明序 first-match-wins）
  5. 占位符字面量仍在（订阅链接1 / 控制器密码）且不含真实订阅域
  6. V7 出口锁定静态断言（国外AI 单选项 AI出口；AI出口 fallback + use/proxies 非空 + hidden）

使用方法:
  python3 build-config.py [--base URL|路径] [--overlay 路径] [--output 路径]
"""

import argparse
import datetime
import logging
import re
import sys
import urllib.request
from pathlib import Path

import yaml

logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s")
logger = logging.getLogger("build-config")

DEFAULT_BASE_URL = "https://raw.githubusercontent.com/echs-top/proxy/main/mihomo.yaml"
LSR_RAW = "https://raw.githubusercontent.com/believems/lsr/main"

# 真实订阅域黑名单（防真值误入产物，可扩充）
SECRET_PATTERNS = ["jfdddy"]
# 占位符字面量必须保留在产物中（泄密防线，MERGE-DESIGN §3.3 校验 5）
PLACEHOLDERS = ["订阅链接1", "控制器密码"]
# 内置出站目标（组引用校验白名单）
BUILTIN_TARGETS = {"DIRECT", "REJECT", "REJECT-DROP", "PASS", "PASS-RULE", "GLOBAL"}

# 多规则集同锚插入的稳定序（MERGE-DESIGN §3.2：ai 最前，保证 AI 链路优先于 block@custom）
INSERT_DECLARATION_ORDER = True


def lines_of(text: str) -> list:
    normalized = text.replace("\r\n", "\n")
    if normalized.startswith("﻿"):
        normalized = normalized[1:]
    return normalized.split("\n")


def indent_width(line: str) -> int:
    return len(line) - len(line.lstrip(" \t"))


def is_blank_or_comment(line: str) -> bool:
    stripped = line.strip()
    return not stripped or stripped.startswith("#")


def top_level_key(line: str):
    """顶层键名: `key:` / `key: value` / `key: &anchor {...}`；列表项行返回 None。"""
    if indent_width(line) != 0 or line.startswith("-"):
        return None
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return None
    colon = stripped.find(":")
    if colon <= 0:
        return None
    after = stripped[colon + 1:]
    if after and not after.startswith(" "):
        return None
    return stripped[:colon].strip()


def block_range(start: int, lines: list) -> range:
    """顶层块范围: 头行到下一个顶层键 / 文档分隔符之前；第 0 列的 `- ` 列表项仍属本块。"""
    end = start + 1
    while end < len(lines):
        line = lines[end]
        if indent_width(line) == 0 and not is_blank_or_comment(line):
            if line.startswith("---") or line.startswith("..."):
                break
            if not line.startswith("-"):
                break
        end += 1
    return range(start, min(end, len(lines)))


def find_top_level_block(key: str, lines: list):
    for i, line in enumerate(lines):
        if top_level_key(line) == key:
            return i
    return None


def strip_rule_item(line: str) -> str:
    """规则列表项行 → 规则原文（去缩进与 `- ` 前缀、去引号包裹）。"""
    stripped = line.strip()
    if stripped.startswith("- "):
        stripped = stripped[2:]
    return stripped.strip("'\"")


def list_item_prefix(lines: list, start: int, end: int) -> str:
    """采样块内首个列表项行的前缀（缩进 + `- ` 或 `- `），保证插入行与块内形态一致。"""
    for i in range(start, min(end, len(lines))):
        stripped = lines[i].strip()
        if stripped.startswith("- "):
            indent = " " * indent_width(lines[i])
            return indent + "- "
        if stripped.startswith("-") and len(stripped) > 1:
            indent = " " * indent_width(lines[i])
            return indent + "- "
    return "  - "


# MARK: - Overlay 解析

def parse_overlay(overlay_text: str):
    """拆 overlay：enabled 开关 / 顶层替换块 / text-replacements / inject-rulesets / inject-groups。"""
    lines = lines_of(overlay_text)
    enabled = True
    replacement_blocks = []
    text_replacements = {}
    ruleset_lines = []
    group_lines = []

    index = 0
    while index < len(lines):
        line = lines[index]
        if is_blank_or_comment(line):
            index += 1
            continue
        key = top_level_key(line)
        if key is None:
            raise SystemExit(f"overlay 结构异常（非顶层块内容）: {line!r}")
        rng = block_range(index, lines)
        block = list(lines[rng.start:rng.stop])
        # 块尾独立注释/空行不进产物（对齐 ClashBarX「顶层独立注释行与空行不进产物」）
        while block and is_blank_or_comment(block[-1]):
            block.pop()
        if key == "enabled":
            value = line.split(":", 1)[1].strip().lower()
            enabled = value != "false"
        elif key == "text-replacements":
            loaded = yaml.safe_load("\n".join(block))
            if isinstance(loaded, dict):
                loaded = loaded.get("text-replacements", {})
            if not isinstance(loaded, dict):
                raise SystemExit("overlay text-replacements 必须是 old→new 映射字典")
            text_replacements.update({str(k): str(v) for k, v in loaded.items()})
        elif key == "inject-rulesets":
            ruleset_lines.extend(block)
        elif key == "inject-groups":
            group_lines.extend(block)
        else:
            replacement_blocks.append(block)
        index = rng.stop

    rulesets = yaml.safe_load("\n".join(ruleset_lines)) if ruleset_lines else []
    if isinstance(rulesets, dict):
        rulesets = rulesets.get("inject-rulesets", [])
    groups = yaml.safe_load("\n".join(group_lines)) if group_lines else []
    if isinstance(groups, dict):
        groups = groups.get("inject-groups", [])
    return enabled, replacement_blocks, text_replacements, rulesets or [], groups or []


# MARK: - 原位替换（同 ClashBarX apply 语义）

def apply_replacements(lines: list, blocks: list) -> list:
    additions = []
    indexed = []
    for block in blocks:
        key = top_level_key(block[0])
        if key is None:
            continue
        idx = find_top_level_block(key, lines)
        if idx is not None:
            indexed.append((idx, block))
        else:
            additions.append(block)
    # 从后往前原位替换，避免前面的替换让后续索引失效（ClashBarX apply 同款）
    for idx, block in sorted(indexed, key=lambda item: item[0], reverse=True):
        rng = block_range(idx, lines)
        lines[rng.start:rng.stop] = block
    return additions


# MARK: - 六处联动注入（文本层）

def inject_rule_provider(lines: list, injection: dict) -> None:
    anchor = "*ip" if injection.get("behavior") == "ipcidr" else "*domain"
    entry = "  {name}: {{ <<: {anchor}, url: '{url}', path: ./rules/{name}.mrs }}".format(
        name=injection["name"], anchor=anchor, url=injection["url"])
    idx = find_top_level_block("rule-providers", lines)
    if idx is None:
        lines.extend(["", "rule-providers:", entry])
        return
    rng = block_range(idx, lines)
    if f"{injection['name']}:" in "\n".join(lines[rng.start:rng.stop]):
        logger.warning(f"rule-providers 已含同名键，跳过重复注入: {injection['name']}")
        return
    lines[rng.stop:rng.stop] = [entry]


def inject_rules(lines: list, injection: dict) -> None:
    rules = injection.get("rules") or []
    if not rules:
        return
    idx = find_top_level_block("rules", lines)
    if idx is None:
        raise SystemExit("模板缺少 rules 块，无法注入规则行")
    rng = block_range(idx, lines)
    prefix = list_item_prefix(lines, rng.start, rng.stop)
    new_items = [prefix + rule for rule in rules]

    # 定位: insert-at-top > insert-before/after（规则行原文锚定） > 缺省首个 MATCH 行前
    if injection.get("insert-at-top"):
        pos = next(i for i in range(rng.start, rng.stop) if lines[i].strip().startswith("- "))
        lines[pos:pos] = new_items
        return
    anchor = injection.get("insert-before") or injection.get("insert-after")
    if anchor:
        pos = None
        for i in range(rng.start, rng.stop):
            if strip_rule_item(lines[i]) == anchor:
                pos = i if injection.get("insert-before") else i + 1
                break
        if pos is None:
            raise SystemExit(f"规则锚未找到: {anchor}（不产坏产物，终止合成）")
        lines[pos:pos] = new_items
        return
    pos = None
    for i in range(rng.start, rng.stop):
        item = strip_rule_item(lines[i])
        if item.upper().startswith("MATCH,") or item.upper().startswith("FINAL,"):
            pos = i
            break
    if pos is None:
        pos = rng.stop
    lines[pos:pos] = new_items


def inject_sub_rules(lines: list, injection: dict) -> None:
    sub_rules = injection.get("sub-rules") or {}
    if not sub_rules:
        return
    idx = find_top_level_block("sub-rules", lines)
    entries = []
    for name, items in sub_rules.items():
        quoted = ",".join(f"'{item}'" for item in items)
        entries.append(f"  {name}: [{quoted}]")
    if idx is None:
        lines.extend(["", "sub-rules:"] + entries)
        return
    rng = block_range(idx, lines)
    existing = "\n".join(lines[rng.start:rng.stop])
    if any(f"{name}:" in existing for name in sub_rules):
        logger.warning("sub-rules 已含同名组，跳过重复注入: " + ", ".join(sub_rules))
        return
    lines[rng.stop:rng.stop] = entries


def _dns_sub_block(lines: list, dns_idx: int, header_prefix: str):
    """在 dns 块内定位子键（fake-ip-filter: / nameserver-policy:）的行范围。
    子键是 dns 的二级键，结束后还有同级键（direct-nameserver 等）——
    结束判定按「下一个同级缩进键」，不能用顶层 block_range（会越界到 dns 块尾）。"""
    dns_rng = block_range(dns_idx, lines)
    header = None
    for i in range(dns_rng.start, dns_rng.stop):
        if lines[i].strip().startswith(header_prefix):
            header = i
            break
    if header is None:
        return None
    indent = indent_width(lines[header])
    end = header + 1
    while end < len(lines):
        line = lines[end]
        if is_blank_or_comment(line):
            end += 1
            continue
        if indent_width(line) <= indent:
            break
        end += 1
    return range(header, end)


def inject_fake_ip_filter(lines: list, injection: dict) -> None:
    mode = injection.get("fake-ip")
    if mode not in ("fake-ip", "real-ip"):
        return
    dns_idx = find_top_level_block("dns", lines)
    if dns_idx is None:
        raise SystemExit("模板缺少 dns 块，无法注入 fake-ip-filter")
    sub = _dns_sub_block(lines, dns_idx, "fake-ip-filter:")
    if sub is None:
        raise SystemExit("模板 dns 块缺少 fake-ip-filter 列表（MERGE-DESIGN §3.2 需要按序前置，终止合成）")
    entry = " " * indent_width(lines[[i for i in range(sub.start, sub.stop) if lines[i].strip().startswith("- ")][0]]) \
        + f"- RULE-SET,{injection['name']},{mode}"
    # 注入位: 首个 MATCH 行之前（F13——追加在 MATCH 之后为静默空操作）
    pos = None
    for i in range(sub.start, sub.stop):
        item = strip_rule_item(lines[i])
        if item.upper().startswith("MATCH"):
            pos = i
            break
    if pos is None:
        pos = sub.stop
    lines[pos:pos] = [entry]


def inject_nameserver_policy(lines: list, injection: dict) -> None:
    servers = injection.get("nameserver-policy")
    if not servers:
        return
    dns_idx = find_top_level_block("dns", lines)
    if dns_idx is None:
        raise SystemExit("模板缺少 dns 块，无法注入 nameserver-policy")
    sub = _dns_sub_block(lines, dns_idx, "nameserver-policy:")
    if sub is None:
        raise SystemExit("模板 dns 块缺少 nameserver-policy（MERGE-DESIGN §3.2 需要按序前置，终止合成）")
    quoted = ",".join(f"'{s}'" for s in servers)
    entry = f"    'rule-set:{injection['name']}': [{quoted}]"
    anchor_key = injection.get("nameserver-policy-insert-before")
    if anchor_key:
        for i in range(sub.start, sub.stop):
            stripped = lines[i].strip()
            if stripped.startswith(f"'{anchor_key}'"):
                lines[i:i] = [entry]
                return
        raise SystemExit(f"nameserver-policy 锚键未找到: {anchor_key}（DNS 层不变量依赖此定位，终止合成）")
    lines[sub.stop:sub.stop] = [entry]


def inject_skip_domain(lines: list, injection: dict) -> None:
    if not injection.get("skip-domain"):
        return
    idx = find_top_level_block("sniffer", lines)
    if idx is None:
        logger.warning("模板缺少 sniffer 块，skip-domain 跳过: " + injection["name"])
        return
    rng = block_range(idx, lines)
    for i in range(rng.start, rng.stop):
        line = lines[i]
        if line.strip().startswith("skip-domain:"):
            if injection["name"] in line:
                return
            # 兼容单字符串流式形态: skip-domain: ['rule-set:ads,proxy@direct,...']
            close = line.rstrip().rfind("]")
            if close > line.find("["):
                lines[i] = line[:close] + f",{injection['name']}" + line[close:]
                return
            logger.warning("skip-domain 形态无法追加（非流式串），跳过: " + injection["name"])
            return
    logger.warning("sniffer 块内未找到 skip-domain 行，跳过: " + injection["name"])


def inject_ruleset(lines: list, injection: dict) -> None:
    inject_rule_provider(lines, injection)
    inject_rules(lines, injection)
    inject_sub_rules(lines, injection)
    inject_fake_ip_filter(lines, injection)
    inject_nameserver_policy(lines, injection)
    inject_skip_domain(lines, injection)


# MARK: - inject-groups（proxy-groups 内原位替换 / 追加）

def _flow_style(value) -> str:
    dumped = yaml.dump(value, allow_unicode=True, default_flow_style=True, sort_keys=False, width=4096)
    return dumped.strip()


def inject_groups(lines: list, groups: list) -> None:
    if not groups:
        return
    idx = find_top_level_block("proxy-groups", lines)
    if idx is None:
        raise SystemExit("模板缺少 proxy-groups 块，无法注入分组")
    rng = block_range(idx, lines)
    for spec in groups:
        name = spec.get("name")
        definition = spec.get("definition")
        if not name or definition is None:
            raise SystemExit(f"inject-groups 条目缺少 name/definition: {spec!r}")
        # merge key（<<: *fall 等）先经 construct 展开成自足字段，再流式序列化
        constructed = yaml.safe_load(yaml.dump(definition, allow_unicode=True, sort_keys=False))
        entry = "  - " + _flow_style(constructed)
        pos = None
        for i in range(rng.start, rng.stop):
            line = lines[i]
            if re.search(r"(?:^|[{\s,])name:\s*['\"]?" + re.escape(name) + r"['\"]?\s*[,}]", line):
                pos = i
                break
        if pos is None:
            lines[rng.stop:rng.stop] = [entry]
            logger.info(f"proxy-groups 追加新组: {name}")
        else:
            lines[pos] = entry
            logger.info(f"proxy-groups 原位替换组: {name}")


# MARK: - 校验

def validate(joined: str, overlay_rulesets: list, overlay_groups: list) -> None:
    # 1) compose + safe_load（悬空 alias 在 compose 阶段抛 ComposerError）
    try:
        yaml.compose(joined)
    except yaml.YAMLError as error:
        raise SystemExit(f"合成产物 YAML 校验失败: {error}")
    try:
        doc = yaml.safe_load(joined)
    except yaml.YAMLError as error:
        raise SystemExit(f"合成产物语义解析失败: {error}")

    rules = doc.get("rules") or []
    rule_texts = [str(r) for r in rules]

    # 3) 规则层不变量
    # r4 合并版：规则层为存在性断言（合并集 ai 在 ads 之后——防风控由 DNS 层前置＋冲突剔除承担）
    ai_idx = next((i for i, r in enumerate(rule_texts) if r == "SUB-RULE,(RULE-SET,ai),sub-ai"), None)
    ads_idx = next((i for i, r in enumerate(rule_texts) if r == "RULE-SET,ads,REJECT"), None)
    if ai_idx is None or ads_idx is None:
        raise SystemExit(f"规则层不变量失败: ai({ai_idx})/ads({ads_idx}) 不存在")

    # 4) DNS 层不变量（声明序 first-match-wins）
    policy = (doc.get("dns") or {}).get("nameserver-policy") or {}
    policy_keys = list(policy.keys())
    if "rule-set:ai" not in policy_keys or "rule-set:ads" not in policy_keys \
            or policy_keys.index("rule-set:ai") > policy_keys.index("rule-set:ads"):
        raise SystemExit(f"DNS 层不变量失败: 'rule-set:ai' 必须先于 'rule-set:ads'（现序: {policy_keys}）")

    # 2) 引用存在性（provider / 策略目标）
    providers = set((doc.get("rule-providers") or {}).keys())
    group_names = {g.get("name") for g in (doc.get("proxy-groups") or [])}
    static_proxies = {p.get("name") for p in (doc.get("proxies") or [])}
    sub_rule_names = set((doc.get("sub-rules") or {}).keys())
    allowed_targets = group_names | static_proxies | sub_rule_names | BUILTIN_TARGETS
    for text in rule_texts:
        for provider in re.findall(r"RULE-SET,([\w@\-\.]+)", text):
            if provider not in providers:
                raise SystemExit(f"规则引用了不存在的 rule-provider: {provider}（行: {text}）")
        # 目标字段: RULE-SET / IP-CIDR 等行为「类型,值,目标[,参数]」→ 第 3 段；
        # MATCH / SUB-RULE / AND 等行尾即目标（AND 括号内含逗号，不能按第 3 段取）
        head = text.split(",", 1)[0].strip("'\"").upper()
        if head in ("RULE-SET", "IP-CIDR", "GEOIP", "SRC-IP-CIDR", "DST-PORT", "SRC-PORT"):
            target = text.split(",")[2].strip("'\"")
        else:
            target = text.rsplit(",", 1)[-1].strip("'\"")
        if target and target not in allowed_targets:
            raise SystemExit(f"规则目标不存在（组/节点/内置）: {target}（行: {text}）")

    # 5) 占位符与泄密防线
    for pattern in SECRET_PATTERNS:
        if pattern in joined:
            raise SystemExit(f"泄密防线: 产物含真实订阅域特征 {pattern!r}")
    for placeholder in PLACEHOLDERS:
        if placeholder not in joined:
            raise SystemExit(f"占位符缺失: {placeholder!r} 应以字面量形态保留在产物中")

    # 6) V7 地区池静态断言（r4）：国外AI=select 且选项恰为 overlay 声明的地区池；
    #    每个池为 hidden fallback、节点来源非空、filter 与 overlay 一致（复验 C1/I2 防恒空断流）
    groups_by_name = {g.get("name"): g for g in doc.get("proxy-groups") or []}
    ai_group = groups_by_name.get("国外AI")
    pool_specs = [s for s in overlay_groups if (s.get("definition") or {}).get("type") == "fallback"]
    pool_names = [s.get("name") for s in pool_specs]
    if not ai_group or ai_group.get("type") != "select" or ai_group.get("proxies") != pool_names:
        raise SystemExit(f"V7 失败: 国外AI 须为 select 且选项恰为地区池 {pool_names}（现: {ai_group and ai_group.get('proxies')}）")
    for spec in pool_specs:
        name = spec.get("name")
        g = groups_by_name.get(name)
        d = spec.get("definition") or {}
        if not g or g.get("type") != "fallback" or not g.get("hidden"):
            raise SystemExit(f"V7 失败: 地区池 {name} 须为 hidden fallback（现: {g}）")
        if not (g.get("use") or g.get("proxies")):
            raise SystemExit(f"V7 失败: 地区池 {name} 节点来源（use/proxies）为空——组恒空将断流")
        if d.get("filter") and g.get("filter") != d.get("filter"):
            raise SystemExit(f"V7 失败: 地区池 {name} filter 与 overlay 声明不一致")

    # inject-rulesets 全量存在性（防部分注入）
    for injection in overlay_rulesets:
        if injection.get("name") not in providers:
            raise SystemExit(f"注入校验失败: rule-provider 缺失 {injection['name']}")


# MARK: - 主流程

def load_base(base: str) -> str:
    if base.startswith("http://") or base.startswith("https://"):
        logger.info(f"拉取上游模板: {base}")
        request = urllib.request.Request(base, headers={"User-Agent": "lsr-build-config"})
        with urllib.request.urlopen(request, timeout=30) as response:
            return response.read().decode("utf-8")
    logger.info(f"读取本地基座: {base}")
    return Path(base).read_text(encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description="上游模板 + overlay → 合成 mihomo.yaml")
    parser.add_argument("--base", default=DEFAULT_BASE_URL, help="上游模板 URL 或本地路径")
    parser.add_argument("--overlay", default="overlay/overlay.yaml")
    parser.add_argument("--output", default="mihomo.yaml")
    args = parser.parse_args()

    started = datetime.datetime.now()
    base_text = load_base(args.base)
    overlay_text = Path(args.overlay).read_text(encoding="utf-8")

    enabled, replacement_blocks, text_replacements, rulesets, groups = parse_overlay(overlay_text)
    if not enabled:
        logger.info("overlay enabled: false——管道关闭，原样输出基座")
        Path(args.output).write_text(base_text, encoding="utf-8")
        return

    lines = lines_of(base_text)
    while lines and not lines[-1].strip():
        lines.pop()

    # 1) 顶层块原位替换
    additions = apply_replacements(lines, replacement_blocks)
    if additions:
        lines.append("")
        for block in additions:
            lines.extend(block)

    # 2) inject-rulesets（r4 合并版：仅剩 ai 的 DNS 注入单条；规则行/造 provider 由基座＋text-replacements 承担）
    for injection in rulesets:
        inject_ruleset(lines, injection)

    # 3) inject-groups
    inject_groups(lines, groups)

    joined = "\n".join(lines) + "\n"

    # 4) text-replacements 泛化文本替换（D8：15 条 providers URL＋DNS 组合键 ai 移除；未命中 fail loud）
    for old, new in text_replacements.items():
        count = joined.count(old)
        if count == 0:
            raise SystemExit(f"text-replacements 未命中（fail loud）: {old[:80]}…")
        joined = joined.replace(old, new)
        logger.info(f"text-replacement: {old[:60]}… → 命中 {count} 处")

    # 5) 校验（全过才写盘）
    validate(joined, rulesets, groups)

    Path(args.output).write_text(joined, encoding="utf-8")
    changed = sum(1 for a, b in zip(lines_of(base_text), lines) if a != b) + abs(len(lines_of(base_text)) - len(lines))
    elapsed = (datetime.datetime.now() - started).total_seconds()
    logger.info(f"合成完成: {args.output}（相对基座变更约 {changed} 行，耗时 {elapsed:.2f}s）")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        logger.error("用户中断")
        sys.exit(1)
