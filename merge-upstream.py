#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
merge-upstream.py — lsr 合并管线（LOON-ALIGN-DESIGN.md r4 §3.1）

拉取上游 echs-top 15 件 .list（domain 10 + ip 5，前缀区分防同名混拉）＋ domains/ 自定义四件，
按「自定义优先」合并，直产全部品类产物（完全独立于 converter，converter 已退出 CI）。

语义（r4 §3.1 转换表）：
  classical:        +.x→DOMAIN-SUFFIX,x | 含点裸域→DOMAIN,x | 无点裸词→DOMAIN-KEYWORD,x
                    | *.x/.x→DOMAIN-SUFFIX,x(warning) | CIDR→IP-CIDR,c,no-resolve
  domain.yaml/txt:  +.x→'+.x' | 含点裸域→'x'(精确，不扩 apex) | 裸词不进(N5) | CIDR 不进
  adblock.txt:      全部 ||x^（N4 写死，同现 converter 语义）
  singbox.json:     suffix∪exact(含点)→domain_suffix | 裸词→domain_keyword | ip→ip_cidr（仅 domain 品类，D10）

折叠：suffix 条目覆盖同域及子域的 exact/子 suffix；exact 不覆盖子域；keyword 永不折叠。
自定义优先：自定义条目从**所有**上游品类中剔除（异策略=冲突、同策略=去重），仅落目标品类；
剔除清单运行时全量输出（P0-3，验收 V1 人工过目）。

产物布局（品类目录=上游原名，proxy@direct 保留 @）：
  domain 品类(10): ads/ai/direct-lite/dnsmasq-china-lite/download/google/media/proxy-lite/proxy@direct/safe
  ip 品类(5):      direct/google/media/safe/telegram
"""

import ipaddress
import json
import re
import shutil
import sys
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parent
RULES_DIR = REPO / "rules"
UPSTREAM_BASE = "https://raw.githubusercontent.com/echs-top/proxy/main/list"
FETCH_TIMEOUT = 120
FETCH_RETRY = 1

DOMAIN_CATS = ["ads", "ai", "direct-lite", "dnsmasq-china-lite", "download",
               "google", "media", "proxy-lite", "proxy@direct", "safe"]
IP_CATS = ["direct", "google", "media", "safe", "telegram"]
# 自定义分类 → 目标品类（域名）；direct 的 IP 段目标＝direct(ip 品类)
CUSTOM_TARGET = {"ai": "ai", "block": "ads", "direct": "direct-lite", "proxy": "proxy-lite"}

# 与 converter.py 同款 IPv4/IPv6(+CIDR) 判定：已弃正则，改 ipaddress 权威判定（is_cidr）

WARNINGS = []


def log(msg: str) -> None:
    print(msg, flush=True)


def warn(msg: str) -> None:
    WARNINGS.append(msg)
    print(f"[WARN] {msg}", flush=True)


def fetch(url: str) -> str:
    """拉取上游 list；timeout 120s＋重试 1 次（r4 §3.1）。"""
    last_err = None
    for attempt in range(1 + FETCH_RETRY):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "lsr-merge/1.0"})
            with urllib.request.urlopen(req, timeout=FETCH_TIMEOUT) as resp:
                if resp.status != 200:
                    raise RuntimeError(f"HTTP {resp.status}")
                return resp.read().decode("utf-8")
        except Exception as exc:  # noqa: BLE001
            last_err = exc
            log(f"[RETRY] 第 {attempt + 1} 次拉取失败 {url}: {exc}")
    raise SystemExit(f"拉取失败（重试 {FETCH_RETRY} 次后）: {url}: {last_err}")


def is_cidr(value: str) -> bool:
    """IPv4/IPv6（含 CIDR/短写）统一判定——先补全短写再交给 ipaddress（正则对 v6/短写不可靠）。"""
    try:
        normalize_cidr(value)
        return True
    except ValueError:
        return False


def normalize_cidr(value: str) -> str:
    """短写 CIDR 补全（10.0.0/8→10.0.0.0/8，按段补零），非法抛错。"""
    if "/" not in value:
        ipaddress.ip_address(value)
        return value
    addr, _, plen = value.partition("/")
    if ":" not in addr:  # IPv4 短写补零（10.0.0/8 → 10.0.0.0/8）
        octets = addr.split(".")
        while len(octets) < 4:
            octets.append("0")
        addr = ".".join(octets)
    return str(ipaddress.ip_network(f"{addr}/{plen}", strict=False))


def parse_upstream_domain_line(line: str):
    """上游 domain list 行 → (name, mode) 或 None。mode∈{'suffix','exact','keyword'}。"""
    if line.startswith("+."):
        return line[2:], "suffix"
    if line.startswith("*.") or line.startswith("."):
        warn(f"上游通配/子域-only 行按 DOMAIN-SUFFIX 放宽 apex: {line}")
        return line.lstrip("*.").lstrip("."), "suffix"
    if is_cidr(line):
        return None  # domain list 不应收 IP，防御性跳过
    if "." in line:
        return line, "exact"
    return line, "keyword"


def parse_custom_line(line: str):
    """domains/*.txt 行 → ('domain', (name, mode)) / ('cidr', str) / None。语义与 converter 一致。"""
    if is_cidr(line):
        return "cidr", normalize_cidr(line)
    if "." in line:
        return "domain", (line, "suffix")
    return "domain", (line, "keyword")


def header(name: str, kind: str, total: int,
           keyword_count: int | None = None, suffix_count: int | None = None) -> str:
    now = (datetime.now(timezone(timedelta(hours=8)))
           .strftime("%Y-%m-%d %H:%M:%S CST"))
    lines = [f"# NAME: {name}", "# AUTHOR: believems", f"# TYPE: {kind}", f"# UPDATED: {now}"]
    if kind == "classical" and keyword_count is not None and suffix_count is not None:
        lines += [f"# DOMAIN-KEYWORD: {keyword_count}", f"# DOMAIN-SUFFIX: {suffix_count}"]
    lines.append(f"# TOTAL: {total}")
    return "\n".join(lines) + "\n"


def fold(entries):
    """suffix 覆盖 exact/子 suffix；exact 不覆盖子域；keyword 永不折叠。
    O(n×标签数)：对每个名字沿标签链逐级查父（dnsmasq 9.3 万条也可线性过）。
    entries: list[(name, mode, custom: bool)] → 折叠后 list（保持输入相对顺序）。"""
    suffix_names = {n for n, m, _ in entries if m == "suffix"}

    def covered(name: str, include_self: bool) -> bool:
        parts = name.split(".")
        start = 0 if include_self else 1  # include_self=False 时跳过全名（仅查真父）
        for i in range(start, len(parts) - (0 if include_self else 0)):
            cand = ".".join(parts[i:])
            if cand in suffix_names and (include_self or cand != name):
                return True
        return False

    kept = []
    for name, mode, custom in entries:
        if mode == "keyword":
            kept.append((name, mode, custom))
        elif mode == "suffix":
            if covered(name, include_self=False):  # 存在更短 suffix 父即被覆盖
                continue
            kept.append((name, mode, custom))
        else:  # exact：被任一 suffix（含同名）覆盖即去
            if covered(name, include_self=True):
                continue
            kept.append((name, mode, custom))
    return kept


def render_domain_category(cat: str, entries) -> None:
    """entries: [(name, mode, custom)] → domain 品类七件产物。"""
    cat_dir = RULES_DIR / cat
    cat_dir.mkdir(parents=True, exist_ok=True)
    now = None  # header() 内部取时

    classical_lines, keyword_n, suffix_n, exact_n = [], 0, 0, 0
    domain_yaml, domain_txt = ["payload:"], []
    adblock_names = []
    singbox = {}

    for name, mode, _custom in entries:
        if mode == "suffix":
            classical_lines.append(f"DOMAIN-SUFFIX,{name}")
            suffix_n += 1
            domain_yaml.append(f"  - '+.{name}'")
            domain_txt.append(f"+.{name}")
        elif mode == "exact":
            classical_lines.append(f"DOMAIN,{name}")
            exact_n += 1
            domain_yaml.append(f"  - '{name}'")
            domain_txt.append(name)
        else:
            classical_lines.append(f"DOMAIN-KEYWORD,{name}")
            keyword_n += 1
            warn(f"裸词 '{name}' 不进 domain.yaml/txt（classical-only 语义，r4 N5）")
        adblock_names.append(name)
        if mode == "keyword":
            singbox.setdefault("domain_keyword", []).append(name)
        else:
            singbox.setdefault("domain_suffix", []).append(name)

    total_classical = keyword_n + suffix_n + exact_n
    total_domain = suffix_n + exact_n  # domain 产物不含 keyword（N5）

    (cat_dir / "classical.txt").write_text(
        header(cat, "classical", total_classical, keyword_n, suffix_n) + "\n".join(classical_lines),
        encoding="utf-8")
    # classical.yaml（保留 converter 同族产物，payload 为 classical 行）
    (cat_dir / "classical.yaml").write_text(
        header(cat, "classical", total_classical, keyword_n, suffix_n) + "payload:\n"
        + "\n".join(f"  - {line}" for line in classical_lines),
        encoding="utf-8")
    (cat_dir / "domain.yaml").write_text(
        header(cat, "domain", total_domain) + "\n".join(domain_yaml), encoding="utf-8")
    (cat_dir / "domain.txt").write_text(
        header(cat, "domain", total_domain) + "\n".join(domain_txt), encoding="utf-8")
    (cat_dir / "adblock.txt").write_text(
        header(cat, "adblock", len(adblock_names)) + "\n".join(f"||{d}^" for d in adblock_names),
        encoding="utf-8")
    singbox_config = {"version": 3, "rules": [singbox] if singbox else []}
    (cat_dir / "singbox.json").write_text(
        json.dumps(singbox_config, indent=2, ensure_ascii=False), encoding="utf-8")
    log(f"[{cat}] classical={total_classical}(kw={keyword_n},sfx={suffix_n},exact={exact_n}) "
        f"domain={total_domain} adblock={len(adblock_names)}")


def render_ip_category(cat: str, cidrs) -> None:
    """cidrs: [str]；ipcidr 三件＋ipcidr-classical.txt（统一 no-resolve，D3）。"""
    cat_dir = RULES_DIR / cat
    cat_dir.mkdir(parents=True, exist_ok=True)
    ordered = sorted(cidrs)
    (cat_dir / "ipcidr.yaml").write_text(
        header(cat, "ipcidr", len(ordered)) + "payload:\n"
        + "\n".join(f"  - '{c}'" for c in ordered), encoding="utf-8")
    (cat_dir / "ipcidr.txt").write_text(
        header(cat, "ipcidr", len(ordered)) + "\n".join(ordered), encoding="utf-8")
    (cat_dir / "ipcidr-classical.txt").write_text(
        header(cat, "classical", len(ordered)) + "\n".join(f"IP-CIDR,{c},no-resolve" for c in ordered),
        encoding="utf-8")
    log(f"[{cat}] ipcidr={len(ordered)}")


def main() -> None:
    # 1) 清空 rules/（保留 skip-proxy.lpr，P2-1）
    RULES_DIR.mkdir(exist_ok=True)
    for child in RULES_DIR.iterdir():
        if child.name == "skip-proxy.lpr":
            continue
        if child.is_dir():
            shutil.rmtree(child)
        else:
            child.unlink()

    # 2) 拉上游（domain/ip 双字典——media/safe/google/direct 两族同名，键必须分开）
    domain_upstream = {}
    ip_upstream = {}
    for cat in DOMAIN_CATS:
        body = fetch(f"{UPSTREAM_BASE}/domain/{cat}.list")
        entries = []
        for raw in body.splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            parsed = parse_upstream_domain_line(line)
            if parsed is None:
                warn(f"[{cat}] domain list 出现 IP 行，跳过: {line}")
                continue
            entries.append((parsed[0], parsed[1], False))
        domain_upstream[cat] = entries
        log(f"拉取 {cat}: {len(entries)} 有效行")
    for cat in IP_CATS:
        body = fetch(f"{UPSTREAM_BASE}/ip/{cat}.list")
        cidrs = []
        for raw in body.splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if not is_cidr(line):
                warn(f"[{cat}] ip list 出现非 CIDR 行，跳过: {line}")
                continue
            cidrs.append(normalize_cidr(line))
        ip_upstream[cat] = cidrs
        log(f"拉取 {cat}(ip): {len(cidrs)} 有效行")

    # 3) 读自定义（domains/*.txt），分类 domains 与 cidrs
    custom_domains = {}   # cat -> [(name, mode)]
    custom_cidrs = {}     # 'direct' -> [cidr]
    for cat in CUSTOM_TARGET:
        path = REPO / "domains" / f"{cat}.txt"
        entries, cidrs = [], []
        if path.exists():
            for raw in path.read_text(encoding="utf-8").splitlines():
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                kind, value = parse_custom_line(line)
                if kind == "cidr":
                    cidrs.append(value)
                else:
                    entries.append(value)
        custom_domains[cat] = entries
        custom_cidrs[cat] = cidrs
        log(f"自定义 {cat}: {len(entries)} 域名 + {len(cidrs)} IP")

    # 4) 自定义优先剔除：自定义条目从所有上游品类中移除（动态全量，输出清单）
    custom_index = {}
    for c, entries in custom_domains.items():
        for name, _mode in entries:
            custom_index.setdefault(name, []).append(c)
    removals = []
    for cat in DOMAIN_CATS:
        kept, dropped = [], []
        for name, mode, _c in domain_upstream[cat]:
            if name in custom_index:
                dropped.append((name, custom_index[name]))
                continue
            kept.append((name, mode, False))
        if dropped:
            for name, cats in dropped:
                removals.append(f"  - {name}  (custom {','.join(cats)} ↔ upstream {cat})")
        domain_upstream[cat] = kept

    # 5) 合并：目标品类 = 上游剩余 + 自定义（custom-first）
    merged = {}
    for cat in DOMAIN_CATS:
        entries = list(domain_upstream[cat])
        for c, target in CUSTOM_TARGET.items():
            if target == cat:
                seen = set()
                custom_entries = []
                for n, m in custom_domains[c]:
                    if (n, m) in seen:
                        continue
                    seen.add((n, m))
                    custom_entries.append((n, m, True))
                entries = custom_entries + entries
        merged[cat] = entries

    # 6) 折叠＋渲染
    for cat in DOMAIN_CATS:
        merged[cat] = fold(merged[cat])
        render_domain_category(cat, merged[cat])
    for cat in IP_CATS:
        cidrs = list(ip_upstream[cat])
        if cat == "direct":
            seen = set()
            ordered = []
            for c in custom_cidrs.get("direct", []) + cidrs:
                if c not in seen:
                    seen.add(c)
                    ordered.append(c)
            cidrs = ordered  # custom-first＋去重
        render_ip_category(cat, cidrs)

    # 7) 校验：禁 +. / * 残留（classical/domain.txt），custom-first 断言
    for cat in DOMAIN_CATS:
        txt = (RULES_DIR / cat / "classical.txt").read_text(encoding="utf-8")
        body_lines = [l for l in txt.splitlines() if l and not l.startswith("#")]
        bad = [l for l in body_lines if "+." in l or "*." in l]
        if bad:
            raise SystemExit(f"[{cat}] classical 残留非法行: {bad[:3]}")
        if cat == "ai":
            first_custom = custom_domains["ai"][0][0]
            if not any(l.endswith("," + first_custom) for l in body_lines[:3]):
                raise SystemExit(f"[ai] custom-first 断言失败: 首行区未见 {first_custom}")

    # 8) 汇总
    log("\n==== 剔除清单（自定义优先，动态全量）====")
    log("\n".join(removals) if removals else "  （无）")
    log(f"==== 剔除合计 {len(removals)} 条 ====")
    if WARNINGS:
        log(f"\n==== WARNINGS ({len(WARNINGS)}) ====")
        for w in WARNINGS:
            log(f"  {w}")
    log("\n合并完成：产物见 rules/")


if __name__ == "__main__":
    main()
