#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
域名规则转换器 (converter.py)
=====================================
功能: 从domains目录读取域名列表文件，生成多格式规则文件

输入:
  - domains目录下的txt文件，每个文件名为组名
  - 支持格式: AdBlock (||example.com^), Hosts (0.0.0.0 example.com), 纯域名, 带通配符域名、IP地址、IP地址范围

输出格式:
  1. AdBlock格式 (adblock.txt)
     - AdBlock拦截规则格式，以||开头，^结尾
     - 包含文件头信息
  
  2. Classical格式:
     - classical.yaml - Clash Classical YAML格式
       - 包含文件头(# NAME, # AUTHOR等)
       - 规则格式: DOMAIN-SUFFIX,example.com 或 DOMAIN-KEYWORD,keyword 或 IP-CIDR,192.168.1.0/24
       - 带payload:前缀
     - classical.txt - Clash Classical文本格式
       - 与yaml格式内容相同
       - 包含文件头信息
  
  3. Domain格式:
     - domain.yaml - Domain YAML格式
       - 仅包含域名，不包含IP地址
       - 格式: payload: - '+.example.com'（+. 前缀 = 裸域与子域都匹配，
         mihomo 的 '.example.com' 前缀只匹配子域不含裸域，不可用）
       - 包含文件头信息
     - domain.txt - Domain文本格式
       - 仅包含域名，每行一个，格式: +.example.com
       - 包含文件头信息
  
  4. IPCIDR格式:
     - ipcidr.yaml - IPCIDR YAML格式
       - 仅包含IP地址和CIDR范围
       - 格式: payload: - '192.168.1.0/24'
       - 包含文件头信息
       - 仅在存在IP地址/CIDR范围时生成
     - ipcidr.txt - IPCIDR文本格式
       - 仅包含IP地址和CIDR范围，每行一个
       - 包含文件头信息
       - 仅在存在IP地址/CIDR范围时生成

  5. sing-box格式 (singbox.json)
     - sing-box配置文件，使用version 3
     - 自动省略空的规则列表
     - 规则格式: {"domain_keyword": [...], "domain_suffix": [...], "ip_cidr": [...]} 

输出目录:
  - rules/<组名>/

使用方法:
  python3 converter.py

注意事项:
  - 仅处理domains目录下的.txt文件
  - 自动去重和去除子域名
  - 并行处理提高效率
  - 所有输出文件包含标准注释头: NAME, AUTHOR, TYPE, UPDATED, TOTAL
  - Classical格式额外包含DOMAIN-KEYWORD和DOMAIN-SUFFIX统计
"""

# 基础导入
import re
import time
import datetime
import logging
import sys
import json
import ipaddress
from pathlib import Path
from typing import List, Set, Dict, Optional, Tuple, Iterator
import os

# 设置时区为中国标准时间
os.environ['TZ'] = 'Asia/Shanghai'
time.tzset()

# 并发处理
from concurrent.futures import ThreadPoolExecutor, as_completed
from functools import partial
import multiprocessing as mp

# 配置日志系统
logging.basicConfig(
    level=logging.INFO,                # 日志级别设置为INFO
    format='%(asctime)s - %(levelname)s - %(message)s',  # 日志格式：时间-级别-消息
    handlers=[logging.StreamHandler()]  # 输出到控制台
)
logger = logging.getLogger(__name__)  # 创建日志记录器实例

# 配置参数
WORKERS = mp.cpu_count()  # 使用CPU核心数作为工作线程数
RULEGROUP_WORKERS = 8     # 文件处理的最大并行数


# 本地文件配置
DOMAINS_DIR = Path("domains")

# 预编译正则表达式，避免重复编译提高性能
# IP-CIDR格式正则表达式（支持IPv4和IPv6）
# 匹配格式: 127.0.0.1, 192.168.1.0/24, 2001:db8::, 2001:db8::/32, ::1, fe80::/64, ::ffff:192.0.2.1
IP_CIDR_PATTERN = re.compile(r'^((?:\d+\.){3}\d+(?:/\d+)?|(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}(?:/\d+)?|(?:[0-9a-fA-F]{1,4}:){1,7}:|(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}(?:/\d+)?|(?:[0-9a-fA-F]{1,4}:){1,5}(?::[0-9a-fA-F]{1,4}){1,2}(?:/\d+)?|(?:[0-9a-fA-F]{1,4}:){1,4}(?::[0-9a-fA-F]{1,4}){1,3}(?:/\d+)?|(?:[0-9a-fA-F]{1,4}:){1,3}(?::[0-9a-fA-F]{1,4}){1,4}(?:/\d+)?|(?:[0-9a-fA-F]{1,4}:){1,2}(?::[0-9a-fA-F]{1,4}){1,5}(?:/\d+)?|[0-9a-fA-F]{1,4}:(?:(?::[0-9a-fA-F]{1,4}){1,6})(?:/\d+)?|:(?:(?::[0-9a-fA-F]{1,4}){1,7}|:)(?:/\d+)?|fe80:(?::[0-9a-fA-F]{0,4}){0,4}%[0-9a-zA-Z]{1,}(?:/\d+)?)$')

# 移除黑白名单配置，直接使用domains目录下的所有文件



def sanitize(name: str) -> Optional[str]:
    """
    清理组名，将其转换为安全的文件名格式
    
    参数:
        name: 原始组名
    
    返回:
        清理后的组名，保留字母、数字、中文、下划线、连字符和点号，其他字符替换为下划线
    """
    if not name:
        return None
    # 保留字母、数字、中文和部分符号，替换其他为下划线
    return re.sub(r'[^\w\u4e00-\u9fa5\-_\.]', '_', name).strip('_')

def get_current_time() -> str:
    """
    获取当前时间的中国标准时间（CST）格式
    
    返回:
        格式化的当前时间字符串，格式为：YYYY-MM-DD HH:MM:SS CST
    """
    # 中国标准时间比UTC时间快8小时
    return (datetime.datetime.utcnow() + datetime.timedelta(hours=8)).strftime("%Y-%m-%d %H:%M:%S CST")

def generate_header(name: str, type: str, updated: str, total: int, 
                   domain_keyword_count: int = None, domain_suffix_count: int = None) -> List[str]:
    """
    生成文件头信息
    
    参数:
        name: 规则组名称
        type: 输出格式类型 (adblock, classical, domain, ipcidr)
        updated: 更新时间
        total: 总规则数量
        domain_keyword_count: 域名关键词数量 (仅classical格式需要)
        domain_suffix_count: 域名后缀数量 (仅classical格式需要)
    
    返回:
        文件头行列表
    """
    header = [
        f"# NAME: {name}",
        "# AUTHOR: believems",
        f"# TYPE: {type}",
        f"# UPDATED: {updated}"
    ]
    
    # Classical格式需要额外的统计信息
    if type == "classical" and domain_keyword_count is not None and domain_suffix_count is not None:
        header.extend([
            f"# DOMAIN-KEYWORD: {domain_keyword_count}",
            f"# DOMAIN-SUFFIX: {domain_suffix_count}"
        ])
    
    header.append(f"# TOTAL: {total}")
    return header

def read_local_file(file_path: str) -> List[str]:
    """
    读取本地文件内容并返回非空行列表
    
    参数:
        file_path: 文件路径
    
    返回:
        文件中的非空行列表，已去除行尾换行符
    """
    try:
        with open(file_path, "r", encoding="utf-8") as f:
            return [line.rstrip('\n') for line in f if line.strip()]
    except Exception as e:
        logger.error(f"读取文件失败 {file_path}: {e}")
        return []

def read_all_files(file_paths: List[str]) -> Dict[str, List[str]]:
    """
    并行读取多个本地文件的内容
    
    参数:
        file_paths: 文件路径列表
    
    返回:
        以文件路径为键，文件内容(非空行列表)为值的字典
    """
    if not file_paths:
        return {}
    
    results = {}
    with ThreadPoolExecutor(max_workers=WORKERS) as executor:
        future_to_file = {executor.submit(read_local_file, file_path): file_path for file_path in file_paths}
        for future in as_completed(future_to_file):
            file_path = future_to_file[future]
            try:
                content = future.result()
                results[file_path] = content
                logger.info(f"读取完成: {file_path} ({len(content)}行)")
            except Exception as e:
                logger.error(f"读取异常: {file_path} - {str(e)[:100]}")
    
    return results

def normalize_cidr(text: str) -> Optional[str]:
    """
    规范化 IP 地址 / CIDR 写法，返回标准网络字符串

    支持:
        - 补齐缺失的低位八位组: 10.0.0/8 → 10.0.0.0/8
        - 清理宿主机位: 192.168.1.5/24 → 192.168.1.0/24
        - IPv4 / IPv6 地址与 CIDR（ipaddress 库权威判定）
    """
    candidate = text.strip()
    try:
        return str(ipaddress.ip_network(candidate, strict=False))
    except ValueError:
        pass
    if '/' in candidate:
        addr, _, prefix = candidate.partition('/')
        parts = addr.split('.')
        if 0 < len(parts) < 4 and all(p.isdigit() and p != '' for p in parts):
            candidate = '.'.join(parts + ['0'] * (4 - len(parts))) + '/' + prefix
            try:
                return str(ipaddress.ip_network(candidate, strict=False))
            except ValueError:
                return None
    return None

def extract_domain(line: str) -> Optional[str]:
    """
    从规则行中提取域名或IP地址
    
    参数:
        line: 规则行字符串
    
    返回:
        提取的域名(小写)或IP地址/IP-CIDR字符串，如果无法提取则返回None
        
    支持的规则格式:
        - AdBlock: ||example.com^
        - Hosts: 0.0.0.0 example.com
        - 纯域名: example.com
        - 带通配符的域名: *.example.com
        - IP地址: 127.0.0.1
        - IP-CIDR范围: 127.0.0.0/8
    """
    line = line.strip()
    if not line or line.startswith('#'):
        return None

    # 含斜杠的行一律按 IP/CIDR 处理：规范化为标准网络写法（如 10.0.0/8 → 10.0.0.0/8），
    # 解析失败的行告警后丢弃（原实现静默丢弃，排查困难）
    if '/' in line:
        normalized = normalize_cidr(line)
        if normalized:
            return normalized.lower()
        logger.warning(f"无效的 IP/CIDR 行已跳过: {line}")
        return None

    # 使用预编译的IP-CIDR正则表达式匹配IP地址或CIDR范围
    # 匹配格式: 127.0.0.1, 192.168.1.0/24
    # 支持IPv6格式: 2001:db8::, 2001:0db8:85a3:0000:0000:8a2e:0370:7334, ::1/128
    ip_cidr_match = IP_CIDR_PATTERN.match(line)
    if ip_cidr_match:
        # 再过一次 ipaddress 校验并规范网络地址（清理宿主机位，如 192.168.1.5/24 → 192.168.1.0/24）
        normalized = normalize_cidr(ip_cidr_match.group(1))
        if normalized:
            return normalized.lower()
        logger.warning(f"无效的 IP/CIDR 行已跳过: {line}")
        return None
    
    # 匹配各种规则格式的正则表达式
    patterns = [
        # AdBlock格式: ||example.com^ (双竖线开头，域名，^结尾)
        r'^\|\|([\w\-\.]+)\^',
        # Hosts格式: 0.0.0.0 example.com (IP地址+空格+域名)
        r'^\d+\.\d+\.\d+\.\d+\s+([\w\-\.]+)',
        # 纯域名格式: example.com
        r'^([\w\-\.]+)$',
        # 带通配符的域名: *.example.com
        r'^\*\.([\w\-\.]+)$',
    ]
    
    for pattern in patterns:
        match = re.search(pattern, line)
        if match:
            return match.group(1).lower()
    
    return None



def extract_domains(lines: List[str], extract_func) -> Set[str]:
    """
    使用指定的提取函数从行列表中提取所有域名
    
    参数:
        lines: 规则行列表
        extract_func: 域名提取函数
    
    返回:
        提取的唯一域名集合
    """
    domains = set()
    for line in lines:
        domain = extract_func(line)
        if domain:
            domains.add(domain)
    return domains

def parallel_extract_domains(lines: List[str], extract_func) -> Set[str]:
    """
    并行从行列表中提取域名，提高处理效率
    
    参数:
        lines: 规则行列表
        extract_func: 域名提取函数
    
    返回:
        提取的唯一域名集合
    """
    if not lines:
        return set()
    
    # 计算分块大小，确保每个块至少有1行
    chunk_size = max(1, len(lines) // WORKERS)
    # 将行列表分块，用于并行处理
    chunks = [lines[i:i+chunk_size] for i in range(0, len(lines), chunk_size)]
    
    with mp.Pool(WORKERS) as pool:
        results = pool.map(partial(extract_domains, extract_func=extract_func), chunks)
    
    return set.union(*results)

def get_parent_domains(domain: str) -> List[str]:
    """
    获取域名的所有父域名（不包括顶级域名和完整域名本身）
    
    参数:
        domain: 完整域名字符串
    
    返回:
        父域名列表，例如: example.com -> [example.com] 不返回
        sub.example.com -> [example.com]
    """
    parts = domain.split('.')
    parents = []
    for i in range(1, len(parts) - 1):  # 至少保留二级域名
        parents.append('.'.join(parts[i:]))
    return parents

def remove_subdomains(domains: Set[str]) -> Set[str]:
    """
    移除子域名，仅保留父域名（AdBlock规则语义）
    
    参数:
        domains: 域名集合
    
    返回:
        去重后的域名集合，仅包含父域名
        
    说明:
        如果存在example.com和sub.example.com，仅保留example.com
    """
    if not domains:
        return set()
    
    sorted_domains = sorted(domains, key=lambda x: (x.count('.'), x))  # 父域名先处理
    keep = set()
    
    for domain in sorted_domains:
        if not any(parent in keep for parent in get_parent_domains(domain)):
            keep.add(domain)
    
    logger.info(f"去重: 输入{len(domains)} → 输出{len(keep)}")
    return keep



def save_domains_to_files(domains: Set[str], output_path: Path, group_name: str) -> None:
    """
    将域名保存为多种格式的文件
    
    参数:
        domains: 域名集合，包含域名、IP地址和CIDR范围
        output_path: 输出目录路径
        group_name: 组名（文件名前缀）
    
    输出文件:
        1. adblock.txt - AdBlock格式
        2. classical.yaml - Clash Classical格式YAML
        3. classical.txt - Clash Classical格式文本
        4. domain.yaml - Domain格式YAML
        5. domain.txt - Domain格式文本
        6. ipcidr.yaml - IPCIDR格式YAML (仅当存在IP地址/CIDR时)
        7. ipcidr.txt - IPCIDR格式文本 (仅当存在IP地址/CIDR时)
        8. singbox.json - sing-box配置文件
    
    处理逻辑:
        - 将输入的域名集合按类型分类: IP地址/CIDR范围、完整域名、关键词
        - 生成各种格式的输出文件
        - 所有输出文件包含标准注释头: NAME, AUTHOR, TYPE, UPDATED, TOTAL
        - sing-box配置文件使用version 3，并自动省略空的规则列表
    """
    if not domains:
        logger.error(f"无域名保存: {output_path}")
        return
    
    sorted_domains = sorted(domains)
    group_dir = output_path / group_name
    group_dir.mkdir(parents=True, exist_ok=True)
    
    # 使用当前时间作为更新时间（中国标准时间）
    current_time = get_current_time()
    
    # 按类型分类域名并构建各种格式的规则列表
    domain_keyword_count = 0
    domain_suffix_count = 0
    ip_count = 0
    classical_lines = []
    classical_yaml_lines = []
    domain_lines = []
    domain_yaml_lines = []
    ipcidr_lines = []
    ipcidr_yaml_lines = []

    # 用于sing-box配置的分类（仅保留非空列表）
    singbox_rule = {}

    for d in sorted_domains:
        is_ip_or_cidr = bool(IP_CIDR_PATTERN.match(d))

        if is_ip_or_cidr:
            # IP地址或CIDR范围处理
            classical_lines.append(f"IP-CIDR,{d}")
            classical_yaml_lines.append(f"  - IP-CIDR,{d}")
            ip_count += 1
            ipcidr_lines.append(d)
            ipcidr_yaml_lines.append(f"  - '{d}'")
            
            # 动态添加到sing-box配置
            if "ip_cidr" not in singbox_rule:
                singbox_rule["ip_cidr"] = []
            singbox_rule["ip_cidr"].append(d)
        elif '.' in d:
            # 包含点号的是完整域名，使用DOMAIN-SUFFIX
            classical_lines.append(f"DOMAIN-SUFFIX,{d}")
            classical_yaml_lines.append(f"  - DOMAIN-SUFFIX,{d}")
            # mihomo domain 规则集语义：'.d' 仅匹配子域不含裸域（源码 Foreach 注释明示），
            # '+.d' 才同时插入裸域与子域（等价 DOMAIN-SUFFIX）——裸域漏匹配是历史缺陷，修复为此
            domain_lines.append(f"+.{d}")
            domain_yaml_lines.append(f"  - '+.{d}'")
            domain_suffix_count += 1
            
            # 动态添加到sing-box配置
            if "domain_suffix" not in singbox_rule:
                singbox_rule["domain_suffix"] = []
            singbox_rule["domain_suffix"].append(d)
        else:
            # 不包含点号的是关键词，使用DOMAIN-KEYWORD
            classical_lines.append(f"DOMAIN-KEYWORD,{d}")
            classical_yaml_lines.append(f"  - DOMAIN-KEYWORD,{d}")
            # domain 规则集表达不了关键词语义：裸词只会精确匹配同名裸主机名（等于无效条目），
            # 关键词语义只在 classical / adblock / sing-box 产物里生效
            logger.warning(f"关键词条目 '{d}' 在 domain 规则集中无效（仅精确匹配裸主机名），classical 格式才生效")
            domain_lines.append(d)
            domain_yaml_lines.append(f"  - '{d}'")
            domain_keyword_count += 1
            
            # 动态添加到sing-box配置
            if "domain_keyword" not in singbox_rule:
                singbox_rule["domain_keyword"] = []
            singbox_rule["domain_keyword"].append(d)
    
    # classical 含 IP 条目，domain 不含（IP 只进 ipcidr 产物）；两者头部分别计数，避免 TOTAL 虚高
    classical_total = domain_keyword_count + domain_suffix_count + ip_count
    domain_total = domain_keyword_count + domain_suffix_count
    
    # 保存AdBlock格式
    adblock_content = '\n'.join(generate_header(group_name, "adblock", current_time, len(sorted_domains))) + '\n'
    adblock_content += '\n'.join(f"||{d}^" for d in sorted_domains)
    (group_dir / "adblock.txt").write_text(adblock_content, encoding="utf-8")
    logger.info(f"保存AdBlock: {group_dir / 'adblock.txt'} ({len(sorted_domains)}域名)")
    
    # 保存Classical格式
    classical_header = '\n'.join(generate_header(group_name, "classical", current_time, classical_total,
                                                domain_keyword_count, domain_suffix_count)) + '\n'
    
    # Classical YAML
    classical_yaml_content = classical_header + "payload:\n" + '\n'.join(classical_yaml_lines)
    (group_dir / "classical.yaml").write_text(classical_yaml_content, encoding="utf-8")
    logger.info(f"保存Classical YAML: {group_dir / 'classical.yaml'} ({len(sorted_domains)}域名)")
    
    # Classical TXT
    classical_txt_content = classical_header + '\n'.join(classical_lines)
    (group_dir / "classical.txt").write_text(classical_txt_content, encoding="utf-8")
    logger.info(f"保存Classical TXT: {group_dir / 'classical.txt'} ({len(sorted_domains)}域名)")
    
    # 保存Domain格式
    domain_header = '\n'.join(generate_header(group_name, "domain", current_time, domain_total)) + '\n'
    
    # Domain YAML
    domain_yaml_content = domain_header + "payload:\n" + '\n'.join(domain_yaml_lines)
    (group_dir / "domain.yaml").write_text(domain_yaml_content, encoding="utf-8")
    logger.info(f"保存Domain YAML: {group_dir / 'domain.yaml'} ({len(sorted_domains)}域名)")
    
    # Domain TXT
    domain_txt_content = domain_header + '\n'.join(domain_lines)
    (group_dir / "domain.txt").write_text(domain_txt_content, encoding="utf-8")
    logger.info(f"保存Domain TXT: {group_dir / 'domain.txt'} ({len(sorted_domains)}域名)")
    
    # 保存IPCIDR格式文件（仅当存在IP地址/CIDR范围时）
    if ipcidr_lines:
        ipcidr_header = '\n'.join(generate_header(group_name, "ipcidr", current_time, len(ipcidr_lines))) + '\n'
        
        # IPCIDR YAML
        ipcidr_yaml_content = ipcidr_header + "payload:\n" + '\n'.join(ipcidr_yaml_lines)
        (group_dir / "ipcidr.yaml").write_text(ipcidr_yaml_content, encoding="utf-8")
        logger.info(f"保存IPCIDR YAML: {group_dir / 'ipcidr.yaml'} ({len(ipcidr_lines)}条目)")
        
        # IPCIDR TXT
        ipcidr_txt_content = ipcidr_header + '\n'.join(ipcidr_lines)
        (group_dir / "ipcidr.txt").write_text(ipcidr_txt_content, encoding="utf-8")
        logger.info(f"保存IPCIDR TXT: {group_dir / 'ipcidr.txt'} ({len(ipcidr_lines)}条目)")
    
    # 保存sing-box配置文件
    if singbox_rule:
        singbox_config = {
            "version": 3,
            "rules": [singbox_rule]
        }
        singbox_content = json.dumps(singbox_config, indent=2, ensure_ascii=False)
        (group_dir / "singbox.json").write_text(singbox_content, encoding="utf-8")
        logger.info(f"保存sing-box配置: {group_dir / 'singbox.json'}")
    else:
        # 如果没有规则，仍创建空的sing-box配置
        singbox_config = {
            "version": 3,
            "rules": []
        }
        singbox_content = json.dumps(singbox_config, indent=2, ensure_ascii=False)
        (group_dir / "singbox.json").write_text(singbox_content, encoding="utf-8")
        logger.info(f"保存空的sing-box配置: {group_dir / 'singbox.json'}")

def process_domain_rules(lines: List[str]) -> Set[str]:
    """
    处理域名规则，并行提取域名
    
    参数:
        lines: 规则行列表
    
    返回:
        提取的域名集合
    """
    return parallel_extract_domains(lines, extract_domain)

def process_rule_group(name: str, files: List[str], read_files: Dict[str, List[str]], output_dir: Path) -> None:
    """
    处理单个规则组（文件）
    
    参数:
        name: 规则组名称
        files: 文件路径列表
        read_files: 已读取的文件内容字典
        output_dir: 输出目录路径
    """
    sanitized = sanitize(name)
    if not sanitized or not files:
        logger.error(f"无效文件: {name}")
        return
    
    logger.info(f"处理文件: {name}")
    
    # 收集所有行
    lines = set()
    for file_path in files:
        lines.update(read_files.get(file_path, []))
    
    if not lines:
        logger.info(f"文件{name}无内容，跳过")
        return
    
    # 提取并处理域名
    domains = process_domain_rules(list(lines))  # 提取域名
    deduped_domains = remove_subdomains(domains)    # 去重（移除子域名）
    
    # 保存结果
    save_domains_to_files(deduped_domains, output_dir, sanitized)

def main():
    """
    程序主函数，协调整个处理流程
    
    流程:
        1. 创建输出目录
        2. 检查domains目录是否存在
        3. 获取domains目录下的所有txt文件
        4. 并行读取所有文件内容
        5. 并行处理每个文件，生成各种格式的规则文件
    """
    start_time = time.time()
    
    # 创建输出目录
    output_dir = Path("rules")
    output_dir.mkdir(parents=True, exist_ok=True)
    logger.info(f"输出目录: {output_dir.absolute()}")
    
    # 检查domains目录是否存在
    if not DOMAINS_DIR.exists():
        logger.error(f"domains目录不存在: {DOMAINS_DIR.absolute()}")
        return
    
    # 获取domains目录下的所有txt文件
    txt_files = list(DOMAINS_DIR.glob("*.txt"))
    if not txt_files:
        logger.error("domains目录下没有txt文件")
        return
    
    # 并行读取所有文件
    file_paths = [str(file) for file in txt_files]
    read_files = read_all_files(file_paths)
    
    # 并行处理每个文件
    with ThreadPoolExecutor(max_workers=RULEGROUP_WORKERS) as executor:
        futures = []
        for file in txt_files:
            # 使用文件名（不带后缀）作为组名
            group_name = file.stem
            file_path = str(file)
            futures.append(executor.submit(
                process_rule_group, group_name, [file_path], read_files, output_dir
            ))
        
        for future in as_completed(futures):
            try:
                future.result()
            except Exception as e:
                logger.error(f"文件处理异常: {str(e)[:100]}")
    
    logger.info(f"所有处理完成，总耗时{time.time() - start_time:.2f}s")

if __name__ == "__main__":
    if mp.get_start_method(allow_none=True) != 'spawn' and sys.platform.startswith('win32'):
        mp.set_start_method('spawn')
    try:
        main()
    except KeyboardInterrupt:
        logger.error("用户中断")
        sys.exit(1)
    except Exception as e:
        logger.error(f"程序终止: {str(e)[:100]}")
        sys.exit(1)