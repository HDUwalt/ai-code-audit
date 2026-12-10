#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ai-code-audit v0.1 — SAST 结果降噪器

SAST 工具的原始输出没法直接看：Semgrep 在一份 3 万行的 Java 项目里
能给你 300 条命中，其中 90% 是误报。人工一条条翻，一天就没了。

这个工具做的事只有一件：
    把 Semgrep/CodeQL 的原始命中，按「中间有没有过滤器」分成三档，
    让你先看最可能是真的那几条。

用法：
    python audit.py scan.json
    python audit.py scan.json -o report.md --context 20
    python audit.py scan.json --json candidates.json

输出：
    report.md          人看的 Markdown 报告
    candidates.json    机器读的结构化结果

判据来源：见 README 的「三条硬判据」
"""

import argparse
import json
import os
import re
import sys

# ---------------------------------------------------------------- 分类规则

# 从 semgrep rule id 里识别漏洞类别。
# 只做粗分类，目的是让人按类别批量复核，不是精确识别。
CATEGORY_RULES = [
    ("sqli",        ["sql", "sqli", "sql-injection", "tainted-sql"]),
    ("ssrf",        ["ssrf", "server-side-request"]),
    ("path-traversal", ["path-traversal", "directory-traversal", "zip-slip", "partial-path"]),
    ("deserialization", ["deserialize", "objectinputstream", "pickle", "unserialize"]),
    ("command-injection", ["command-injection", "shell", "os-command", "exec"]),
    ("xss",         ["xss", "cross-site-scripting", "innerhtml"]),
    ("xxe",         ["xxe", "xml-external"]),
    ("upload",      ["upload", "file-write", "arbitrary-file"]),
    ("crypto",      ["md5", "sha1", "weak-ssl", "weak-crypto", "insecure-hash"]),
    ("info-leak",   ["plaintext-http", "hardcoded", "information-leak", "debug"]),
]

# 过滤器关键词：出现在 sink 前面的这几行里，说明可能已经被挡住
FILTER_PATTERNS = [
    r"intval\s*\(",
    r"\(int\)",
    r"Integer\.parseInt",
    r"Long\.parseLong",
    r"parseInt\s*\(",
    r"addslashes",
    r"mysqli_real_escape_string",
    r"preg_match",
    r"preg_replace",
    r"htmlspecialchars",
    r"filter_var",
    r"ESAPI",
    r"StringEscapeUtils",
    r"\.matches\s*\(",
    r"Pattern\.compile",
    r"in_array",
    r"contains\s*\(",
    r"whitelist",
    r"allowlist",
    r"isNumeric",
    r"NumberUtils\.is",
    r"@PreAuthorize",
    r"@RequiresPermissions",
    r"checkPermission",
]

FILTER_RE = re.compile("|".join(FILTER_PATTERNS), re.IGNORECASE)

# 直接拼接的特征：sink 那一行里出现这些，说明八成没过滤
DIRECT_RE = re.compile(
    r'(\+\s*\w+\s*\+)|(\$\{)|(%s\s*%\s*\w+)|(\+\s*request\.getParameter)|(\+\s*req\.getParameter)',
    re.IGNORECASE,
)


def classify(check_id):
    """按 rule id 归类，归不到就返回 other。"""
    low = check_id.lower()
    for name, keys in CATEGORY_RULES:
        for k in keys:
            if k in low:
                return name
    return "other"


_BASENAME_INDEX = None


def build_basename_index(root):
    """扫描 root 下所有文件名，建立 basename -> 路径 的索引（只在兜底时用一次）。"""
    global _BASENAME_INDEX
    idx = {}
    for dirpath, _dirnames, filenames in os.walk(root):
        for fn in filenames:
            idx.setdefault(fn.lower(), os.path.join(dirpath, fn))
    _BASENAME_INDEX = idx
    return idx


def resolve_path(path, root):
    """
    semgrep 输出的路径可能是相对的、或换了机器的绝对路径。
    依次尝试：原样 → root 拼接 → 按文件名在 root 下查找。
    找不到返回 None（调用方要显式标注「源码不可读」，不能当成「没问题」）。
    """
    if os.path.isfile(path):
        return path
    if root:
        cand = os.path.join(root, path)
        if os.path.isfile(cand):
            return cand
        idx = _BASENAME_INDEX if _BASENAME_INDEX is not None else build_basename_index(root)
        base = os.path.basename(path.replace("\\", "/")).lower()
        if base in idx:
            return idx[base]
    return None


def load_context(path, line_no, span=15, root=None):
    """
    读命中位置的上下文。
    返回 (before_lines, hit_line, after_lines)；源码不可读时 hit 为空串。
    """
    real = resolve_path(path, root)
    if not real:
        return [], "", []
    try:
        with open(real, "r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
    except OSError:
        return [], "", []

    idx = max(0, line_no - 1)
    before = lines[max(0, idx - span):idx]
    hit = lines[idx].rstrip("\n") if idx < len(lines) else ""
    after = lines[idx + 1:idx + 1 + 5]
    return before, hit, after


def score_hit(before, hit):
    """
    给一条命中打分：
        2 = 可疑（没找到过滤器，或 sink 行是直接拼接）
        1 = 未知（上下文读不到）
        0 = 大概率误报（前面有过滤器）
       -1 = 无法分析（压缩/单行文件，行差分不成立）
    """
    if not hit:
        return 1, []

    # 压缩文件：整个文件挤在一行，前面 15 行是别的文件内容，差分没有意义。
    # 这种情况必须显式标注，否则会制造假信号。
    if len(hit) > 500:
        return -1, []

    filters = []
    for ln in before:
        for m in FILTER_RE.finditer(ln):
            filters.append(m.group(0))

    direct = bool(DIRECT_RE.search(hit))

    if direct:
        return 2, sorted(set(filters))
    if filters:
        return 0, sorted(set(filters))
    return 1, []


def build_report(results, span, root=None):
    """把 semgrep results 转成结构化候选列表。"""
    out = []
    for r in results:
        check_id = r.get("check_id", "")
        path = r.get("path", "")
        line_no = (r.get("start") or {}).get("line", 0)
        extra = r.get("extra") or {}
        message = (extra.get("message") or "").strip()
        severity = extra.get("severity", "")

        before, hit, _ = load_context(path, line_no, span, root)
        score, filters = score_hit(before, hit)

        out.append({
            "category": classify(check_id),
            "score": score,
            "check_id": check_id,
            "path": path,
            "line": line_no,
            "severity": severity,
            "message": message,
            "code": hit.strip(),
            "filters_seen": filters,
            "source_readable": bool(hit),
        })

    out.sort(key=lambda x: (-x["score"], x["category"], x["path"]))
    return out


TIER_NAME = {
    2: "① 优先复核（未发现过滤器 / 直接拼接）",
    1: "② 待判断（上下文不足）",
    0: "③ 大概率误报（前面有过滤器）",
    -1: "④ 无法分析（压缩/单行文件）",
}


def render_markdown(cands, source_file):
    lines = []
    total = len(cands)
    counts = {2: 0, 1: 0, 0: 0, -1: 0}
    for c in cands:
        counts[c["score"]] = counts.get(c["score"], 0) + 1

    lines.append("# SAST 候选清单")
    lines.append("")
    unread = sum(1 for c in cands if not c["source_readable"])
    lines.append(f"- 原始扫描文件：`{os.path.basename(source_file)}`")
    lines.append(f"- 命中总数：**{total}**")
    lines.append(f"- 优先复核：**{counts[2]}** ｜ 待判断：**{counts[1]}** ｜ 大概率误报：**{counts[0]}** ｜ 无法分析：**{counts[-1]}**")
    if unread:
        lines.append(f"- ⚠️ 源码不可读：**{unread}** 条（路径对不上，这些条目无法判断，不等于安全）")
    lines.append("")
    lines.append("> 判据：sink 前 15 行内是否出现类型转换 / 转义 / 白名单 / 权限注解。")
    lines.append("> 出现 → 降为「大概率误报」；sink 行本身是字符串拼接 → 升为「优先复核」。")
    lines.append("> **本清单是候选，不是结论。每一条都必须人工读源码确认。**")
    lines.append("")

    for tier in (2, 1, 0, -1):
        group = [c for c in cands if c["score"] == tier]
        if not group:
            continue
        lines.append(f"## {TIER_NAME[tier]}")
        lines.append("")
        lines.append("| # | 类别 | 位置 | 代码片段 | 已见过滤器 |")
        lines.append("|---|---|---|---|---|")
        for i, c in enumerate(group, 1):
            loc = f"`{os.path.basename(c['path'])}:{c['line']}`"
            code = c["code"][:90].replace("|", "\\|")
            filt = ", ".join(c["filters_seen"][:3]) or "—"
            lines.append(f"| {i} | {c['category']} | {loc} | `{code}` | {filt} |")
        lines.append("")

    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(description="SAST 结果降噪器 v0.1")
    ap.add_argument("scan", help="semgrep --json 输出的文件")
    ap.add_argument("-o", "--output", default="report.md", help="Markdown 报告路径")
    ap.add_argument("--json", dest="json_out", default="", help="额外导出结构化 JSON")
    ap.add_argument("--context", type=int, default=15, help="回溯行数，默认 15")
    ap.add_argument("--root", default="", help="源码根目录，用于重定位扫描结果里的相对路径")
    args = ap.parse_args()

    if not os.path.isfile(args.scan):
        print(f"文件不存在：{args.scan}", file=sys.stderr)
        return 1

    with open(args.scan, "r", encoding="utf-8", errors="replace") as f:
        data = json.load(f)

    results = data.get("results") or []
    if not results:
        print("扫描结果里没有 results，检查一下是不是 semgrep --json 的输出。", file=sys.stderr)
        return 1

    cands = build_report(results, args.context, args.root or None)

    md = render_markdown(cands, args.scan)
    with open(args.output, "w", encoding="utf-8") as f:
        f.write(md)

    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as f:
            json.dump(cands, f, ensure_ascii=False, indent=2)

    p = sum(1 for c in cands if c["score"] == 2)
    print(f"共 {len(cands)} 条命中，优先复核 {p} 条 → {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
