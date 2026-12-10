#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
CI 冒烟测试：确认 audit.py 对示例数据的输出结构符合预期。

不测"漏洞判断对不对"——那需要人工。
只测"程序有没有按约定产出结构"，防止重构时把输出格式改坏。
"""

import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SAMPLE = os.path.join(ROOT, "examples", "sample-scan.json")

VALID_SCORES = (-1, 0, 1, 2)
REQUIRED_KEYS = ("category", "score", "check_id", "path", "line", "source_readable")


def run_audit(out_md, out_json):
    cmd = [
        sys.executable,
        os.path.join(ROOT, "audit.py"),
        SAMPLE,
        "-o", out_md,
        "--json", out_json,
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        print("audit.py 执行失败：", file=sys.stderr)
        print(proc.stdout, file=sys.stderr)
        print(proc.stderr, file=sys.stderr)
        return False
    print(proc.stdout.strip())
    return True


def main():
    out_md = os.path.join(HERE, "_report.md")
    out_json = os.path.join(HERE, "_candidates.json")

    if not run_audit(out_md, out_json):
        return 1

    for path in (out_md, out_json):
        if not os.path.isfile(path) or os.path.getsize(path) == 0:
            print(f"输出文件缺失或为空：{path}", file=sys.stderr)
            return 1

    with open(out_json, encoding="utf-8") as f:
        data = json.load(f)

    assert isinstance(data, list), "candidates.json 应该是数组"
    assert len(data) > 0, "示例数据应该至少产出一条候选"

    for item in data:
        for key in REQUIRED_KEYS:
            assert key in item, f"缺少字段：{key}"
        assert item["score"] in VALID_SCORES, f"score 取值非法：{item['score']}"

    tiers = sorted({i["score"] for i in data})
    print(f"分级档位：{tiers}")
    print(f"OK：{len(data)} 条候选")

    # 清理
    for path in (out_md, out_json):
        try:
            os.remove(path)
        except OSError:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
