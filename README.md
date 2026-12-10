# ai-code-audit

[![CI](https://github.com/HDUwalt/ai-code-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/HDUwalt/ai-code-audit/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.8%2B-blue.svg)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

把 SAST 的原始输出，降噪成**能人工复核的候选清单**。

`sast-result → 分级 → 可复核报告`

---

## 为什么做这个

Semgrep 在一个三万行的 Java 项目里能给你 300 条命中。其中大部分是误报，但**你没法直接丢掉**——因为真洞就混在里面。

真正的成本不在扫描，在**判断**：每一条都要回溯源码，看这个 sink 前面有没有 `intval` / `preg_match` / 白名单 / 权限注解。一天最多看几十条。

这个工具把那一步机械化：

- 自动回溯 sink 前方的上下文
- 检测中间有没有过滤器
- 按「可疑程度」分成四档
- 输出一份能直接开工的清单

它**不判断漏洞是否存在**。它只负责把明显误报的挪走，把你该看的排到前面。

---

## 判据

工具的全部逻辑基于三条经验规则，来自实际审计中反复踩的坑：

**判据一：读每一个中间过滤器**

`sink` 有 taint 不代表能利用。中间只要有一层类型转换、转义、白名单或权限注解，这条链路就是断的。工具在 sink 前 15 行内搜索这些过滤特征。

**判据二：区分「过滤在前」和「拼接在后」**

同样是命中，`where id=${id}` 和 `where id=${Integer.parseInt(id)}` 是两回事。值在拼进 SQL 之前有没有被处理过，决定它是洞还是噪声。

**判据三：分析不了就说分析不了**

压缩过的 JS、单行文件、路径对不上的文件——这些必须显式标注为「无法分析」，不能默认当作「没问题」。**误报会消耗信任，漏报会留下风险，两者都要标出来。**

---

## 安装

只依赖 Python 3.8+，无第三方库。

```bash
git clone https://github.com/HDUwalt/ai-code-audit.git
cd ai-code-audit
python audit.py --help
```

## 用法

先用 Semgrep 扫一份代码：

```bash
semgrep --config p/java --json -o scan.json /path/to/project
```

再降噪：

```bash
python audit.py scan.json --root /path/to/project
```

输出 `report.md`：

```
共 34 条命中，优先复核 0 条 → report.md
```

### 参数

| 参数 | 说明 |
|---|---|
| `scan` | `semgrep --json` 的输出文件（必填） |
| `--root` | 源码根目录。扫描结果里是相对路径或换过机器时，用这个重定位 |
| `-o` | 报告输出路径，默认 `report.md` |
| `--json` | 额外导出一份结构化结果，方便接后续流程 |
| `--context` | 回溯行数，默认 15 |

### 输出示例

```markdown
- 命中总数：34
- 优先复核：0 ｜ 待判断：30 ｜ 大概率误报：1 ｜ 无法分析：3
- ⚠️ 源码不可读：7 条（路径对不上，这些条目无法判断，不等于安全）
```

## 分级含义

| 档位 | 含义 | 该怎么处理 |
|---|---|---|
| **① 优先复核** | 未发现过滤器，或 sink 行是字符串直接拼接 | 立刻看，最可能是真洞 |
| **② 待判断** | 上下文不足（过滤器在 15 行之外，或逻辑复杂） | 按类别批量看 |
| **③ 大概率误报** | sink 前有类型转换/转义/白名单/权限注解 | 扫一眼确认就跳过 |
| **④ 无法分析** | 压缩文件、单行文件 | 工具帮不了，得手工看 |

---

## 局限声明

**这个工具解决不了以下问题，别指望它：**

1. **跨文件污点追踪**：只看 sink 前方 15 行的文本，不做数据流分析。source 在另一个文件里的情况，它看不到。
2. **过滤器正确性**：看到 `preg_match` 就降权，但**正则写得对不对它不判断**。一个错误的黑名单同样会被当成「已过滤」。
3. **业务逻辑漏洞**：越权、IDOR、竞态、支付逻辑——这些没有 sink 特征，SAST 抓不到，这工具也抓不到。
4. **压缩代码**：直接标注「无法分析」，不做猜测。
5. **它不是漏洞证明**：输出的每一条都可能是误报，也可能是真洞。**必须人工读源码。**

> 用它省的是翻误报的时间，不是代替人判断。

---

## Roadmap

- [x] v0.1 — Semgrep JSON 解析、四档分级、Markdown 报告
- [ ] v0.2 — 支持 SARIF 格式（CodeQL 输出）
- [ ] v0.3 — 跨文件简单污点（source 定义 + 调用链追踪）
- [ ] v0.4 — 过滤器有效性检查（正则/白名单内容是否正确）
- [ ] v0.5 — Web UI，支持多项目对比

## 相关

- [Semgrep](https://semgrep.dev/) — 规则扫描引擎
- [OWASP SAST 误报处理](https://owasp.org/www-community/Source_Code_Analysis_Tools)

## License

MIT
