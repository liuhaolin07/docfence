# DocFence 中文文档

**[🚀 在线体验静态 Demo（无需安装）](https://liuhaolin07.github.io/docfence/demo/)** · [Showcase](SHOWCASE.md)

DocFence 是一款零大模型依赖、纯本地确定性的隐形提示注入 X 光检测与清洗工具，面向 RAG 知识库、AI Agent、浏览器自动化、简历与论文审稿流水线。它比较「人眼所见」与「AI 解析器所读」之间的差异，揪出白底白字、遮挡层、极小字号、页外文本、隐藏 DOM、文档元数据与 Unicode 隐写等载荷，并输出清洗后的安全文本。

## 快速开始

```bash
# 零安装试用
uvx docfence demo --out-dir demo_out

# 或安装到项目中
pip install docfence

# 扫描单个文件，生成 X-Ray 对比图、HTML 报告与清洗文本
docfence scan resume.pdf --xray xray.png --html report.html --clean safe.txt --fail-on high

# 扫描整个目录，配合策略与基线抑制
docfence scan-dir ./docs --policy .docfence.toml --write-baseline .docfence-baseline.json

# 导出 SARIF 2.1.0 供 CI / GitHub Code Scanning 使用
docfence scan paper.pdf --sarif results.sarif --fail-on high
```

## 支持的格式

PDF、HTML/DOM、DOCX、Excel (.xlsx)、PowerPoint (.pptx)、Markdown、SVG 与图片元数据（PNG/JPEG/WebP）、Email (.eml)、日历 (.ics)、压缩包（.zip/.tar 系列，安全递归扫描），以及跨格式的 Unicode Tag 隐写、GlassWorm 变体选择器、Bidi 覆盖、同形字/全角混淆和 Base64/Hex/URL 编码/ROT13 混淆指令检测。中文、日文、韩文提示注入启发式规则与英文规则一同参与指令似然度评分。

## X-Ray 对比图

`docfence scan <文件> --xray xray.png` 会渲染「人眼所见 vs DocFence X-Ray」的并排 PNG，用红框标出隐藏文本，并附清洗后的安全文本。PDF 侧还提供渲染差分可见性证明：仅移除目标文本、保留底图与矢量遮挡后对比像素差，从而放行深色底上的正常白字与正常扫描件 OCR 透明层。

## MCP 与 CI 接入

- MCP：`uvx docfence mcp --allow-root /path/to/docs` 以零依赖 stdio MCP Server 形式接入 Claude Desktop / Cursor / Windsurf。
- GitHub Actions 与 pre-commit：见根目录 README 与 `docs/ci-and-editor-guide.md`。
- 防御性自测：`docfence canary` 仅用于对自有流水线做授权测试，详见 README 的伦理说明。

## 参与贡献

DocFence 按插件槽位拆分（`src/docfence/parsers/`、`src/docfence/detectors/`、`corpus/`），新增格式解析器、检测规则或防误报语料通常只需一个小 PR。提交前请阅读根目录 `CONTRIBUTING.md`，并运行：

```bash
uv run pytest
uv run ruff check src tests
```

## 许可证

MIT，见根目录 `LICENSE`。
