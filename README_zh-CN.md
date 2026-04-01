# CTI MCP Server

[中文](README_zh-CN.md) ｜ [En](README.md)

CTI MCP Server 是一个为威胁情报 Agent 封装与暴露多种工具的轻量级 MCP（Message/Tool Call Protocol）服务框架，方便自动化研判、证据查询与集中化集成。

**主要特点**

- 轻量：使用 `fastmcp` 封装工具为可远程调用的 MCP 方法。
- 面向威胁情报：内置常用 IoC 查询、事件回溯与基础 IP 丰富化。
- 可与 OpenAI 等大模型结合，允许模型在研判时调用 MCP 工具获取证据。
- 易于本地调试与部署，提供 CLI（Typer）支持。

**快速开始**

先准备好 Python（项目要求 Python >= 3.14）并创建虚拟环境：

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e .
```

启动 MCP SSE 服务（默认 127.0.0.1:8000，路径 /mcp）：

```bash
uv run cti-mcp-server start
# 或
python -m cti_mcp_server.server start
```

自定义 host/port/path 示例：

```bash
cti-mcp-server start --host 0.0.0.0 --port 8000 --path /mcp
```

开启认证（公网暴露时强烈建议）：

```bash
export CTI_MCP_AUTH_TOKEN="请替换为高强度随机令牌"
cti-mcp-server start --host 0.0.0.0 --port 8000 --path /mcp
```

也可以直接通过参数传入：

```bash
cti-mcp-server start --auth-token "请替换为高强度随机令牌"
```

开启认证后，客户端必须携带请求头：

```text
Authorization: Bearer <your-token>
```

本地验证 Agent 示例（连接本地 MCP 服务）：

```bash
cti-agent 8.8.8.8
```

使用自定义模型地址 / Key / 模型名（OpenAI 兼容接口）：

```bash
cti-agent 8.8.8.8 \
	--mcp-url http://127.0.0.1:8000/mcp \
	--llm-base-url http://127.0.0.1:11434/v1 \
	--llm-api-key ollama \
	--model qwen3:latest
```

`cti-agent` 命令参数：

- 位置参数：`ioc`（必填），例如 IP 或域名。
- `--mcp-url`：MCP 服务地址（默认 `http://127.0.0.1:8000/mcp`）。
- `--llm-base-url`：OpenAI 兼容模型 API 地址。
- `--llm-api-key`：模型接口的 API Key。
- `--model`：模型名称（例如 `qwen3:latest`）。

**内置 MCP 工具（示例）**

- `ioc_type(ioc: str) -> str`：检测 IoC 类型（IP / domain）。
- `local_summary(ioc: str) -> dict`：从本地情报库返回结构化摘要（verdict、tags、first_seen 等）。
- `local_events(ioc: str, limit: int=20) -> dict`：返回最近观测事件（用于证据列表）。
- `ip_basic(ip: str) -> dict`：离线的 IP 基础丰富化（私有/公网判定、地理/ASN 占位信息）。

**开发与测试**

- 运行测试：`pytest`
- 代码格式检查：`ruff .`
- 依赖管理与打包基于 `pyproject.toml`。

**贡献**

欢迎提交 issue 与 PR。请在 PR 中描述问题与修改目的，保持提交、测试覆盖与简单的说明。

**许可证**

请查看仓库中的 `LICENSE` 文件（若无则另行协商）。

---
感谢使用 CTI MCP Server，若需帮助可在仓库中提 issue。
