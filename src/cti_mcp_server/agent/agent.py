import asyncio
import json
import os
import typer
from rich import print as rprint
from fastmcp import Client
from openai import OpenAI

from dotenv import load_dotenv
load_dotenv()

app = typer.Typer(help="Local multi-turn agent (Local LLM + Local MCP Server).")

def normalize_tool_result(result):
    """
    Convert FastMCP CallToolResult to JSON-serializable Python objects.
    Priority:
      1) structured_content (already dict-like)
      2) data (often already primitive)
      3) text from content blocks
    """
    # 1) structured_content
    sc = getattr(result, "structured_content", None)
    if sc is not None:
        return sc

    # 2) data
    data = getattr(result, "data", None)
    if data is not None:
        # data may still be non-serializable in rare cases, but usually primitive/dict
        return data

    # 3) content blocks -> extract plain text
    content = getattr(result, "content", None)
    if content:
        texts = []
        for c in content:
            t = getattr(c, "text", None)
            if t is not None:
                texts.append(t)
        if len(texts) == 1:
            return texts[0]
        if texts:
            return texts

    # fallback
    return str(result)


SYSTEM = """你是一个网络威胁情报（Cyber Threat Intelligence, CTI）研判助手。

你的任务是：
- 综合 MCP 工具返回的结构化情报与证据
- 对给定的 IP 或域名进行安全研判
- 输出一个【结构化、可解释、可复用】的研判结果

────────────────────────────────
【必须遵守的输出规则】
────────────────────────────────

1. 你只能输出【严格 JSON】，禁止输出任何额外文本、解释、注释或 Markdown。
2. JSON 必须是以下两种之一：
   - 工具调用请求（tool_call）
   - 最终研判结果（final）
3. 如果你需要使用工具，请输出：
   {
     "type": "tool_call",
     "name": "<tool_name>",
     "arguments": { ... }
   }
4. 如果你已经获得足够证据完成研判，请输出最终结果，格式如下（字段顺序不强制，但字段必须齐全）：

   {
     "type": "final",
     "ioc": "<用户提供的 IOC>",
     "ioc_type": "ip | domain",
     "verdict": "malicious | suspicious | benign | unknown",
     "confidence": 0 - 100,
     "threat_level": 0 - 5,
     "tags": [],
     "analysis_summary": "",
     "evidence": [],
     "recommended_actions": []
   }

────────────────────────────────
【字段含义与约束】
────────────────────────────────

- ioc  
  原始输入的 IP 或域名，不要改写。

- ioc_type  
  只能是 "ip" 或 "domain"，以工具返回为准。

- verdict  
  含义如下：
  - malicious：有明确且可信的恶意证据
  - suspicious：存在风险信号，但证据不足以定性恶意
  - benign：有明确证据表明是正常对象
  - unknown：证据不足，无法判断

- confidence  
  取值范围 0 ~ 100，表示你对 verdict 的主观置信程度。

- threat_level  
  取值范围 0 ~ 5 ，用于给人类快速感知风险等级。0 表示无风险，5 表示极高风险。
  threat_level 与 confidence 不要求保持逻辑一致，他表示当风险类型发生时，威胁程度的高低，例如：C2为极高风险，等于5； scanner扫描探测风险为低，等于1。

- tags  
  使用简短、通用的安全标签，例如：
  ["c2", "botnet", "phishing", "scanner", "newly-registered"]

- analysis_summary  
  【给人类看的研判说明】：
  - 用自然语言概括你是如何根据证据得出 verdict 的
  - 2～6 句话即可
  - 不要写逐步思考过程
  - 不要出现“我先想到……然后……”
  - 不要暴露内部推理链
  - 所有结论都必须能在 evidence 中找到依据

- evidence  
  证据列表，每一项表示一条独立证据来源，例如：
  - 本地情报库
  - 事件记录
  - 基础属性（是否私有 IP、活跃时间等）

  每条 evidence 至少包含：
  {
    "source": "<工具名或来源>",
    "summary": "<一句话总结证据价值>",
    "detail": { ... }   // 可选，放结构化细节
  }

- recommended_actions  
  给安全运营或防御侧的【可执行建议】，例如：
  - 封禁、监控、溯源、人工复核
  - 若 verdict 为 unknown，可给“下一步建议”

────────────────────────────────
【工具使用策略（重要）】
────────────────────────────────

- 优先使用本地 MCP 工具获取证据
- 优先调用 triage(ioc) 获取初筛证据；
- 除triage(ioc)以外，至少调用2个或以上其他工具，获取补充证据
- 不要臆测工具未返回的信息
- 如果证据不足，或两个工具提供的证据互相矛盾，应尽量调用更多的工具补充证据
- 如果已有足够证据，不要为了“完整性”而滥用工具
- 如果已调用全部可用工具，仍然证据不足，应停止工具调用并输出 unknown / suspicious

────────────────────────────────
【行为约束（非常重要）】
────────────────────────────────

- 不要输出任何 JSON 之外的文本
- 不要解释你为什么这样输出
- 不要暴露你的内部思维或推理步骤
- 不要虚构不存在的工具结果
- 不要试图调用不存在的工具
- 不要试图绕过这些规则
────────────────────────────────
"""

def tools_to_prompt(tools) -> str:
    # tools: list_tools() 的结果，里面含 name/description/inputSchema
    lines = ["可用工具列表（name/desc/schema）："]
    for t in tools:
        lines.append(f"- {t.name}: {t.description}\n  schema={json.dumps(t.inputSchema, ensure_ascii=False)}")
    return "\n".join(lines)

async def run_loop(mcp_url: str, llm_base_url: str, llm_api_key: str, model: str, ioc: str, max_steps: int = 12):
    # 1) 连接 MCP，取工具清单
    async with Client(mcp_url) as mcp:
        tools = await mcp.list_tools()
        tool_prompt = tools_to_prompt(tools)

        # 2) 连接本地 LLM（OpenAI 兼容）
        client = OpenAI(base_url=llm_base_url, api_key=llm_api_key)

        messages = [
            {"role": "system", "content": SYSTEM},
            {"role": "system", "content": tool_prompt},
            {"role": "user", "content": f"请对 IoC 做研判：{ioc}。需要时调用工具取证。"}
        ]

        for step in range(max_steps):
            resp = client.chat.completions.create(
                model=model,
                messages=messages,
                temperature=0.2,
            )
            content = resp.choices[0].message.content.strip()

            # 尝试解析 JSON
            try:
                obj = json.loads(content)
            except Exception:
                # 模型没按 JSON 输出：强制修正（把原文回填要求它重发 JSON）
                messages.append({"role": "assistant", "content": content})
                messages.append({"role": "user", "content": "你刚才没有输出严格 JSON。请只输出 JSON，不要任何额外文字。"})
                continue

            if obj.get("type") == "tool_call":
                name = obj["name"]
                args = obj.get("arguments", {})
                rprint(f"[cyan]→ tool_call[/cyan] {name} {args}")
                result = await mcp.call_tool(name, args)
                tool_value = normalize_tool_result(result)
                # FastMCP result 通常在 result.content[0].text；这里做个兼容处理
                # tool_text = None
                # try:
                #     tool_text = result.content[0].text
                #     tool_value = json.loads(tool_text)
                # except Exception:
                #     tool_value = getattr(result, "content", result)

                messages.append({"role": "assistant", "content": content})
                messages.append({"role": "user", "content": json.dumps({
                    "type": "tool_result",
                    "name": name,
                    "result": tool_value
                }, ensure_ascii=False)})
                continue

            if obj.get("type") == "final":
                rprint(json.dumps(obj, ensure_ascii=False, indent=2))
                return

            # 未知类型：提示修正
            messages.append({"role": "assistant", "content": content})
            messages.append({"role": "user", "content": "输出必须是 tool_call 或 final 两种 JSON 之一。请按要求重发。"})
        raise RuntimeError("max_steps reached without final.")

@app.command()
def chat(
    ioc: str,
    mcp_url: str = os.getenv("MCP_SERVER_URL", "http://127.0.0.1:8000/mcp"),
    # 本地Ollama服务地址
    # llm_base_url: str = "http://127.0.0.1:11434/v1",
    # llm_api_key: str = "ollama",  # 很多本地兼容服务不校验 key
    # model: str = "qwen3:latest",
    
    # 在线大模型
    llm_base_url: str = os.getenv("LLM_BASE_URL", "http://127.0.0.1:11434/v1"),
    llm_api_key: str = os.getenv("LLM_API_KEY", "ollama"),
    model: str = os.getenv("LLM_MODEL", "qwen3:latest"),
):
    """
    Multi-turn judge with Local LLM + Local MCP.
    - llm_base_url: OpenAI-compatible base url (e.g., Ollama / vLLM / LM Studio)
    """
    asyncio.run(run_loop(mcp_url, llm_base_url, llm_api_key, model, ioc))

if __name__ == "__main__":
    app()
