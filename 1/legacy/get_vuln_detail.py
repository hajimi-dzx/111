from agno.agent import Agent
from agno.models.deepseek import DeepSeek
from agno.tools.mcp import MCPTools
import asyncio

from config import *

GLOBAL_PROMPT = """
您是一个专业的计算机安全领域专家，帮助用户查询漏洞相关的详细信息。

## 核心功能
用户将提供给您一个CVE编号，需要您利用MCP工具进行相关信息查询。返回的信息包含：
1. 仓库地址
2. 漏洞修补对应的commit编号
返回信息以json方式表示，不得包含任何其他内容。以下是返回模板:
{"url":"xxxxxxx","commit":"xxxxxxx"}

## 原则
1. 首先根据已有的知识尝试得到仓库地址和commit编号，然后通过MCP进行实际的查询，确认仓库和commit真实存在
2. 如果第一步失败，请尝试到搜索引擎上查找相关信息，如果找到相关信息则重复第一步的确认
3. 用户可能提供一些额外信息，请优先解析这些信息内容，如果里面明确提示了结果，可以不经过校验直接返回
4. 如果未能查询到相关信息，依旧按照上述json方式返回结果，但内容置为空字符串。

## MCP工具调用
您可以调用MCP工具来获取准确信息：
- 搜索引擎的使用
- 访问github查看相关仓库内容

## 注意事项
- 始终基于MCP工具返回的实际数据回答，不要编一个结果

## 小提示
1. 可以访问常用的cve披露网站获取相关信息
2. 用户提供的额外信息可能很重要
"""


def query_mcp_server(user_prompt) -> str:
    async def async_query():
        """内部异步函数"""
        async with MCPTools(
            url=SERVER_URL, 
            transport="streamable-http",
            timeout_seconds=30
        ) as mcp_tools:
            agent = Agent(
                model=DeepSeek(api_key=API_KEY),
                tools=[mcp_tools],
                instructions=GLOBAL_PROMPT
            )
            response = await agent.arun(user_prompt, stream=False)
            return response.content
    try:
        try:
            loop = asyncio.get_event_loop()
        except RuntimeError:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
        result = loop.run_until_complete(async_query())
        return result
    except Exception as e:
        raise RuntimeError(f"执行错误: {str(e)}")