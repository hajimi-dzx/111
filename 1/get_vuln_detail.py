from agno.agent import Agent
from agno.models.deepseek import DeepSeek
from agno.tools.mcp import MCPTools
import asyncio
import subprocess
import time
import re
import json
from mylogger import get_logger

from config import *

logger = get_logger()

GLOBAL_PROMPT = """
您是一个专业的计算机安全领域专家，帮助用户查询漏洞相关的详细信息。

## 核心功能
用户将提供给您一个CVE编号，以及有用的额外信息。需要您利用MCP工具进行相关漏洞信息查询。
用户输入的额外信息包含以下几点（但可能有部分或全部缺失）：

1. url和commit —— 这个有助于你在没有patch内容的时候通过浏览器在线查看patch
2. patch内容 —— 你可以依据此生成返回结果
3. additional_msg —— 这个是除了以上两点的其他有效信息，值得参考

你需要返回的信息是漏洞的关键代码信息，这个结果可以通过patch或者从其他渠道获取

返回信息以json方式表示。以下是返回模板:
{
    "critical_codes":[
        {"file":"test.py", "related_code": "xxxxx", "solution":"用文字描述修复方式", "comments":"留下你想做出的说明"}
        ......
    ]
}

其中，critical_codes指定了这个漏洞的关键代码片段，包含若干元素。元素里面的file指定了漏洞的相关关键代码文件，related_code给出了与漏洞本身最相关的那部分代码片段（尤其是与漏洞的数据流分析的源与汇相关的），solution给出了补丁的解决方案及相关代码，comments留下你想做的说明

## 原则
1. 用户输入的CVE编号是绝对可信的，当其他信息有冲突时以这个为准
2. 你可以通过patch内容获取结果，如果没有提供patch可以尝试用url和commit的组合使用MCP工具在线获取结果。如果两者都不存在，则需要你活用搜索引擎查找更多的漏洞信息
3. additional_msg作为额外的信息补充，里面如果存在网址可以用MCP访问获取信息；如果在分析过程中你认为还有其他需要获取的信息，自由的使用搜索引擎
4. 返回结果只能包含返回模板的内容。如果有条目找不到信息则置空，不要添加其他条目
5. 不要仅仅依赖于patch的内容，你可以在任意你认为需要使用搜索引擎的时候尽情使用MCP获取相关漏洞信息
6. 给出的结果必须和提供的CVE强相关，无关的补丁代码舍弃

## MCP工具调用
您可以调用MCP工具来获取准确信息：
- 搜索引擎的使用
- 访问相关仓库获取信息

## 注意事项
- 始终基于实际数据回答，不要编一个结果
- 给出的结果必须和提供的CVE强相关

## 小提示
1. 可以访问常用的cve披露网站获取相关信息

"""
def extract_json(text):
    json_object_pattern = r'\{\s*"critical_codes"\s*:\s*\[.*?\]\s*\}'

    combined_pattern = f'({json_object_pattern})'
    matches = re.findall(combined_pattern, text, re.DOTALL)

    results = []
    for match in matches:
        try:
            a = json.loads(match)
            results.append(a)
        except Exception as e:
            continue
    assert len(results) == 1, f"提取了数量为{len(results)}的json"
    return results[0]
def open_chrome(proxy_server = None):
    """打开Chrome浏览器（非阻塞）"""
    chrome_args = []
    if proxy_server:
        chrome_args.extend([f'--proxy-server={proxy_server}'])
    if os.name == 'nt':  # Windows
        subprocess.Popen(['start', 'chrome'] + chrome_args, shell=True)
    else:  # Linux/Mac
        subprocess.Popen(['google-chrome'] + chrome_args,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True)

def kill_all_chrome():
    """杀死所有Chrome进程"""
    if os.name == 'nt':  # Windows
        subprocess.Popen(['taskkill', '/f', '/im', 'chrome.exe'], shell=True)
    else:  # Linux/Mac
        subprocess.Popen(['pkill', '-f', 'chrome'])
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
            #response = await agent.aprint_response(user_prompt, stream=True)
            #return None
            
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

def get_vuln_detail(cve, additional_msg):
    try:
        user_input = f'''
        CVE编号：{cve}。
        额外信息：
        {additional_msg}
        '''
        open_chrome(PROXY_SERVER)
        time.sleep(5)
        content = query_mcp_server(user_input)
        logger.debug(content)
        resp = extract_json(content)
        kill_all_chrome()
        time.sleep(3)

        return resp

    except Exception as e:
        kill_all_chrome()
        time.sleep(3)
        logger.error(f"未预料的错误：{e}")
        return None


if __name__ == '__main__':
    print(get_vuln_detail("CVE-2022-26125", None))
    