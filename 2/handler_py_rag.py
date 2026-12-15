from openai import OpenAI
from pathlib import Path
import os
from datetime import datetime
import re
import json
from typing import Optional

from config import PYTHON_KNOWLEDGE_DIR, API_KEY, THOUGHT_CHAIN_DIR

from mylogger import get_logger
from rag_system import get_rag_system

logger = get_logger()

def _read_text_if_exists(path: Path) -> str:
    """安全读取文本文件，不存在或出错时返回空串。"""
    try:
        if path.is_file():
            return path.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        pass
    return ""

def _strip_code_fence(content: str) -> str:
    """
    把模型可能返回的 ``` / ```ql 代码块包裹去掉，只留下纯 ql 代码。
    """
    if not content:
        return ""
    content = content.strip()
    if not content.startswith("```"):
        return content

    lines = content.splitlines()

    if lines and lines[0].lstrip().startswith("```"):
        lines = lines[1:]

    if lines and lines[-1].strip().startswith("```"):
        lines = lines[:-1]
    return "\n".join(lines).strip()

docs_text = ""
def get_doc():
    global docs_text
    base_dir = Path('./')
    docs_dir = base_dir / PYTHON_KNOWLEDGE_DIR

    doc_data_flow = docs_dir / "Analyzing data flow in Python.md"
    doc_path_queries = docs_dir / "Creating path queries.md"
    doc_metadata = docs_dir / "Metadata for CodeQL queries.md"

    docs_text = "\n\n".join(
        filter(
            None,
            [
                _read_text_if_exists(doc_data_flow),
                _read_text_if_exists(doc_path_queries),
                _read_text_if_exists(doc_metadata),
            ],
        )
    )

    if len(docs_text) > 12000:
        docs_text = docs_text[:12000]
get_doc()

def write_thought_record(cve_name, content):
    """
    向指定文件写入记录
    
    Args:
        cve_name: 文件名（不含扩展名）
        content: 要写入的内容
    """
    file_path = os.path.join(THOUGHT_CHAIN_DIR, f"{cve_name}.txt")
    current_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with open(file_path, "a", encoding="utf-8") as f:
        f.write(f"=== {current_time} ===\n")
        f.write(content)
        f.write("\n")

def infer_vulnerability_type(json_str: str) -> str:
    """从JSON字符串推断漏洞类型"""
    try:
        data = json.loads(json_str)
        
        # 从critical_codes中推断
        if 'critical_codes' in data and data['critical_codes']:
            for code in data['critical_codes']:
                if 'comments' in code:
                    comments = code['comments'].lower()
                    if 'url' in comments and 'redirect' in comments:
                        return 'url-redirection'
                    elif 'sql' in comments and 'inject' in comments:
                        return 'sql-injection'
                    elif 'command' in comments and 'inject' in comments:
                        return 'command-injection'
                    elif 'xss' in comments or 'cross-site' in comments:
                        return 'xss'
        
        # 从文件名和代码中推断
        for code in data.get('critical_codes', []):
            if 'file' in code:
                file_name = code['file'].lower()
                if 'redirect' in file_name:
                    return 'url-redirection'
                elif 'sql' in file_name:
                    return 'sql-injection'
                elif 'command' in file_name:
                    return 'command-injection'
        
        return 'general'
    except Exception as e:
        logger.warning(f"推断漏洞类型失败: {e}")
        return 'general'

def build_rag_context(rag_results: list) -> str:
    """构建RAG上下文"""
    if not rag_results:
        return "没有找到相关的成功案例。"
    
    context_parts = []
    for i, result in enumerate(rag_results):
        context_parts.append(f"#### 示例 {i+1}（相关性: {result.get('relevance', 'medium')}）")
        
        # 添加查询代码
        if 'metadata' in result and 'query' in result['metadata']:
            context_parts.append(f"```ql\n{result['metadata']['query']}\n```")
        
        # 添加描述
        if 'metadata' in result and 'description' in result['metadata']:
            context_parts.append(f"描述: {result['metadata']['description']}")
        
        # 添加元数据
        if 'metadata' in result and 'metadata' in result['metadata']:
            metadata = result['metadata']['metadata']
            if '@id' in metadata:
                context_parts.append(f"ID: {metadata['@id']}")
            if '@name' in metadata:
                context_parts.append(f"名称: {metadata['@name']}")
        
        context_parts.append("")
    
    return "\n".join(context_parts)

def startup_handler(cve_name: str, json_str: str) -> str:
    try:
        # 使用RAG检索相关文档
        rag = get_rag_system()
        vulnerability_type = infer_vulnerability_type(json_str)
        
        logger.info(f"检测到漏洞类型: {vulnerability_type}")
        
        # 检索相关文档
        rag_results = rag.retrieve(
            query=json_str,
            vulnerability_type=vulnerability_type,
            top_k=3
        )
        
        # 构建RAG上下文
        rag_context = build_rag_context(rag_results)
        
        client = OpenAI(
            api_key=API_KEY,
            base_url="https://api.deepseek.com",
        )

        system_prompt = (
            "You are an expert in Python security and CodeQL for Python. "
            "Your job is to output ONLY a single complete, runnable CodeQL query (.ql file content) "
            "with no explanations and no Markdown fences."
        )

        docs_section = (
            docs_text
            if docs_text
            else "（当前没有可用文档，请依靠你对 CodeQL 的已有知识来完成查询编写。）"
        )

        user_prompt = f"""
你是精通 CodeQL 的安全专家。现在请你基于以下信息，为 **Python** 项目生成一条可运行的 **CodeQL 查询 (.ql)**，用于定位该漏洞的"传播/落点"(sink) 并能够输出**文件路径与行号**等位置信息。

### 参考示例（来自成功案例，请重点参考）
{rag_context}

### 关键约束（必须严格遵守）
1) 优先使用预定义的安全查询库：
   - URL重定向漏洞：使用 `semmle.python.security.dataflow.UrlRedirectQuery`
   - SQL注入漏洞：使用 `semmle.python.security.dataflow.SqlInjectionQuery`
   - 命令注入漏洞：使用 `semmle.python.security.dataflow.CmdInjectionQuery`
   - XSS漏洞：使用 `semmle.python.security.dataflow.XssQuery`

2) 禁止使用已弃用的模块：
   - ❌ 禁止：`semmle.python.web.HttpRequest`
   - ❌ 禁止：`semmle.python.web.HttpResponse`

3) 正确的导入模式：
   ```ql
   import python
   import semmle.python.security.dataflow.UrlRedirectQuery
   import UrlRedirectFlow::PathGraph
   
   from UrlRedirectFlow::PathNode source, UrlRedirectFlow::PathNode sink
   where UrlRedirectFlow::flowPath(source, sink)
   select sink.getNode(), source, sink, "Untrusted URL redirection depends on a $@.", source.getNode(), "user-provided value"
   ```

4) 只有在预定义库不存在时，才创建自定义的TaintTracking配置

### 任务要求（务必全部满足）
1) 仅输出一份完整有效的 **.ql 查询**，不要添加任何解释性文字，也不要使用 ``` 或 ```ql 等 Markdown 代码块。
2) 查询需面向 **Python**，并使用数据流（taint tracking / path-problem）能力，能追踪从可疑来源到漏洞触发点的路径。
3) 选择语句中必须包含可读的列，至少包括：**文件路径、行号、函数/调用点** 等关键信息（例如可使用 `sink.getFile().getRelativePath()`、`sink.getStartLine()`、`sink.toString()` 等）。
4) 添加规范的 `/** ... */` 头部元数据（`@id`, `@name`, `@description`, `@kind path-problem`, `@problem.severity`, `@tags`），并让 `select` 能显示**主结果及路径**（path-problem）。
5) 依据下方漏洞关键情报来界定可疑 **source/sink/summary** 模式（如函数名、参数、危险调用、修复差异等）。
6) 查询应当尽量自包含（少量可复用库可 `import` 标准 CodeQL 包），避免依赖外部自定义库。
7) 最终回答中只允许出现完整的 `.ql` 查询代码内容，不得出现任何说明性自然语言或 Markdown 标记。

### 可用指导文档（节选，供你作为知识参考）
{docs_section}

### 漏洞关键情报
{json_str}

请根据以上信息，生成一条符合要求的、可直接用于 CodeQL 扫描的 Python CodeQL 查询（.ql 文件内容），只输出查询代码本身。
        """

        response = client.chat.completions.create(
            model="deepseek-chat",
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            temperature=0.2,
            stream=False,
        )
        write_thought_record(cve_name, str({"role": "system", "content": system_prompt})+'\n'+str({"role": "user", "content": user_prompt}))
        ql_query: Optional[str] = None
        if response and response.choices:
            ql_query = response.choices[0].message.content
            write_thought_record(cve_name, f"Response: \n{ql_query}")

        if not ql_query:
            return ""

        ql_query = _strip_code_fence(ql_query)

        return ql_query or ""
    except Exception as e:
        logger.error(f"生成Python的QL报错：{e}")
        return ""

def adjust_handler(cve_name:str, json_str: str, ql_content: str, error_msg: str) -> str:
    try:
        # 使用RAG检索相关文档
        rag = get_rag_system()
        vulnerability_type = infer_vulnerability_type(json_str)
        
        # 检索相关文档
        rag_results = rag.retrieve(
            query=json_str,
            vulnerability_type=vulnerability_type,
            top_k=3
        )
        
        # 构建RAG上下文
        rag_context = build_rag_context(rag_results)
        
        client = OpenAI(
            api_key=API_KEY,
            base_url="https://api.deepseek.com",
        )

        docs_section = (
            docs_text
            if docs_text
            else "（当前没有可用文档，请依靠你对 CodeQL 的已有知识来完成查询编写。）"
        )

        system_prompt = (
            "You are an expert in Python security and CodeQL for Python. "
            "You are given a previous CodeQL query and error message when running it. "
            "Your job is to FIX or REWRITE the query so that it compiles and runs correctly. "
            "You must output ONLY a single complete, runnable CodeQL query (.ql file content) "
            "with no explanations and no Markdown fences."
        )

        user_prompt = f"""
你是精通 CodeQL 的安全专家。现在请你基于以下信息，为 **Python** 项目生成一条可运行的 **CodeQL 查询 (.ql)**，
用于定位该漏洞的"传播/落点"(sink) 并能够输出**文件路径与行号**等位置信息。
本次是"纠错/改进"步骤，你将看到上一轮的查询以及它在 CodeQL 中运行产生的错误，请据此修正。

### 参考示例（来自成功案例，请重点参考）
{rag_context}

### 关键约束（必须严格遵守）
1) 优先使用预定义的安全查询库：
   - URL重定向漏洞：使用 `semmle.python.security.dataflow.UrlRedirectQuery`
   - SQL注入漏洞：使用 `semmle.python.security.dataflow.SqlInjectionQuery`
   - 命令注入漏洞：使用 `semmle.python.security.dataflow.CmdInjectionQuery`
   - XSS漏洞：使用 `semmle.python.security.dataflow.XssQuery`

2) 禁止使用已弃用的模块：
   - ❌ 禁止：`semmle.python.web.HttpRequest`
   - ❌ 禁止：`semmle.python.web.HttpResponse`

3) 正确的导入模式：
   ```ql
   import python
   import semmle.python.security.dataflow.UrlRedirectQuery
   import UrlRedirectFlow::PathGraph
   
   from UrlRedirectFlow::PathNode source, UrlRedirectFlow::PathNode sink
   where UrlRedirectFlow::flowPath(source, sink)
   select sink.getNode(), source, sink, "Untrusted URL redirection depends on a $@.", source.getNode(), "user-provided value"
   ```

4) 只有在预定义库不存在时，才创建自定义的TaintTracking配置

### 任务要求（务必全部满足）
1) 仅输出一份完整有效的 **.ql 查询**，不要添加任何解释性文字，也不要使用 ``` 或 ```ql 等 Markdown 代码块。
2) 查询需面向 **Python**，并使用数据流（taint tracking / path-problem）能力，能追踪从可疑来源到漏洞触发点的路径。
3) 选择语句中必须包含可读的列，至少包括：**文件路径、行号、函数/调用点** 等关键信息
   （例如可使用 `sink.getFile().getRelativePath()`、`sink.getStartLine()`、`sink.toString()` 等）。
4) 添加规范的 `/** ... */` 头部元数据（`@id`, `@name`, `@description`, `@kind path-problem`,
   `@problem.severity`, `@tags`），并让 `select` 能显示**主结果及路径**（path-problem）。
5) 依据下方漏洞关键情报来界定可疑 **source/sink/summary** 模式（如函数名、参数、危险调用、修复差异等）。
6) 查询应当尽量自包含（少量可复用库可 `import` 标准 CodeQL 包），避免依赖外部自定义库。
7) 本轮需重点参考"上一轮查询"和"CodeQL 报错信息"，修正语法/类型/导入等问题，使查询可以成功编译和运行。
8) 最终回答中只允许出现完整的 `.ql` 查询代码内容，不得出现任何说明性自然语言或 Markdown 标记。

### 可用指导文档（节选，供你作为知识参考）
{docs_section}

### 漏洞关键情报（用于理解漏洞模式）
{json_str}

### 上一轮生成的 CodeQL 查询（可能包含错误，需要你修正）
{ql_content}

### CodeQL 运行该查询时的报错信息（请据此分析并修正查询）
{error_msg}

请根据以上信息，生成一条修正后的、符合要求的、可直接用于 CodeQL 扫描的 Python CodeQL 查询（.ql 文件内容），只输出查询代码本身。
"""

        response = client.chat.completions.create(
            model="deepseek-reasoner",
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            temperature=0.2,
            stream=False,
        )
        write_thought_record(cve_name, str({"role": "system", "content": system_prompt})+'\n'+str({"role": "user", "content": user_prompt}))
        ql_query: Optional[str] = None
        if response and response.choices:
            ql_query = response.choices[0].message.content
            write_thought_record(cve_name, f"Response: {ql_query}")

        if not ql_query:
            return ""

        ql_query = _strip_code_fence(ql_query)

        return ql_query or ""

    except Exception:
        return ""

if __name__ == '__main__':
    test_json = r"""
    {
        "critical_codes":[
            {
                "file": "isisd/isis_tlvs.c",
                "related_code": "subtlv_len = tlv_len - ISIS_ROUTER_CAP_SIZE;\nwhile (subtlv_len > 2) {\n    uint8_t msd_type;\n    type = stream_getc(s);\n    length = stream_getc(s);\n    ...\n    subtlv_len = subtlv_len - length - 2;\n}",
                "solution":"修复整数溢出漏洞，在循环条件检查中增加对subtlv_len的边界检查，确保在更新subtlv_len时不会发生整数下溢。将continue语句改为break语句以确保循环条件变量正确更新。",
                "comments":"这是一个在unpack_tlv_router_cap函数中的整数溢出漏洞。当subtlv_len < length + 2时，由于subtlv_len和length都是uint8_t类型，会导致整数下溢，从而在后续循环迭代中造成堆溢出。漏洞影响ISIS协议的路由器能力TLV解析功能。"
            }
        ]
    }
    """
    print(startup_handler("CVE-2022-26125", test_json))