from openai import OpenAI
import json
import os
from datetime import datetime

from config import THOUGHT_CHAIN_DIR, API_KEY
from mylogger import get_logger

logger = get_logger()

INITIAL_PROMPT = "你是一个C语言安全分析专家"

def deepseek_api(current_prompt, history):
    """调用DeepSeek API"""
    client = OpenAI(api_key=API_KEY, base_url="https://api.deepseek.com")
    current_content = history + [{"role": "user", "content": current_prompt}]

    response = client.chat.completions.create(
        model="deepseek-chat",
        messages=current_content,
        temperature=0.2,
    )
    current_content.append(response.choices[0].message)
    result = response.choices[0].message.content
    return result, current_content

def write_thought_record(cve_name, content):
    """保存思维链记录"""
    file_path = os.path.join(THOUGHT_CHAIN_DIR, f"{cve_name}.txt")
    current_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with open(file_path, "a", encoding="utf-8") as f:
        f.write(f"=== {current_time} ===\n")
        f.write(content)
        f.write("\n")

def get_src_sink(json_content):
    """分析漏洞情报，识别源点和汇点"""
    current_prompt = f"""
    请分析以下漏洞情报，根据其中内容识别潜在的安全漏洞源点和汇点：
    
    {json_content}
    
    请按照以下格式输出：
    源点：<函数名>@<行号>:<变量名>
    汇点：<函数名>@<行号>:<函数调用>
    """

    history = [{"role": "system", "content": INITIAL_PROMPT}]
    result, _ = deepseek_api(current_prompt, history)
    return result

def _strip_code_fence(text):
    """去除markdown代码块标记"""
    if not text:
        return text
    # 去除开头的 ```ql 或 ```
    text = text.strip()
    if text.startswith("```ql"):
        text = text[6:]
    elif text.startswith("```"):
        text = text[3:]
    # 去除结尾的 ```
    if text.endswith("```"):
        text = text[:-3]
    return text.strip()

def startup_handler(cve_name, json_content):
    """第一次生成C语言QL查询"""
    try:
        json_data = json.loads(json_content)
    except Exception as e:
        logger.error(f"解析JSON出错：{e}")
        return ""
    
    src_sink_info = get_src_sink(json_content)
    
    # 使用字符串拼接避免f-string中的大括号问题
    current_prompt = """
    你是精通 CodeQL 的安全专家。现在请你基于以下信息，为 **C语言** 项目生成一条可运行的 **CodeQL 查询 (.ql)**，
    用于定位该漏洞的"传播/落点"(sink) 并能够输出**文件路径与行号**等位置信息。
    
    ### 漏洞关键情报
    """ + json_content + """
    
    ### 源汇信息
    """ + src_sink_info + """
    
    ### 强制要求（必须严格遵守）
    1. **必须使用新的DataFlow API**：
       - import semmle.code.cpp.dataflow.TaintTracking
       - import semmle.code.cpp.dataflow.FlowSources
    2. **配置类必须使用**：module ... implements DataFlow::ConfigSig 语法
    3. **绝对不能使用**旧的 TaintTracking::Configuration 类
    4. **必须包含完整的元数据注释**（@name, @description, @id, @kind, @problem.severity, @security-severity, @tags）
    5. **只输出查询代码本身**，不要包含markdown代码块标记
    6. **对于problem类型查询**，使用以下格式：
       - module YourConfigFlow = TaintTracking::Global<YourConfig>;
       - from YourConfigFlow::PathNode source, YourConfigFlow::PathNode sink
       - where YourConfigFlow::flow(source, sink)
       - select sink.getNode(), "description"
    7. **对于path-problem类型查询**，使用以下格式：
       - module YourConfigFlow = TaintTracking::Global<YourConfig>;
       - import YourConfigFlow::PathGraph
       - from YourConfigFlow::PathNode source, YourConfigFlow::PathNode sink
       - where YourConfigFlow::flowPath(source, sink)
       - select sink.getNode(), source, sink, "description"
    
    ### 示例格式（必须严格遵循）
    ```ql
    /**
     * @name CVE-XXXX-XXXX: 漏洞名称
     * @description 漏洞描述
     * @id cpp/cve-xxxx-xxxx
     * @kind problem
     * @problem.severity warning
     * @security-severity 9.8
     * @tags security
     *       external/cwe/cwe-xxx
     */
    
    import cpp
    import semmle.code.cpp.dataflow.TaintTracking
    import semmle.code.cpp.dataflow.FlowSources
    
    class VulnerableFunctionCall extends FunctionCall {
      VulnerableFunctionCall() {
        this.getTarget().hasName("危险函数名")
      }
    }
    
    module VulnerableConfig implements DataFlow::ConfigSig {
      predicate isSource(DataFlow::Node source) {
        source instanceof TaintedInput
      }

      predicate isSink(DataFlow::Node sink) {
        exists(VulnerableFunctionCall call |
          sink.asExpr() = call
        )
      }

      predicate isAdditionalFlowStep(DataFlow::Node node1, DataFlow::Node node2) {
        // 可选的额外流步骤
      }
    }
    
    module VulnerableFlow = TaintTracking::Global<VulnerableConfig>;
    
    from VulnerableFunctionCall call, DataFlow::Node source
    where VulnerableFlow::flow(source, DataFlow::exprNode(call))
    select call, "CVE-XXXX-XXXX: 漏洞描述"
    ```
    
    请生成一条符合要求的、可直接用于 CodeQL 扫描的 C CodeQL 查询（.ql 文件内容），只输出查询代码本身。
    """

    
    result, history = deepseek_api(current_prompt, [])
    result = _strip_code_fence(result)
    write_thought_record(cve_name, f"Prompt: {current_prompt}\nResponse: {result}")
    
    return result

def adjust_handler(cve_name, json_content, ql_content, error_msg):
    """纠错/改进C语言QL查询"""
    current_prompt = f"""
    你是精通 CodeQL 的安全专家。现在请你基于以下信息，为 **C语言** 项目生成一条可运行的 **CodeQL 查询 (.ql)**，
    用于定位该漏洞的"传播/落点"(sink) 并能够输出**文件路径与行号**等位置信息。
    本次是"纠错/改进"步骤，你将看到上一轮的查询以及它在 CodeQL 中运行产生的错误，请据此修正。
    
    ### 上一轮查询
    {ql_content}
    
    ### 错误信息
    {error_msg}
    
    ### 漏洞关键情报
    {json_content}
    
    请生成一条符合要求的、可直接用于 CodeQL 扫描的 C CodeQL 查询（.ql 文件内容），只输出查询代码本身。
    """
    
    result, history = deepseek_api(current_prompt, [])
    result = _strip_code_fence(result)
    write_thought_record(cve_name, f"Adjust Prompt: {current_prompt}\nResponse: {result}")
    
    return result
