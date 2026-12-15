# -*- coding: utf-8 -*-
"""
Java RAG优化处理器 - 使用检索增强生成提升Java QL生成能力
"""
from openai import OpenAI
import json
import os
from datetime import datetime
from typing import Optional, Dict, List
from pathlib import Path

from config import THOUGHT_CHAIN_DIR, API_KEY

from mylogger import get_logger
from rag_system import get_rag_system

logger = get_logger()

# Java漏洞类型到查询模块的映射
JAVA_VULNERABILITY_TYPE_MAP = {
    'sql injection': {
        'module': 'semmle.code.java.dataflow.SqlInjectionQuery',
        'flow': 'SqlInjectionFlow',
        'cwe': 'CWE-089',
        'severity': 'error',
        'security_severity': '8.8'
    },
    'command injection': {
        'module': 'semmle.code.java.dataflow.CommandInjectionQuery',
        'flow': 'CommandInjectionFlow',
        'cwe': 'CWE-078',
        'severity': 'error',
        'security_severity': '9.8'
    },
    'code injection': {
        'module': 'semmle.code.java.dataflow.CodeInjectionQuery',
        'flow': 'CodeInjectionFlow',
        'cwe': 'CWE-094',
        'severity': 'error',
        'security_severity': '9.3'
    },
    'deserialization': {
        'module': 'semmle.code.java.dataflow.UnsafeDeserializationQuery',
        'flow': 'UnsafeDeserializationFlow',
        'cwe': 'CWE-502',
        'severity': 'error',
        'security_severity': '9.8'
    },
    'ldap injection': {
        'module': 'semmle.code.java.dataflow.LdapInjectionQuery',
        'flow': 'LdapInjectionFlow',
        'cwe': 'CWE-090',
        'severity': 'error',
        'security_severity': '8.8'
    },
    'path injection': {
        'module': 'semmle.code.java.dataflow.PathInjectionQuery',
        'flow': 'PathInjectionFlow',
        'cwe': 'CWE-022',
        'severity': 'error',
        'security_severity': '7.5'
    },
    'xss': {
        'module': 'semmle.code.java.dataflow.ReflectedXssQuery',
        'flow': 'ReflectedXssFlow',
        'cwe': 'CWE-079',
        'severity': 'error',
        'security_severity': '6.1'
    },
    'ssrf': {
        'module': 'semmle.code.java.dataflow.ServerSideRequestForgeryQuery',
        'flow': 'ServerSideRequestForgeryFlow',
        'cwe': 'CWE-918',
        'severity': 'error',
        'security_severity': '8.2'
    },
    'xxe': {
        'module': 'semmle.code.java.dataflow.XxeQuery',
        'flow': 'XxeFlow',
        'cwe': 'CWE-611',
        'severity': 'error',
        'security_severity': '9.1'
    },
    'xpath injection': {
        'module': 'semmle.code.java.dataflow.XpathInjectionQuery',
        'flow': 'XpathInjectionFlow',
        'cwe': 'CWE-643',
        'severity': 'error',
        'security_severity': '7.5'
    },
    'log injection': {
        'module': 'semmle.code.java.dataflow.LogInjectionQuery',
        'flow': 'LogInjectionFlow',
        'cwe': 'CWE-117',
        'severity': 'warning',
        'security_severity': '5.3'
    },
    'template injection': {
        'module': 'semmle.code.java.dataflow.TemplateInjectionQuery',
        'flow': 'TemplateInjectionFlow',
        'cwe': 'CWE-1336',
        'severity': 'error',
        'security_severity': '9.0'
    }
}

def _strip_code_fence(content: str) -> str:
    """去除markdown代码块标记"""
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

def infer_vulnerability_type(json_str: str) -> Dict:
    """从JSON字符串推断漏洞类型，返回完整的漏洞配置"""
    try:
        data = json.loads(json_str)
        
        # 从description中推断
        description = data.get('description', '').lower()
        title = data.get('title', '').lower()
        vuln_type = data.get('vulnerability_type', '').lower()
        
        # 合并所有文本用于分析
        all_text = f"{description} {title} {vuln_type}"
        
        # 检查每个漏洞类型的关键词
        for vuln_key, vuln_config in JAVA_VULNERABILITY_TYPE_MAP.items():
            keywords = vuln_key.split()
            if all(keyword in all_text for keyword in keywords):
                logger.info(f"检测到漏洞类型: {vuln_key}")
                return vuln_config
        
        # 特殊处理
        if 'sql' in all_text and ('inject' in all_text or 'injection' in all_text):
            logger.info("检测到SQL注入漏洞")
            return JAVA_VULNERABILITY_TYPE_MAP['sql injection']
        elif 'deserializ' in all_text or 'xmldecoder' in all_text or 'objectinputstream' in all_text or '反序列化' in all_text:
            logger.info("检测到反序列化漏洞")
            return JAVA_VULNERABILITY_TYPE_MAP['deserialization']
        elif 'command' in all_text and ('inject' in all_text or 'injection' in all_text):
            logger.info("检测到命令注入漏洞")
            return JAVA_VULNERABILITY_TYPE_MAP['command injection']
        elif 'xss' in all_text or 'cross-site' in all_text or '跨站脚本' in all_text:
            logger.info("检测到XSS漏洞")
            return JAVA_VULNERABILITY_TYPE_MAP['xss']
        elif 'path' in all_text and ('traversal' in all_text or 'inject' in all_text):
            logger.info("检测到路径遍历漏洞")
            return JAVA_VULNERABILITY_TYPE_MAP['path injection']
        elif 'weblogic' in all_text and ('任意代码' in all_text or 'remote code' in all_text or 'rce' in all_text):
            logger.info("检测到WebLogic反序列化漏洞")
            return JAVA_VULNERABILITY_TYPE_MAP['deserialization']
        
        logger.warning(f"未能识别具体漏洞类型，使用通用配置")
        return {
            'module': 'semmle.code.java.dataflow.SqlInjectionQuery',
            'flow': 'SqlInjectionFlow',
            'cwe': 'CWE-089',
            'severity': 'error',
            'security_severity': '8.8'
        }
    except Exception as e:
        logger.warning(f"推断漏洞类型失败: {e}，使用默认配置")
        return {
            'module': 'semmle.code.java.dataflow.SqlInjectionQuery',
            'flow': 'SqlInjectionFlow',
            'cwe': 'CWE-089',
            'severity': 'error',
            'security_severity': '8.8'
        }

def write_thought_record(cve_name, content):
    """保存思维链记录"""
    file_path = os.path.join(THOUGHT_CHAIN_DIR, f"{cve_name}.txt")
    current_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with open(file_path, "a", encoding="utf-8") as f:
        f.write(f"=== {current_time} ===\n")
        f.write(content)
        f.write("\n")

def validate_ql_syntax(ql_content: str) -> tuple[bool, str]:
    """验证QL代码的基本语法"""
    errors = []
    
    # 检查必要的元数据
    required_metadata = ['@id', '@name', '@description', '@kind', '@problem.severity']
    for metadata in required_metadata:
        if metadata not in ql_content:
            errors.append(f"缺少必要的元数据: {metadata}")
    
    # 检查import语句
    if 'import java' not in ql_content:
        errors.append("缺少 'import java'")
    
    # 检查select语句
    if 'select' not in ql_content.lower():
        errors.append("缺少 'select' 语句")
    
    # 检查是否使用了正确的模块模式
    wrong_patterns = [
        'class VulnerableConfig extends TaintTracking::Configuration',
        'TaintTracking::Configuration',
    ]
    for pattern in wrong_patterns:
        if pattern in ql_content:
            errors.append(f"使用了错误的模块模式: {pattern}，应该使用 DataFlow::ConfigSig")
    
    # 检查是否使用了正确的路径图模式
    if 'PathNode' in ql_content and 'PathGraph' not in ql_content:
        errors.append("使用了 PathNode 但未导入 PathGraph")
    
    if errors:
        return False, "; ".join(errors)
    return True, "语法检查通过"

def build_rag_context(cve_name: str, json_str: str, vuln_config: Dict) -> str:
    """使用RAG系统构建上下文"""
    try:
        rag = get_rag_system()
        
        # 推断漏洞类型
        vuln_type = vuln_config.get('flow', 'Unknown').replace('Flow', '').lower()
        
        # 检索相关文档
        results = rag.retrieve(json_str, vuln_type, top_k=3)
        
        if not results:
            logger.warning("RAG系统未返回相关文档")
            return ""
        
        # 构建上下文
        context_parts = []
        for i, result in enumerate(results):
            context_parts.append(f"=== 参考文档 {i+1} ===\n")
            context_parts.append(result['content'])
            context_parts.append("\n")
        
        context = "\n".join(context_parts)
        logger.info(f"RAG系统返回 {len(results)} 个相关文档")
        
        return context
        
    except Exception as e:
        logger.error(f"构建RAG上下文失败: {e}")
        return ""

def generate_ql_query_with_rag(cve_name: str, json_data: Dict, vuln_config: Dict, rag_context: str) -> str:
    """使用RAG上下文生成QL查询"""
    
    cwe = vuln_config['cwe']
    severity = vuln_config['severity']
    security_severity = vuln_config['security_severity']
    
    # 从JSON中提取信息
    title = json_data.get('title', 'Security Vulnerability')
    description = json_data.get('description', 'Potential security vulnerability detected')
    vuln_id = json_data.get('vulnerability_id', cve_name)
    
    # 构建RAG增强的提示
    rag_prompt = f"""
参考以下成功查询示例和知识文档：

{rag_context}

基于以上参考，为以下漏洞生成CodeQL查询：

漏洞信息：
- CVE ID: {cve_name}
- 标题: {title}
- 描述: {description}
- CWE: {cwe}
- 严重性: {severity}
- 安全严重性: {security_severity}

请生成符合以下格式的CodeQL查询：

/**
 * @name {title}
 * @description {description}
 * @id java/{vuln_id.lower().replace(" ", "-").replace("_", "-")}
 * @kind path-problem
 * @problem.severity {severity}
 * @security-severity {security_severity}
 * @tags security
 *       external/cwe/{cwe.lower()}
 * @precision high
 */

import java
import semmle.code.java.dataflow.TaintTracking
import semmle.code.java.dataflow.FlowSources

module MyConfig implements DataFlow::ConfigSig {{
  predicate isSource(DataFlow::Node source) {{
    source instanceof RemoteFlowSource
  }}

  predicate isSink(DataFlow::Node sink) {{
    // 根据漏洞类型定义sink
  }}

  predicate isAdditionalFlowStep(DataFlow::Node node1, DataFlow::Node node2) {{
    false
  }}
}}

module MyFlow = TaintTracking::Global<MyConfig>;
import MyFlow::PathGraph

from MyFlow::PathNode source, MyFlow::PathNode sink
where MyFlow::flowPath(source, sink)
select sink.getNode(), source, sink, "{description}"
"""
    
    return rag_prompt

def ai_generate_with_rag(cve_name: str, json_str: str, vuln_config: Dict) -> str:
    """使用RAG增强的AI生成"""
    try:
        client = OpenAI(
            api_key=API_KEY,
            base_url="https://api.deepseek.com",
        )
        
        # 构建RAG上下文
        rag_context = build_rag_context(cve_name, json_str, vuln_config)
        
        # 生成提示
        prompt = generate_ql_query_with_rag(cve_name, json.loads(json_str), vuln_config, rag_context)
        
        system_prompt = (
            "You are an expert in Java security and CodeQL. "
            "Generate a valid CodeQL query for Java security analysis based on the provided examples. "
            "CRITICAL: Use MethodCall (NOT MethodAccess), FieldAccess (NOT FieldAccess), ConstructorCall (NOT ConstructorCall). "
            "CRITICAL: For isAdditionalFlowStep method, return false unless you have specific flow steps to define. "
            "Output ONLY of .ql file content, no explanations."
        )
        
        response = client.chat.completions.create(
            model="deepseek-chat",
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": prompt},
            ],
            temperature=0.1,
            stream=False,
        )
        
        if response and response.choices:
            ql_query = response.choices[0].message.content
            ql_query = _strip_code_fence(ql_query)
            write_thought_record(cve_name, f"RAG增强生成的QL查询:\n{ql_query}")
            return ql_query
        
        return ""
        
    except Exception as e:
        logger.error(f"RAG增强生成失败: {e}")
        return ""

def startup_handler(cve_name: str, json_str: str) -> str:
    """优化的启动处理器，使用RAG系统生成高质量的Java QL查询"""
    try:
        # 解析JSON
        json_data = json.loads(json_str)
        
        # 推断漏洞类型和配置
        vuln_config = infer_vulnerability_type(json_str)
        
        logger.info(f"为 {cve_name} 生成Java QL查询，漏洞类型: {vuln_config.get('flow', 'Unknown')}")
        
        # 使用RAG增强的AI生成
        ql_query = ai_generate_with_rag(cve_name, json_str, vuln_config)
        
        if not ql_query:
            logger.warning("RAG增强生成失败，使用基础生成")
            # 回退到基础生成
            return ai_fallback_handler(cve_name, json_str)
        
        # 验证生成的QL代码
        is_valid, validation_msg = validate_ql_syntax(ql_query)
        if not is_valid:
            logger.warning(f"QL语法验证失败: {validation_msg}")
            # 尝试使用AI修复
            return ai_fix_handler(cve_name, json_str, ql_query, validation_msg)
        
        logger.info(f"成功生成QL查询: {len(ql_query)} 字符")
        
        return ql_query
        
    except Exception as e:
        logger.error(f"生成Java的QL报错：{e}")
        # 如果生成失败，回退到AI生成
        return ai_fallback_handler(cve_name, json_str)

def ai_fallback_handler(cve_name: str, json_str: str) -> str:
    """当RAG生成失败时，使用基础AI生成"""
    try:
        client = OpenAI(
            api_key=API_KEY,
            base_url="https://api.deepseek.com",
        )
        
        vuln_config = infer_vulnerability_type(json_str)
        json_data = json.loads(json_str)
        title = json_data.get('title', 'Security Vulnerability')
        description = json_data.get('description', 'Potential security vulnerability detected')
        cwe = vuln_config['cwe']
        severity = vuln_config['severity']
        security_severity = vuln_config['security_severity']
        vuln_id = json_data.get('vulnerability_id', cve_name)
        
        system_prompt = (
            "You are an expert in Java security and CodeQL. "
            "Generate a valid CodeQL query for Java security analysis. "
            "CRITICAL: Use MethodCall (NOT MethodAccess), FieldAccess (NOT FieldAccess), ConstructorCall (NOT ConstructorCall). "
            "CRITICAL: For isAdditionalFlowStep method, return false unless you have specific flow steps to define. "
            "Use DataFlow::ConfigSig and TaintTracking::Global pattern. "
            "Output ONLY of .ql file content, no explanations."
        )
        
        user_prompt = f'''Generate a CodeQL query for Java to detect security vulnerabilities.

Use this exact format:

/**
 * @name {title}
 * @description {description}
 * @id java/{vuln_id.lower().replace(" ", "-").replace("_", "-")}
 * @kind path-problem
 * @problem.severity {severity}
 * @security-severity {security_severity}
 * @tags security
 *       external/cwe/{cwe.lower()}
 * @precision high
 */

import java
import semmle.code.java.dataflow.TaintTracking
import semmle.code.java.dataflow.FlowSources

module MyConfig implements DataFlow::ConfigSig {{
  predicate isSource(DataFlow::Node source) {{
    source instanceof RemoteFlowSource
  }}

  predicate isSink(DataFlow::Node sink) {{
    exists(MethodCall mc | 
      sink.asExpr() = mc and
      mc.getMethod().getName().matches("(execute|exec|eval|parse|load|read|write|process|command|query|statement)")
    )
  }}

  predicate isAdditionalFlowStep(DataFlow::Node node1, DataFlow::Node node2) {{
    false
  }}
}}

module MyFlow = TaintTracking::Global<MyConfig>;
import MyFlow::PathGraph

from MyFlow::PathNode source, MyFlow::PathNode sink
where MyFlow::flowPath(source, sink)
select sink.getNode(), source, sink, "{description}"

Vulnerability information:
{json_str}

Output ONLY of complete .ql file content.'''
        
        response = client.chat.completions.create(
            model="deepseek-chat",
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            temperature=0.1,
            stream=False,
        )
        
        if response and response.choices:
            ql_query = response.choices[0].message.content
            ql_query = _strip_code_fence(ql_query)
            write_thought_record(cve_name, f"AI生成的QL查询:\n{ql_query}")
            return ql_query
        
        return ""
        
    except Exception as e:
        logger.error(f"AI回退生成失败: {e}")
        return ""

def ai_fix_handler(cve_name: str, json_str: str, ql_content: str, error_msg: str) -> str:
    """使用AI修复QL代码"""
    try:
        client = OpenAI(
            api_key=API_KEY,
            base_url="https://api.deepseek.com",
        )
        
        vuln_config = infer_vulnerability_type(json_str)
        json_data = json.loads(json_str)
        title = json_data.get('title', 'Security Vulnerability')
        description = json_data.get('description', 'Potential security vulnerability detected')
        cwe = vuln_config['cwe']
        severity = vuln_config['severity']
        security_severity = vuln_config['security_severity']
        vuln_id = json_data.get('vulnerability_id', cve_name)
        
        system_prompt = (
            "You are an expert in Java security and CodeQL. "
            "Fix the provided CodeQL query to make it valid and runnable. "
            "CRITICAL: Use MethodCall (NOT MethodAccess), FieldAccess (NOT FieldAccess), ConstructorCall (NOT ConstructorCall). "
            "CRITICAL: For isAdditionalFlowStep method, return false unless you have specific flow steps to define. "
            "Use DataFlow::ConfigSig and TaintTracking::Global pattern. "
            "Output ONLY of corrected .ql file content, no explanations."
        )
        
        user_prompt = f'''Fix this CodeQL query. The query has the following errors:
{error_msg}

Current query:
{ql_content}

CRITICAL REQUIREMENTS:
1. Use MethodCall for method calls (NOT MethodAccess)
2. Use FieldAccess for field access (NOT FieldAccess)
3. Use ConstructorCall for constructor calls (NOT ConstructorCall)
4. Use DataFlow::ConfigSig and TaintTracking::Global pattern
5. For path-problem queries, use: from MyFlow::PathNode source, MyFlow::PathNode sink
6. For path-problem queries, select must have 4 elements: sink.getNode(), source, sink, "message"

Use this correct format as reference:

/**
 * @name {title}
 * @description {description}
 * @id java/{vuln_id.lower().replace(" ", "-").replace("_", "-")}
 * @kind path-problem
 * @problem.severity {severity}
 * @security-severity {security_severity}
 * @tags security
 *       external/cwe/{cwe.lower()}
 * @precision high
 */

import java
import semmle.code.java.dataflow.TaintTracking
import semmle.code.java.dataflow.FlowSources

module MyConfig implements DataFlow::ConfigSig {{
  predicate isSource(DataFlow::Node source) {{
    source instanceof RemoteFlowSource
  }}

  predicate isSink(DataFlow::Node sink) {{
    exists(MethodCall mc | 
      sink.asExpr() = mc and
      mc.getMethod().getName().matches("(execute|exec|eval|parse|load|read|write|process|command|query|statement)")
    )
  }}

  predicate isAdditionalFlowStep(DataFlow::Node node1, DataFlow::Node node2) {{
    false
  }}
}}

module MyFlow = TaintTracking::Global<MyConfig>;
import MyFlow::PathGraph

from MyFlow::PathNode source, MyFlow::PathNode sink
where MyFlow::flowPath(source, sink)
select sink.getNode(), source, sink, "{description}"

Output ONLY of complete corrected .ql file content.'''
        
        response = client.chat.completions.create(
            model="deepseek-chat",
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            temperature=0.1,
            stream=False,
        )
        
        if response and response.choices:
            ql_query = response.choices[0].message.content
            ql_query = _strip_code_fence(ql_query)
            write_thought_record(cve_name, f"AI修复后的QL查询:\n{ql_query}")
            return ql_query
        
        return ql_content
        
    except Exception as e:
        logger.error(f"AI修复失败: {e}")
        return ql_content

def adjust_handler(cve_name: str, json_str: str, ql_content: str, error_msg: str) -> str:
    """优化的调整处理器，根据错误信息修复QL代码"""
    try:
        logger.info(f"修复 {cve_name} 的Java QL查询，错误: {error_msg[:100]}...")
        
        # 首先尝试使用AI修复
        fixed_query = ai_fix_handler(cve_name, json_str, ql_content, error_msg)
        
        # 验证修复后的代码
        is_valid, validation_msg = validate_ql_syntax(fixed_query)
        if is_valid:
            logger.info("修复成功")
            return fixed_query
        
        # 如果AI修复失败，使用回退方案
        logger.warning(f"AI修复后仍然无效: {validation_msg}")
        return ai_fallback_handler(cve_name, json_str)
        
    except Exception as e:
        logger.error(f"调整处理器失败: {e}")
        return ""

# 测试代码
if __name__ == "__main__":
    test_json = '''
    {
        "title": "SQL Injection Vulnerability",
        "description": "This is a test SQL injection vulnerability",
        "vulnerability_id": "CVE-2024-TEST",
        "vulnerability_type": "sql injection"
    }
    '''
    test_result = startup_handler("CVE-2024-TEST", test_json)
    print(test_result)