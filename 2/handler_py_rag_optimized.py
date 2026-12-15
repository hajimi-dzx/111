# -*- coding: utf-8 -*-
"""
优化后的Python QL生成处理器
改进AI生成QL查询的准确性和可靠性
"""
from openai import OpenAI
from pathlib import Path
import os
from datetime import datetime
import re
import json
from typing import Optional, Dict, List

from config import PYTHON_KNOWLEDGE_DIR, API_KEY, THOUGHT_CHAIN_DIR

from mylogger import get_logger
from rag_system import get_rag_system

logger = get_logger()

# 漏洞类型到查询模块的映射
VULNERABILITY_TYPE_MAP = {
    'sql injection': {
        'module': 'semmle.python.security.dataflow.SqlInjectionQuery',
        'flow': 'SqlInjectionFlow',
        'cwe': 'CWE-089',
        'severity': 'error',
        'security_severity': '8.8'
    },
    'url redirection': {
        'module': 'semmle.python.security.dataflow.UrlRedirectQuery',
        'flow': 'UrlRedirectFlow',
        'cwe': 'CWE-601',
        'severity': 'error',
        'security_severity': '6.1'
    },
    'command injection': {
        'module': 'semmle.python.security.dataflow.CommandInjectionQuery',
        'flow': 'CommandInjectionFlow',
        'cwe': 'CWE-078',
        'severity': 'error',
        'security_severity': '9.8'
    },
    'code injection': {
        'module': 'semmle.python.security.dataflow.CodeInjectionQuery',
        'flow': 'CodeInjectionFlow',
        'cwe': 'CWE-094',
        'severity': 'error',
        'security_severity': '9.3'
    },
    'xss': {
        'module': 'semmle.python.security.dataflow.ReflectedXssQuery',
        'flow': 'ReflectedXssFlow',
        'cwe': 'CWE-079',
        'severity': 'error',
        'security_severity': '6.1'
    },
    'path injection': {
        'module': 'semmle.python.security.dataflow.PathInjectionQuery',
        'flow': 'PathInjectionFlow',
        'cwe': 'CWE-022',
        'severity': 'error',
        'security_severity': '7.5'
    },
    'ssrf': {
        'module': 'semmle.python.security.dataflow.ServerSideRequestForgeryQuery',
        'flow': 'ServerSideRequestForgeryFlow',
        'cwe': 'CWE-918',
        'severity': 'error',
        'security_severity': '8.2'
    },
    'unsafe deserialization': {
        'module': 'semmle.python.security.dataflow.UnsafeDeserializationQuery',
        'flow': 'UnsafeDeserializationFlow',
        'cwe': 'CWE-502',
        'severity': 'error',
        'security_severity': '9.8'
    },
    'ldap injection': {
        'module': 'semmle.python.security.dataflow.LdapInjectionQuery',
        'flow': 'LdapInjectionFlow',
        'cwe': 'CWE-090',
        'severity': 'error',
        'security_severity': '8.8'
    },
    'xpath injection': {
        'module': 'semmle.python.security.dataflow.XpathInjectionQuery',
        'flow': 'XpathInjectionFlow',
        'cwe': 'CWE-643',
        'severity': 'error',
        'security_severity': '7.5'
    },
    'xxe': {
        'module': 'semmle.python.security.dataflow.XxeQuery',
        'flow': 'XxeFlow',
        'cwe': 'CWE-611',
        'severity': 'error',
        'security_severity': '9.1'
    },
    'regex injection': {
        'module': 'semmle.python.security.dataflow.RegexInjectionQuery',
        'flow': 'RegexInjectionFlow',
        'cwe': 'CWE-1333',
        'severity': 'error',
        'security_severity': '7.5'
    },
    'log injection': {
        'module': 'semmle.python.security.dataflow.LogInjectionQuery',
        'flow': 'LogInjectionFlow',
        'cwe': 'CWE-117',
        'severity': 'warning',
        'security_severity': '5.3'
    },
    'nosql injection': {
        'module': 'semmle.python.security.dataflow.NoSqlInjectionQuery',
        'flow': 'NoSqlInjectionFlow',
        'cwe': 'CWE-943',
        'severity': 'error',
        'security_severity': '8.8'
    },
    'template injection': {
        'module': 'semmle.python.security.dataflow.TemplateInjectionQuery',
        'flow': 'TemplateInjectionFlow',
        'cwe': 'CWE-1336',
        'severity': 'error',
        'security_severity': '9.0'
    }
}

def _read_text_if_exists(path: Path) -> str:
    """安全读取文本文件，不存在或出错时返回空串。"""
    try:
        if path.is_file():
            return path.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        pass
    return ""

def _strip_code_fence(content: str) -> str:
    """把模型可能返回的 ``` / ```ql 代码块包裹去掉，只留下纯 ql 代码。"""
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
        for vuln_key, vuln_config in VULNERABILITY_TYPE_MAP.items():
            keywords = vuln_key.split()
            if all(keyword in all_text for keyword in keywords):
                logger.info(f"检测到漏洞类型: {vuln_key}")
                return vuln_config
        
        # 特殊处理
        if 'sql' in all_text and ('inject' in all_text or 'injection' in all_text):
            logger.info("检测到SQL注入漏洞")
            return VULNERABILITY_TYPE_MAP['sql injection']
        elif 'redirect' in all_text or 'redirection' in all_text:
            logger.info("检测到URL重定向漏洞")
            return VULNERABILITY_TYPE_MAP['url redirection']
        elif 'command' in all_text and ('inject' in all_text or 'injection' in all_text):
            logger.info("检测到命令注入漏洞")
            return VULNERABILITY_TYPE_MAP['command injection']
        elif 'xss' in all_text or 'cross-site scripting' in all_text:
            logger.info("检测到XSS漏洞")
            return VULNERABILITY_TYPE_MAP['xss']
        elif 'path' in all_text and ('traversal' in all_text or 'inject' in all_text):
            logger.info("检测到路径遍历漏洞")
            return VULNERABILITY_TYPE_MAP['path injection']
        
        logger.warning(f"未能识别具体漏洞类型，使用通用配置")
        return {
            'module': 'semmle.python.security.dataflow.SqlInjectionQuery',
            'flow': 'SqlInjectionFlow',
            'cwe': 'CWE-089',
            'severity': 'error',
            'security_severity': '8.8'
        }
    except Exception as e:
        logger.warning(f"推断漏洞类型失败: {e}，使用默认配置")
        return {
            'module': 'semmle.python.security.dataflow.SqlInjectionQuery',
            'flow': 'SqlInjectionFlow',
            'cwe': 'CWE-089',
            'severity': 'error',
            'security_severity': '8.8'
        }

def build_successful_example() -> str:
    """构建一个成功的QL查询示例"""
    return '''/**
 * @name URL redirection from remote source
 * @description URL redirection based on unvalidated user input
 *              may cause redirection to malicious web sites.
 * @kind path-problem
 * @problem.severity error
 * @security-severity 6.1
 * @id py/url-redirection
 * @tags security
 *       external/cwe/cwe-601
 * @precision high
 */

import python
import semmle.python.security.dataflow.UrlRedirectQuery
import UrlRedirectFlow::PathGraph

from UrlRedirectFlow::PathNode source, UrlRedirectFlow::PathNode sink
where UrlRedirectFlow::flowPath(source, sink)
select sink.getNode(), source, sink, "Untrusted URL redirection depends on a $@.", source.getNode(),
  "user-provided value"'''

def write_thought_record(cve_name, content):
    """向指定文件写入记录"""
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
    if 'import python' not in ql_content:
        errors.append("缺少 'import python'")
    
    # 检查select语句
    if 'select' not in ql_content.lower():
        errors.append("缺少 'select' 语句")
    
    # 检查是否使用了错误的模块名
    wrong_patterns = [
        'SqlInjectionFlow::PathNode',  # 应该是直接使用模块名
        'import SqlInjectionFlow',  # 应该是导入Query模块
    ]
    for pattern in wrong_patterns:
        if pattern in ql_content:
            errors.append(f"可能使用了错误的模块模式: {pattern}")
    
    if errors:
        return False, "; ".join(errors)
    return True, "语法检查通过"

def generate_ql_query(cve_name: str, json_data: Dict, vuln_config: Dict) -> str:
    """根据漏洞配置生成QL查询"""
    
    module_name = vuln_config['module']
    flow_name = vuln_config['flow']
    cwe = vuln_config['cwe']
    severity = vuln_config['severity']
    security_severity = vuln_config['security_severity']
    
    # 从JSON中提取信息
    title = json_data.get('title', 'Security Vulnerability')
    description = json_data.get('description', 'Potential security vulnerability detected')
    vuln_id = json_data.get('vulnerability_id', cve_name)
    
    # 构建QL查询
    ql_template = f'''/**
 * @name {title}
 * @description {description}
 * @kind path-problem
 * @problem.severity {severity}
 * @security-severity {security_severity}
 * @id py/{vuln_id.lower().replace(" ", "-").replace("_", "-")}
 * @tags security
 *       external/cwe/{cwe.lower()}
 * @precision high
 */

import python
import {module_name}
import {flow_name}::PathGraph

from {flow_name}::PathNode source, {flow_name}::PathNode sink
where {flow_name}::flowPath(source, sink)
select sink.getNode(), source, sink, "{description} from $@.", source.getNode(), "user input"'''
    
    return ql_template

def startup_handler(cve_name: str, json_str: str) -> str:
    """优化的启动处理器，生成高质量的QL查询"""
    try:
        # 解析JSON
        json_data = json.loads(json_str)
        
        # 推断漏洞类型和配置
        vuln_config = infer_vulnerability_type(json_str)
        
        logger.info(f"为 {cve_name} 生成QL查询，漏洞类型: {vuln_config.get('flow', 'Unknown')}")
        
        # 生成QL查询
        ql_query = generate_ql_query(cve_name, json_data, vuln_config)
        
        # 验证生成的QL代码
        is_valid, validation_msg = validate_ql_syntax(ql_query)
        if not is_valid:
            logger.warning(f"QL语法验证失败: {validation_msg}")
            # 尝试使用AI修复
            return ai_fix_handler(cve_name, json_str, ql_query, validation_msg)
        
        logger.info(f"成功生成QL查询: {len(ql_query)} 字符")
        write_thought_record(cve_name, f"生成的QL查询:\n{ql_query}")
        
        return ql_query
        
    except Exception as e:
        logger.error(f"生成Python的QL报错：{e}")
        # 如果生成失败，回退到AI生成
        return ai_fallback_handler(cve_name, json_str)

def ai_fallback_handler(cve_name: str, json_str: str) -> str:
    """当模板生成失败时，使用AI生成"""
    try:
        client = OpenAI(
            api_key=API_KEY,
            base_url="https://api.deepseek.com",
        )
        
        vuln_config = infer_vulnerability_type(json_str)
        
        system_prompt = (
            "You are an expert in Python security and CodeQL. "
            "Generate a valid CodeQL query for Python security analysis. "
            "Output ONLY the .ql file content, no explanations."
        )
        
        user_prompt = f'''Generate a CodeQL query for Python to detect security vulnerabilities.

Use this exact format:

/**
 * @name [Vulnerability Name]
 * @description [Description]
 * @kind path-problem
 * @problem.severity error
 * @security-severity [severity]
 * @id py/[vulnerability-id]
 * @tags security
 *       external/cwe/[CWE-ID]
 * @precision high
 */

import python
import {vuln_config['module']}
import {vuln_config['flow']}::PathGraph

from {vuln_config['flow']}::PathNode source, {vuln_config['flow']}::PathNode sink
where {vuln_config['flow']}::flowPath(source, sink)
select sink.getNode(), source, sink, "[Description] from $@.", source.getNode(), "user input"

Vulnerability information:
{json_str}

Output ONLY the complete .ql file content.'''
        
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
        
        system_prompt = (
            "You are an expert in Python security and CodeQL. "
            "Fix the provided CodeQL query to make it valid and runnable. "
            "Output ONLY the corrected .ql file content, no explanations."
        )
        
        user_prompt = f'''Fix this CodeQL query. The query has the following errors:
{error_msg}

Current query:
{ql_content}

Use this correct format as reference:

import python
import {vuln_config['module']}
import {vuln_config['flow']}::PathGraph

from {vuln_config['flow']}::PathNode source, {vuln_config['flow']}::PathNode sink
where {vuln_config['flow']}::flowPath(source, sink)
select sink.getNode(), source, sink, "Description from $@.", source.getNode(), "user input"

Output ONLY the complete corrected .ql file content.'''
        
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
        logger.info(f"修复 {cve_name} 的QL查询，错误: {error_msg[:100]}...")
        
        # 首先尝试使用AI修复
        fixed_query = ai_fix_handler(cve_name, json_str, ql_content, error_msg)
        
        # 验证修复后的代码
        is_valid, validation_msg = validate_ql_syntax(fixed_query)
        if is_valid:
            logger.info("修复成功")
            return fixed_query
        
        # 如果AI修复失败，重新生成
        logger.warning("AI修复失败，重新生成查询")
        return startup_handler(cve_name, json_str)
        
    except Exception as e:
        logger.error(f"调整处理器失败: {e}")
        return ""

if __name__ == '__main__':
    # 测试
    test_json = '''{
        "vulnerability_id": "CVE-2024-TEST",
        "title": "SQL Injection in Login Form",
        "description": "SQL injection vulnerability in login form allows attackers to bypass authentication",
        "vulnerability_type": "SQL Injection",
        "severity": "High"
    }'''
    result = startup_handler("CVE-2024-TEST", test_json)
    print(result)
