# -*- coding: utf-8 -*-
"""
Created on Tue Oct 28 19:18:25 2025

@author: 84401
"""

from openai import OpenAI
import json
import os
from datetime import datetime
import shutil
from pathlib import Path

API_KEY = 'sk-e776effdad0e4c2ebc6ff4a161173ddb'

def sarif_process(sarif_file):
    with open(sarif_file, 'r', encoding='utf-8') as f:
        sarif_data = json.load(f)
    #转换，提取最多的三个
    all_thread_flows = []
    for run in sarif_data.get('runs', []):
        for result in run.get('results', []):
            for code_flow in result.get('codeFlows', []):
                for thread_flow in code_flow.get('threadFlows', []):
                    # 提取 threadFlow 中的 locations 信息
                    locations = thread_flow.get('locations', [])
                
                    all_thread_flows.append(locations)
    all_thread_flows.sort(key=len, reverse=True)
    threadflows_list =  all_thread_flows[:3]
    #然后直接精准提取内容，不搞大模型那一套
    result = {
        "dataFlowPath": {
            "threadFlows": []
        }
    }
    
    for threadflow_index, threadflow in enumerate(threadflows_list):
        threadflow_data = {
            "steps": []
        }
        
        for step_index, location_data in enumerate(threadflow, 1):
            location = location_data.get('location', {})
            physical_location = location.get('physicalLocation', {})
            artifact_location = physical_location.get('artifactLocation', {})
            region = physical_location.get('region', {})
            message = location.get('message', {})
            
            # 确定节点类型
            if step_index == 1:
                node_type = "Source"
            elif step_index == len(threadflow):
                node_type = "Sink"
            else:
                node_type = "Intermediate"
            
            step_info = {
                "stepNumber": step_index,
                "location": {
                    "file": artifact_location.get('uri', ''),
                    "startLine": region.get('startLine'),
                    "startColumn": region.get('startColumn'),
                    "endColumn": region.get('endColumn'),
                    "description": message.get('text', ''),
                    "nodeType": node_type
                }
            }
            
            # 添加可选的endLine
            if region.get('endLine'):
                step_info["location"]["endLine"] = region.get('endLine')
            
            threadflow_data["steps"].append(step_info)
        
        result["dataFlowPath"]["threadFlows"].append(threadflow_data)
    
    return result
def ai_process(json_file):
    prompt = """
    现在我将给你一个json格式的结果文件的内容，这个结果来自于一个ql查询。
    这个查询对源码进行污点分析，给出了若干条污点路径。
    但是，json文件格式不固定。已知可能出现标准sarif格式内容，也可能出现简单的自定义内容，需要你按照实际情况分析。
    
    最终需要你从中提取出格式化的污点传播路径，用json表示。
    污点传播路径的模板如下：
    {
      "dataFlowPath": {
        "threadFlows": [
          {
            "steps": [
              {
                "stepNumber": 1,
                "location": {
                  "file": "langroid/agent/special/table_chat_agent.py",
                  "startLine": 206,
                  "startColumn": 17,
                  "endColumn": 31,
                  "description": "ControlFlowMode for Attribute",
                  "nodeType": "Source"
                }
              },
              {
                "stepNumber": 2,
                "location": {
                  "file": "langroid/agent/special/table_chat_agent.py",
                  "startLine": 206,
                  "startColumn": 9,
                  "endColumn": 14,
                  "description": "ControlFlowMode for exprn",
                  "nodeType": "Intermediate"
                }
              },
              {
                "stepNumber": 3,
                "location": {
                  "file": "langroid/agent/special/table_chat_agent.py",
                  "startLine": 218,
                  "startColumn": 32,
                  "endColumn": 37,
                  "description": "ControlFlowMode for exprn",
                  "nodeType": "Sink"
                }
              }
            ]
          }
        ]
      }
    }
    
    其中各字段名称固定不变。你需要填充threadFlows和steps，每个污点流放进threadFlows，每个污点路径点放进steps。
    提取结果内容里面的file、startLine、startColumn、endColumn、nodeType等信息
    此外，file是相对路径，然而我给出的内容可能包含无关的绝对路径，需要你自行处理。
    
    如果你认为我提供的内容不足以使你完成这项任务，或者其中会出现差错，将结果返回为空（{}）

    """
    with open(json_file, 'r', encoding='utf-8') as f:
        result_content = f.read()
    client = OpenAI(api_key=API_KEY, base_url="https://api.deepseek.com")
    
    response = client.chat.completions.create(
        model="deepseek-chat",
        messages=[
            {"role": "system", "content": "你是一个网络安全方面的专家"},
            {"role": "user", "content": prompt},
            #{"role": "user", "content": f"这是ql文件的内容：{ql_content}"},
            {"role": "user", "content": f"这是结果文件的内容：{result_content}"},
        ],
        response_format={
        'type': 'json_object'
        },
        temperature=0.7,
        stream=False
    )
    result = json.loads(response.choices[0].message.content)
    
    
    assert(type(result) == dict)
    flows = result["dataFlowPath"]["threadFlows"]
    top_flows = sorted(flows, key=lambda x: len(x["steps"]), reverse=True)[:3]
    
    return {
        "dataFlowPath": {
            "threadFlows": top_flows
        }
    }

def process_files(input_dir, output_dir):
    input_path = Path(input_dir)
    output_path = Path(output_dir)

    output_path.mkdir(parents=True, exist_ok=True)
    
    # 遍历编程语言文件夹
    for lang_dir in input_path.iterdir():
        if not lang_dir.is_dir():
            continue
            
        print(f"处理语言: {lang_dir.name}")
        # 遍历 CVE 文件夹
        for cve_dir in lang_dir.iterdir():
            if not cve_dir.is_dir():
                continue
            cve_name = cve_dir.name
            print(f"  处理 CVE: {cve_name}")
            
            # 查找 QL 文件和 JSON/SARIF 文件
            ql_file = None
            result_file = None
            
            for file_path in cve_dir.iterdir():
                if file_path.suffix == '.ql':
                    ql_file = file_path
                elif file_path.suffix in ['.json', '.sarif']:
                    result_file = file_path
            
            if not ql_file:
                print(f"{cve_name}: 未找到 QL 文件")
                continue
                
            if not result_file:
                print(f"{cve_name}: 未找到 JSON/SARIF 文件")
                continue
            
            # 为每个 CVE 创建输出目录
            cve_output_dir = output_path / cve_name
            cve_output_dir.mkdir(parents=True, exist_ok=True)
            try:
                target = cve_output_dir / f"{cve_name}.ql"
                shutil.copy2(ql_file, target)
                print(f"    已复制 QL 文件: {ql_file} -> {target}")
            except Exception as e:
                print(f"{cve_name}: 复制 QL 文件失败 - {str(e)}")
                continue
            try:
                if result_file.suffix == '.sarif':
                    processed_data = sarif_process(result_file)
                else:
                    processed_data = ai_process(result_file)
                
                # 保存处理结果
                output_json_file = cve_output_dir / f"{cve_name}.json"
                with open(output_json_file, 'w', encoding='utf-8') as f:
                    json.dump(processed_data, f, indent=2, ensure_ascii=False)
                
                print(f"    已处理并保存: {result_file} -> {output_json_file} (processor: {'sarif_process' if result_file.suffix == '.sarif' else 'ai_process'})")
                
            except json.JSONDecodeError as e:
                print(f"{cve_name}: JSON 解析错误 - {result_file.name} - {str(e)}")
            except Exception as e:
                print(f"{cve_name}: 处理文件失败 - {result_file.name} - {str(e)}")

def main():
    """
    主函数 - 配置输入输出路径并开始处理
    """
    # 配置路径
    input_directory = "sarif_output"  # 修改为您的输入文件夹路径
    output_directory = "processed_results_2"  # 修改为您的输出文件夹路径
    
    # 检查输入目录是否存在
    if not os.path.exists(input_directory):
        print(f"错误: 输入目录 '{input_directory}' 不存在")
        return

    print("开始处理文件...")
    process_files(input_directory, output_directory)

if __name__ == "__main__":
    main()
