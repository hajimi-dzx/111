# -*- coding: utf-8 -*-
"""
Created on Thu Oct 30 09:44:21 2025

@author: 84401
"""

import asyncio
import sys
from agno.agent import Agent
from agno.models.deepseek import DeepSeek
from agno.tools.mcp import MCPTools
import re
import json
import os
import hashlib
import subprocess
import time
import shutil
from collections import Counter

from mylogger import get_logger
from config import *

GLOBAL_PROMPT = """
您是一个专业的计算机安全领域专家，帮助用户查询漏洞相关的仓库和更新。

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

logger = get_logger()

def del_path_and_warn(path):
    if not os.path.exists(path):
        return False
    if os.path.isfile(path):
        os.remove(path)
        logger.warning(f"文件存在，删除文件：{path}")
    else:
        shutil.rmtree(path)
        logger.warning(f"目录存在，删除目录：{path}")
    return True

def del_path_no_warn(path):
    if not os.path.exists(path):
        return False
    if os.path.isfile(path):
        os.remove(path)
    else:
        shutil.rmtree(path)
    logger.info(f"成功删除{path}")
    return True

def set_cache(cache_file, key, value):
    try:
        content = {}
        if os.path.isfile(cache_file):
            with open(cache_file, 'r') as f:
                content = json.load(f)
        content[key] = value
        #小巧思：防止dump出错导致内容消失，先dump成字符串再写入
        data = json.dumps(content)
        with open(cache_file, 'w') as f:
            f.write(data)
        logger.debug(f"缓存保存成功，文件{cache_file}，键{key}，值{value}")
        return True
    except Exception as e:
        logger.warning(f"缓存保存失败，错误：{e}")
        return False

def get_cache(cache_file, key):
    try:
        with open(cache_file, 'r') as f:
            content = json.load(f)
        return content[key]
    except Exception as e:
        return None

def extract_json(text):
    json_object_pattern = r'\{[^{}]*?(?:\{[^{}]*\}[^{}]*?)*\}'
    json_array_pattern = r'\[[^\[\]]*?(?:\[[^\[\]]*\][^\[\]]*?)*\]'

    combined_pattern = f'({json_object_pattern}|{json_array_pattern})'
    matches = re.findall(combined_pattern, text, re.DOTALL)

    results = []
    for match in matches:
        try:
            a = json.loads(match)
            results.append(a)
        except:
            continue
    assert len(results) == 1, f"提取了数量为{len(results)}的json"
    return results[0]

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

def try_build_repo(url, commit):
    #给定url和commit
    #尝试在tmp目录下创建一个repo并回退
    #成功就保留并存下一个缓存，不成功说明这个url+commit的组合有问题，在这里把tmp下对应的目录删除

    #返回临时目录和这次提交的hash
    obj = hashlib.md5()
    obj.update((url+commit).encode())
    repo_hash = obj.hexdigest()
    temp_dir = os.path.join(TEMP_DIR, repo_hash)
    
    logger.info(f"测试仓库：{url} - {commit}, 文件夹：{temp_dir}")
    
    #cache设置——防止无意义的重复访问
    result = get_cache(REPO_CACHE_FILE, repo_hash)
    if result:
        logger.info(f"命中CACHE，直接返回结果：{result}")
        return result
    
    del_path_and_warn(temp_dir)
    try:
        clone_cmd = ['git', 'clone', '--quiet', url, temp_dir]
        result = subprocess.run(clone_cmd, capture_output=True, text=True, timeout=300)
        if result.returncode != 0:
            logger.error(f"克隆失败: {result.stderr}, 命令： {' '.join(clone_cmd)}")
            del_path_no_warn(temp_dir)
            return None, None
        reset_cmd = ['git', 'reset', '--hard', f"{commit}~1"]
        result = subprocess.run(reset_cmd, cwd=temp_dir, capture_output=True, text=True, timeout=60)
        
        if result.returncode != 0:
            logger.error(f"切换commit失败: {result.stderr}, 命令： {' '.join(reset_cmd)}")
            del_path_no_warn(temp_dir)
            return None, None
        
        # 获取完整的commit hash
        hash_cmd = ['git', 'rev-parse', 'HEAD']
        result = subprocess.run(hash_cmd, cwd=temp_dir, capture_output=True, text=True, timeout=30)
        
        if result.returncode == 0:
            full_hash = result.stdout.strip()
            set_cache(REPO_CACHE_FILE, repo_hash, (temp_dir, full_hash))
            logger.info("校验成功！")
            return temp_dir, full_hash
        else:
            logger.error(f"获取commit hash失败: {result.stderr}")
            del_path_no_warn(temp_dir)
            return None, None
    except Exception as e:
        logger.error(f"仓库校验未知错误：{e}")
        del_path_no_warn(temp_dir)
        return None, None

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
    

def get_repo(cve, target_dir, additional_msg = None):
    #这个函数通过给定cve编号尝试去寻找对应的仓库并回退到漏洞前那个版本
    #循环尝试若干次
    
    datas = []
    for i in range(REPO_ATTEMPT_COUNT):
        logger.info(f"{cve} - 第{i+1}次尝试...")
        open_chrome(PROXY_SERVER)
        time.sleep(5)
        try:
            prompt = f"CVE编号：{cve}"
            if additional_msg:
                prompt += f"，额外信息：{additional_msg}"
            result = query_mcp_server(prompt)
            logger.info(f"MCP响应：{result}")
            data = extract_json(result)
            assert data.get("url") and data.get("commit"), "MCP数据不全"
            datas.append(data)
        except Exception as e:
            logger.error(f"出错，原因：{e}")
        kill_all_chrome()
        time.sleep(3)
    
    #现在保证datas里面数据是全的了，现在为每一个datas尝试克隆并回退
    
    results = []
    for data in datas:
        url = data['url']
        commit = data['commit']
        temp_dir, pre_full_commit_hash = try_build_repo(url, commit)
        if temp_dir is not None and pre_full_commit_hash is not None:
            results.append((temp_dir, pre_full_commit_hash, commit))
    
    if len(results) == 0:
        logger.warning("没有找到任何可用的仓库和commit")
        return False     
    hash_counter = Counter(pre_full_commit_hash for _, pre_full_commit_hash, _ in results)

    # 找到出现次数最多的hash
    most_common_pre_hash, count = hash_counter.most_common(1)[0]
    
    logger.info(f"最常见的前一个提交记录：{most_common_pre_hash}，出现次数{count}")
    if count == 1:
        logger.warning(f"因置信度不足而放弃")
        return False
    
    
    final_dir = None
    final_pre_commit = None
    final_after_commit = None
    for temp_dir, pre_full_commit_hash, commit in results:
        if pre_full_commit_hash == most_common_pre_hash:
            final_dir = temp_dir
            final_pre_commit = pre_full_commit_hash
            final_after_commit = commit
            break
    
    del_path_and_warn(target_dir)
    target_repo_dir = os.path.join(target_dir, "repo")
    os.makedirs(target_repo_dir)
    shutil.copytree(temp_dir, target_repo_dir, dirs_exist_ok=True)
    reset_cmd = ['git', 'diff', final_pre_commit, final_after_commit]
    result = subprocess.run(reset_cmd, cwd=target_repo_dir, capture_output=True, text=True, timeout=60)
    if result.returncode != 0:
        logger.error(f"生成diff失败: {result.stderr}, 命令： {' '.join(reset_cmd)}")
        del_path_no_warn(target_dir)
        return False
    else:
        target_diff_file = os.path.join(target_dir, 'changes.diff')
        with open(target_diff_file, "w", encoding="utf-8") as f:
            f.write(result.stdout)
        logger.info(f"保存成功！仓库与diff保存于：{target_dir}")
        return True


    

    
if __name__ == "__main__":
    get_repo("CVE-2024-10940","test")
    
