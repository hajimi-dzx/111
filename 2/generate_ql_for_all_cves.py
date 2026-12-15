#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
为所有缺少QL文件的CVE项目生成QL查询
"""

import os
import sys
from handler_java import startup_handler
from handler_c import startup_handler as Cstartup_handler
from handler_py_rag import startup_handler as PYstartup_handler
from mylogger import get_logger

logger = get_logger()

PROJECTS_DIR = '../qwb_targets1'
PRODUCT_DIR = './product_ql'

def generate_ql_for_cve(cve_name, language):
    """
    为指定的CVE项目生成QL查询
    
    Args:
        cve_name: CVE编号
        language: 编程语言 (c, java, python)
    
    Returns:
        生成的QL内容，失败返回None
    """
    # 读取JSON文件
    json_file = os.path.join(PROJECTS_DIR, language, cve_name, f"{cve_name}.json")
    
    if not os.path.exists(json_file):
        logger.error(f"JSON文件不存在: {json_file}")
        return None
    
    with open(json_file, 'r', encoding='utf-8') as f:
        json_content = f.read()
    
    # 根据语言调用相应的handler
    try:
        if language == 'python':
            ql_content = PYstartup_handler(cve_name, json_content)
        elif language == 'c':
            ql_content = Cstartup_handler(cve_name, json_content)
        elif language == 'java':
            ql_content = startup_handler(cve_name, json_content)
        else:
            logger.error(f"不支持的语言: {language}")
            return None
        
        if not ql_content:
            logger.error(f"AI生成失败: {cve_name} ({language})")
            return None
        
        return ql_content
    except Exception as e:
        logger.error(f"生成QL时出错 {cve_name} ({language}): {e}")
        return None

def main():
    """
    主函数：为所有缺少QL文件的CVE项目生成QL查询
    """
    # 获取所有语言目录
    languages = []
    for lang_folder in os.listdir(PROJECTS_DIR):
        lang_path = os.path.join(PROJECTS_DIR, lang_folder)
        if os.path.isdir(lang_path) and not lang_folder.startswith('.'):
            languages.append(lang_folder)
    
    logger.info(f"找到语言目录: {languages}")
    
    # 统计
    total_generated = 0
    total_failed = 0
    
    # 为每个语言处理CVE项目
    for language in languages:
        lang_dir = os.path.join(PROJECTS_DIR, language)
        
        # 获取所有CVE目录
        cve_folders = []
        for cve_folder in os.listdir(lang_dir):
            cve_path = os.path.join(lang_dir, cve_folder)
            if os.path.isdir(cve_path) and cve_folder.startswith('CVE-'):
                cve_folders.append(cve_folder)
        
        cve_folders.sort()
        logger.info(f"\n处理 {language} 语言，共 {len(cve_folders)} 个CVE项目")
        
        # 为每个CVE项目生成QL
        for cve_name in cve_folders:
            # 检查是否已有QL文件
            ql_file = os.path.join(PRODUCT_DIR, f"{cve_name}.ql")
            
            if os.path.exists(ql_file):
                logger.info(f"✓ 已存在QL文件: {cve_name} ({language})")
                continue
            
            # 生成QL
            logger.info(f"生成QL文件: {cve_name} ({language})")
            ql_content = generate_ql_for_cve(cve_name, language)
            
            if ql_content:
                # 保存QL文件
                try:
                    with open(ql_file, 'w', encoding='utf-8') as f:
                        f.write(ql_content)
                    logger.info(f"✓ 成功生成QL文件: {cve_name} ({language})")
                    total_generated += 1
                except Exception as e:
                    logger.error(f"✗ 保存QL文件失败 {cve_name}: {e}")
                    total_failed += 1
            else:
                logger.error(f"✗ 生成QL文件失败: {cve_name} ({language})")
                total_failed += 1
    
    # 输出统计
    logger.info(f"\n{'='*60}")
    logger.info(f"生成完成！")
    logger.info(f"成功: {total_generated}")
    logger.info(f"失败: {total_failed}")
    logger.info(f"{'='*60}")

if __name__ == '__main__':
    main()
