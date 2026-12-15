#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
用main.py批量处理Java CVE项目
"""

import os
import sys
import time
from main import Process_one
from mylogger import get_logger

logger = get_logger()

PROJECTS_DIR = '../qwb_targets1'
SARIF_DIR = '../sarif_output'

def process_java_cves():
    """
    处理所有Java CVE项目
    """
    java_dir = os.path.join(PROJECTS_DIR, 'java')
    
    # 获取所有CVE目录
    cve_folders = []
    for cve_folder in os.listdir(java_dir):
        cve_path = os.path.join(java_dir, cve_folder)
        if os.path.isdir(cve_path) and cve_folder.startswith('CVE-'):
            cve_folders.append(cve_folder)
    
    cve_folders.sort()
    
    logger.info(f"找到 {len(cve_folders)} 个Java CVE项目")
    
    # 统计
    total_processed = 0
    total_success = 0
    total_failed = 0
    
    # 处理每个CVE项目
    for i, cve_name in enumerate(cve_folders, 1):
        logger.info(f"\n[{i}/{len(cve_folders)}] 处理: {cve_name}")
        
        try:
            # 调用main.py的Process_one函数
            result = Process_one(cve_name, 'java')
            total_processed += 1
            
            if result:
                logger.info(f"✓ 成功: {cve_name}")
                total_success += 1
            else:
                logger.warning(f"✗ 失败: {cve_name}")
                total_failed += 1
        except Exception as e:
            logger.error(f"✗ 异常: {cve_name} - {e}")
            total_failed += 1
        
        # 添加延迟，避免API调用过快
        if i < len(cve_folders):
            time.sleep(1)
    
    # 输出统计
    logger.info(f"\n{'='*60}")
    logger.info(f"处理完成！")
    logger.info(f"总数: {total_processed}")
    logger.info(f"成功: {total_success}")
    logger.info(f"失败: {total_failed}")
    logger.info(f"{'='*60}")
    
    return total_success, total_failed

if __name__ == '__main__':
    process_java_cves()
