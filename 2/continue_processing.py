#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
继续处理剩余的Java CVE项目
"""

import os
import sys
import time
from main import Process_one
from mylogger import get_logger

logger = get_logger()

PROJECTS_DIR = '../qwb_targets1'
SARIF_DIR = '../sarif_output'

def get_unprocessed_cves():
    """
    获取未处理的Java CVE项目
    
    Returns:
        未处理的CVE列表
    """
    java_dir = os.path.join(PROJECTS_DIR, 'java')
    sarif_dir = os.path.join(SARIF_DIR, 'java')
    
    # 获取所有Java CVE项目
    all_cves = []
    for item in os.listdir(java_dir):
        item_path = os.path.join(java_dir, item)
        if os.path.isdir(item_path) and item.startswith('CVE-'):
            all_cves.append(item)
    
    all_cves.sort()
    
    # 获取已处理的CVE项目
    processed_cves = []
    if os.path.exists(sarif_dir):
        for item in os.listdir(sarif_dir):
            item_path = os.path.join(sarif_dir, item)
            if os.path.isdir(item_path) and item.startswith('CVE-'):
                processed_cves.append(item)
    
    # 计算未处理的CVE项目
    unprocessed_cves = [cve for cve in all_cves if cve not in processed_cves]
    
    return unprocessed_cves

def process_remaining_java_cves():
    """
    处理剩余的Java CVE项目
    """
    unprocessed_cves = get_unprocessed_cves()
    
    logger.info(f"找到 {len(unprocessed_cves)} 个未处理的Java CVE项目")
    
    if not unprocessed_cves:
        logger.info("所有Java CVE项目都已处理")
        return
    
    # 统计
    total_processed = 0
    total_success = 0
    total_failed = 0
    
    # 处理每个未处理的CVE项目
    for i, cve_name in enumerate(unprocessed_cves, 1):
        logger.info(f"\n[{i}/{len(unprocessed_cves)}] 处理: {cve_name}")
        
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
        if i < len(unprocessed_cves):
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
    process_remaining_java_cves()
