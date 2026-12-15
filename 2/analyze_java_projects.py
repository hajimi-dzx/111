#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
分析Java项目处理状态
"""
import os
import sys

# 添加项目根目录到Python路径
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from config import PROJECTS_DIR, OUT_DIR

JAVA_DIR = os.path.join(PROJECTS_DIR, 'java')
SARIF_DIR = os.path.join(OUT_DIR, 'java')

def analyze_java_projects():
    """分析Java项目处理状态"""
    print("=== Java项目处理状态分析 ===")
    print()
    
    # 检查Java目录是否存在
    if not os.path.exists(JAVA_DIR):
        print(f"❌ Java目录不存在: {JAVA_DIR}")
        return
    
    # 获取所有Java项目
    projects = [d for d in os.listdir(JAVA_DIR) if os.path.isdir(os.path.join(JAVA_DIR, d))]
    total_projects = len(projects)
    
    print(f"找到 {total_projects} 个Java项目")
    print()
    
    # 统计结果
    success_count = 0
    failed_count = 0
    
    # 分析每个项目
    for project in projects:
        # 检查SARIF文件
        sarif_file = os.path.join(SARIF_DIR, project, f'{project}.sarif')
        ql_file = os.path.join(SARIF_DIR, project, f'{project}.ql')
        
        if os.path.exists(sarif_file) and os.path.getsize(sarif_file) > 0:
            print(f"✅ {project}: SARIF文件已生成")
            success_count += 1
        else:
            print(f"❌ {project}: SARIF文件未生成")
            failed_count += 1
        
        # 检查QL文件
        if os.path.exists(ql_file) and os.path.getsize(ql_file) > 0:
            print(f"   QL文件已生成: {ql_file}")
        else:
            print(f"   QL文件未生成: {ql_file}")
        
        print()
    
    # 输出统计结果
    print("=== 统计结果 ===")
    print(f"总项目数: {total_projects}")
    print(f"成功数: {success_count}")
    print(f"失败数: {failed_count}")
    print(f"成功率: {success_count / total_projects * 100:.2f}%")
    
    # 检查失败的项目
    if failed_count > 0:
        print()
        print("=== 失败项目列表 ===")
        for project in projects:
            sarif_file = os.path.join(SARIF_DIR, project, f'{project}.sarif')
            if not (os.path.exists(sarif_file) and os.path.getsize(sarif_file) > 0):
                print(f"- {project}")

if __name__ == '__main__':
    analyze_java_projects()
