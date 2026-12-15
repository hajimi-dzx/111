#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
批量处理所有Java项目，检查是否都能生成SARIF文件
"""
import os
import sys
import time
import subprocess
from datetime import datetime

# 添加项目根目录到Python路径
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from config import PROJECTS_DIR, OUT_DIR, DB_DIR, QL_DIR
from mylogger import get_logger

logger = get_logger()

def process_java_projects():
    """处理所有Java项目"""
    java_dir = os.path.join(PROJECTS_DIR, 'java')
    if not os.path.exists(java_dir):
        logger.error(f"Java目录不存在: {java_dir}")
        return
    
    # 获取所有Java项目
    projects = [d for d in os.listdir(java_dir) if os.path.isdir(os.path.join(java_dir, d))]
    total_projects = len(projects)
    
    logger.info(f"找到 {total_projects} 个Java项目")
    
    # 结果统计
    results = {
        'success': 0,
        'failed': 0,
        'total': total_projects,
        'details': []
    }
    
    # 开始处理
    start_time = time.time()
    
    for i, project in enumerate(projects, 1):
        logger.info(f"\n=== 处理项目 {i}/{total_projects}: {project} ===")
        
        try:
            # 清理之前的结果
            clean_results(project)
            
            # 直接导入并调用main.Process_one
            import main
            process_result = main.Process_one(project, 'java')
            
            # 检查SARIF文件
            sarif_exists = check_sarif_file(project)
            
            if sarif_exists:
                results['success'] += 1
                status = "✅ 成功"
            else:
                results['failed'] += 1
                status = "❌ 失败"
            
            results['details'].append({
                'project': project,
                'status': status,
                'sarif_exists': sarif_exists
            })
            
            logger.info(f"{status}: {project}, 处理结果: {process_result}")
            
        except Exception as e:
            import traceback
            error_traceback = traceback.format_exc()
            results['failed'] += 1
            results['details'].append({
                'project': project,
                'status': f"❌ 错误: {str(e)}",
                'sarif_exists': False
            })
            logger.error(f"处理 {project} 时出错: {e}")
            logger.error(f"错误堆栈: {error_traceback}")
        
        # 避免过度请求API
        if i < total_projects:
            time.sleep(2)
    
    # 计算总耗时
    end_time = time.time()
    duration = end_time - start_time
    
    # 生成报告
    generate_report(results, duration)

def clean_results(project):
    """清理之前的结果"""
    # 清理SARIF输出
    sarif_dir = os.path.join(OUT_DIR, 'java', project)
    if os.path.exists(sarif_dir):
        for file in os.listdir(sarif_dir):
            file_path = os.path.join(sarif_dir, file)
            if os.path.isfile(file_path):
                os.remove(file_path)
    
    # 清理数据库
    db_dir = os.path.join(DB_DIR, project)
    if os.path.exists(db_dir):
        for root, dirs, files in os.walk(db_dir, topdown=False):
            for file in files:
                os.remove(os.path.join(root, file))
            for dir in dirs:
                os.rmdir(os.path.join(root, dir))
        os.rmdir(db_dir)
    
    # 清理QL文件
    ql_file = os.path.join(QL_DIR, 'java', f'{project}.ql')
    if os.path.exists(ql_file):
        os.remove(ql_file)

def run_main_py(project):
    """运行main.py处理项目"""
    cmd = [
        sys.executable, '-c',
        f"import main; try: result = main.Process_one('{project}', 'java'); print(f'RESULT: {result}'); except Exception as e: print(f'ERROR: {e}'); import traceback; traceback.print_exc()"
    ]
    
    try:
        process = subprocess.run(
            cmd,
            cwd=os.path.dirname(os.path.abspath(__file__)),
            capture_output=True,
            text=True,
            timeout=300
        )
        
        # 检查输出
        if 'RESULT: True' in process.stdout:
            return True
        else:
            logger.warning(f"项目 {project} 处理输出: {process.stdout}")
            if process.stderr:
                logger.warning(f"项目 {project} 处理错误: {process.stderr}")
            # 检查是否有错误信息
            if 'ERROR:' in process.stdout:
                logger.error(f"项目 {project} 执行错误: {process.stdout}")
            return False
    except Exception as e:
        logger.error(f"运行main.py时出错: {e}")
        return False

def check_sarif_file(project):
    """检查SARIF文件是否生成"""
    sarif_file = os.path.join(OUT_DIR, 'java', project, f'{project}.sarif')
    return os.path.exists(sarif_file) and os.path.getsize(sarif_file) > 0

def generate_report(results, duration):
    """生成报告"""
    report_file = os.path.join(OUT_DIR, 'java', 'batch_process_report.txt')
    
    # 确保目录存在
    os.makedirs(os.path.dirname(report_file), exist_ok=True)
    
    with open(report_file, 'w', encoding='utf-8') as f:
        f.write(f"=== Java项目批量处理报告 ===\n")
        f.write(f"生成时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write(f"总项目数: {results['total']}\n")
        f.write(f"成功数: {results['success']}\n")
        f.write(f"失败数: {results['failed']}\n")
        f.write(f"成功率: {results['success'] / results['total'] * 100:.2f}%\n")
        f.write(f"总耗时: {duration:.2f} 秒\n\n")
        
        f.write("=== 详细结果 ===\n")
        for detail in results['details']:
            f.write(f"{detail['status']}: {detail['project']}\n")
    
    logger.info(f"报告已生成: {report_file}")
    logger.info(f"总项目数: {results['total']}")
    logger.info(f"成功数: {results['success']}")
    logger.info(f"失败数: {results['failed']}")
    logger.info(f"成功率: {results['success'] / results['total'] * 100:.2f}%")
    logger.info(f"总耗时: {duration:.2f} 秒")

if __name__ == '__main__':
    process_java_projects()
