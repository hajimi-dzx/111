#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
处理C语言项目的脚本
"""
import sys
sys.path.insert(0, '/home/ubuntu/Desktop/传输缓冲区/传输缓冲区/2')

from main import Process_one

if __name__ == '__main__':
    # 处理C语言项目
    c_projects = ['CVE-2000-0973', 'CVE-2014-0160', 'CVE-2020-0093']
    
    for project in c_projects:
        print(f"开始处理C语言项目：{project}...")
        result = Process_one(project, 'c')
        if result:
            print(f"{project} 项目处理成功！")
        else:
            print(f"{project} 项目处理失败！")
        print("=" * 60)
