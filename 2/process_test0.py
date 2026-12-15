#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
处理test0项目的脚本
"""
import sys
sys.path.insert(0, '/home/ubuntu/Desktop/传输缓冲区/传输缓冲区/2')

from main import Process_one

if __name__ == '__main__':
    print("开始处理test0项目...")
    result = Process_one('test0', 'python')
    if result:
        print("test0项目处理成功！")
    else:
        print("test0项目处理失败！")
