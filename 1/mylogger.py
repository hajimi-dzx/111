# -*- coding: utf-8 -*-
"""
Created on Wed Sep 17 09:58:45 2025

@author: 84401
"""

import logging
import os
import sys
from datetime import datetime

LOGGER_OBJ = None #保证一个进程只有一个logger

def get_logger():
    global LOGGER_OBJ
    caller_script = os.path.splitext(os.path.basename(sys.argv[0]))[0]
    if not LOGGER_OBJ is None:
        return LOGGER_OBJ
    log_dir = "log"
    if not os.path.exists(log_dir):
        os.makedirs(log_dir)
    current_time = datetime.now().strftime("%Y%m%d_%H%M%S")
    log_filename = f"{log_dir}/{caller_script}_{current_time}.log"
    logger = logging.getLogger(caller_script)
    logger.setLevel(logging.DEBUG)  # 设置最低日志级别
    if logger.handlers:
        logger.handlers.clear()
    formatter = logging.Formatter(
        fmt='%(asctime)s - %(levelname)s - %(message)s',
        datefmt='%m-%d %H:%M:%S'
    )
    file_handler = logging.FileHandler(log_filename, encoding='utf-8')
    file_handler.setFormatter(formatter)
    file_handler.setLevel(logging.DEBUG)  # 文件记录所有级别日志
    
    # 创建控制台处理器并设置格式
    console_handler = logging.StreamHandler()
    console_handler.setFormatter(formatter)
    console_handler.setLevel(logging.DEBUG)  # 控制台只记录INFO及以上级别
    
    # 将处理器添加到logger
    logger.addHandler(file_handler)
    logger.addHandler(console_handler)
    
    LOGGER_OBJ = logger
    
    return logger

# 示例使用
if __name__ == "__main__":
    # 设置logger
    logger = get_logger()
    
    # 记录不同级别的日志
    logger.debug("这是一条调试信息")
    logger.info("这是一条普通信息")
    logger.warning("这是一条警告信息")
    logger.error("这是一条错误信息")
    logger.critical("这是一条严重错误信息")
    
    # 记录带有变量的信息
    user = "张三"
    action = "登录系统"
    logger.info(f"用户 {user} 执行了 {action} 操作")