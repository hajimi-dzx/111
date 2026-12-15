# -*- coding: utf-8 -*-
"""
Created on Mon Oct 20 08:58:25 2025

@author: 84401
"""
import platform
import os

API_KEY = "sk-cb398852acba405389cd8e298fb73a67"

CODE_QL_PATH = r"/usr/bin/codeql"          #codeql二进制存放处

IS_WINDOWS = platform.system() == "Windows"  #用于Popen参数

OVERWRITE = True                              #数据库存在时是否重写

PROJECTS_DIR = '../qwb_targets1/c'    #输入的，需要校验一下是不是存在

OUT_DIR = '../sarif_output'                        #最终输出结果（）

DB_DIR = './codeql_db'

QL_DIR = './queries'

PRODUCT_DIR = './product_ql'  #预制菜

AI_ATTEMPT_COUNT = 5

THOUGHT_CHAIN_DIR = './thought_chain'

PYTHON_KNOWLEDGE_DIR = './python_knowledge'



assert os.path.isdir(PROJECTS_DIR), f"输入文件夹{PROJECTS_DIR}不存在！"
os.makedirs(OUT_DIR, exist_ok=True)
os.makedirs(DB_DIR, exist_ok=True)
os.makedirs(PRODUCT_DIR, exist_ok=True)
os.makedirs(THOUGHT_CHAIN_DIR, exist_ok=True)
