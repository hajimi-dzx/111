# -*- coding: utf-8 -*-
"""
Created on Mon Oct 20 12:16:25 2025

@author: 84401
"""
from codeql import CodeQLInterface
import os
from config import OVERWRITE, PROJECTS_DIR, DB_DIR, OUT_DIR, AI_ATTEMPT_COUNT, QL_DIR , PRODUCT_DIR
from mylogger import get_logger

from handler_py_rag_optimized import startup_handler as PYstartup_handler, adjust_handler as PYadjust_handler
from handler_c import startup_handler as Cstartup_handler, adjust_handler as Cadjust_handler
from handler_java_rag import startup_handler as Javastartup_handler, adjust_handler as Javaadjust_handler
import shutil

logger = get_logger()

def ai_api_ask(cve_name, language, json_content):
    '''
    这里补全第一次问大模型的结果
    返回一个ql文本
    需要自行处理报错，外面认为这是不会出错的。报错的话返回空字符串也行
    '''
    product_ql = check_product(cve_name)
    if product_ql:
        # C和Java语言直接使用预制文件
        if language == 'c' or language == 'java':
            logger.info(f"使用预制文件：{cve_name} ({language})")
            return product_ql
        # Python语言如果有预制文件也使用
        if language == 'python':
            logger.info(f"使用预制文件：{cve_name} (python)")
            return product_ql
    # 没有预制文件时使用AI生成
    if language == 'python':
        logger.info(f"使用AI生成：{cve_name} (python)")
        return PYstartup_handler(cve_name, json_content)
    elif language == 'c':
        logger.info(f"使用AI生成：{cve_name} (c)")
        return Cstartup_handler(cve_name, json_content)
    elif language == 'java':
        logger.info(f"使用AI生成：{cve_name} (java)")
        return Javastartup_handler(cve_name, json_content)
    else:
        logger.warning(f"不支持的编程语言：{language}")
        return ""

def ai_api_feedback(cve_name, language, json_content, ql_content, error_msg):
    '''
    这里补全第二次问大模型的结果，
    返回一个ql文本
    需要自行处理报错，外面认为这是不会出错的。报错的话返回空字符串也行
    '''
    if language == 'python':
        return PYadjust_handler(cve_name, json_content, ql_content, error_msg)
    elif language == 'c':
        return Cadjust_handler(cve_name, json_content, ql_content, error_msg)
    elif language == 'java':
        return Javaadjust_handler(cve_name, json_content, ql_content, error_msg)
    else:
        logger.warning(f"不支持的编程语言：{language}")
        return ""

def del_path_no_warn(path):
    if not os.path.exists(path):
        return False
    if os.path.isfile(path):
        os.remove(path)
    else:
        shutil.rmtree(path)
    logger.info(f"成功删除：{path}")
    return True

def check_path(path, ptype = 'dir'):
    if ptype == 'dir':
        if not os.path.isdir(path):
            logger.error(f"文件夹 {path} 不存在！")
            return False
        else:
            return True
    elif ptype == 'file':
        if not os.path.isfile(path):
            logger.error(f"文件 {path} 不存在！")
            return False
        else:
            return True
    else:
        if not os.path.exists(path):
            logger.error(f"路径 {path} 不存在！")
            return False
        else:
            return True
def check_product(cve_number):
    logger.info(f"检查预制QL文件：{cve_number}")
    logger.info(f"PRODUCT_DIR: {PRODUCT_DIR}")
    if not os.path.exists(PRODUCT_DIR):
        logger.error(f"PRODUCT_DIR不存在：{PRODUCT_DIR}")
        return ""
    possible_filenames = [
        f"{cve_number}.ql",
        f"{cve_number.lower()}.ql",
        f"{cve_number.upper()}.ql"
    ]
    for filename in possible_filenames:
        file_path = os.path.join(PRODUCT_DIR, filename)
        logger.info(f"检查文件：{file_path}")
        if os.path.isfile(file_path):
            try:
                with open(file_path, 'r', encoding='utf-8') as file:
                    content = file.read()
                logger.info(f"找到预制QL文件：{file_path}")
                return content
            except Exception as e:
                logger.error(f"读取文件时出错: {e}")
                continue
    logger.warning(f"未找到预制QL文件：{cve_number}")
    return ""


def Process_one(entry_name, language):
    #这里接收的是已经格式化的一整个项目，其中包含：
    #项目文件夹、一个diff文件。
    entry = os.path.join(PROJECTS_DIR, language, entry_name)
    if not check_path(entry, 'dir'):
        return False
    items = os.listdir(entry)
    
    folders = [item for item in items if os.path.isdir(os.path.join(entry, item))]
    json_files = [item for item in items if os.path.isfile(os.path.join(entry, item)) and item.lower().endswith('.json')]
    # 检测项目文件
    if not len(folders) == 1 or not len(json_files) == 1:
        logger.error(f"项目 {entry_name} 校验出错，文件夹 {len(folders)} 个（期望1个），漏洞情报json文件 {len(json_files)} 个（期望1个）")
        return False
    
    project_dir = os.path.join(entry, folders[0])                #项目仓库
    json_file = os.path.join(entry, json_files[0])               #输入的json文件
    db_dir = os.path.join(DB_DIR, entry_name)                    #数据库位置
    ql_dir = os.path.join(QL_DIR, language)                      #ql临时工作位置

    if not check_path(ql_dir, 'dir'):                            #由于需要补全qlpack，这一步就不自动化了
        return False
    ql_path = os.path.join(ql_dir, entry_name+'.ql')             #ql文件位置
    
    #输出位置（放一个sarif和一个ql）
    out_path = os.path.join(OUT_DIR, language, entry_name)
    os.makedirs(out_path, exist_ok = True)
    out_sarif = os.path.join(out_path, entry_name + '.sarif')
    out_ql = os.path.join(out_path, entry_name + '.ql')
    
    with open(json_file,'r') as f:
        json_content = f.read()
    codeql = CodeQLInterface()

    if not os.path.exists(db_dir) or OVERWRITE:
        logger.info(f"创建数据库：{db_dir}")
        db_ticket = codeql.create_database(
            source_path = project_dir,
            database_path = db_dir,
            language = language
        )
        codeql.wait_for_completion(db_ticket)
        
        db_result = codeql.get_task_result(db_ticket)
    
        if not db_result['success']:
            logger.warning(f"创建数据库失败：{db_result['message']}")
            del_path_no_warn(db_dir)
            return False
    else:
        logger.info("数据库已存在，且覆写设置为False，跳过")
    

    #这里进入主要逻辑，首先问一次大模型，如果出错了直接将返回的结果给他重新生成。这一步逻辑需要在最顶端ai_api_ask和ai_api_feedback进行
    #次数通过config的AI_ATTEMPT_COUNT控制

    succ = False
    last_error = None
    last_ql = None
    for i in range(AI_ATTEMPT_COUNT):
        if i==0:
            ql_query = ai_api_ask(entry_name, language, json_content)
        else:
            ql_query = ai_api_feedback(entry_name, language, json_content, last_ql, last_error)

        if not ql_query:
            logger.warning("大模型接口出错，返回空")
            break
        with open(ql_path, 'w') as f:
            f.write(ql_query)
        # 生成QL文件后立即复制到输出目录
        shutil.copy2(ql_path, out_ql)
        logger.info(f"已生成QL文件并保存到：{out_ql}")
        query_ticket = codeql.run_query(
            database_path = db_dir,
            query_path=ql_path,
            output_path=out_sarif
        )
        codeql.wait_for_completion(query_ticket)
        query_result = codeql.get_task_result(query_ticket)
        if query_result['success']:
            logger.info("CodeQL运行验证成功！")
            shutil.copy2(ql_path, out_path)
            logger.info(f"结果和QL文件已保存在{out_path}")
            succ = True
            break
        else:
            logger.info("CodeQL运行失败，打回重做！")
            last_error = query_result['message']
            last_ql = ql_query
            logger.info(f"Message:{query_result['message']}")
            del_path_no_warn(ql_path)
    if not succ:
        logger.warning(f"{entry_name} 经过 {AI_ATTEMPT_COUNT} 次后依然失败")
        # 只有Python语言才尝试使用预制文件作为fallback
        # C和Java已经直接使用预制文件，不需要fallback
        if language == 'python':
            product_ql = check_product(entry_name)
            if product_ql:
                logger.info(f"Python项目尝试使用预制文件作为fallback：{entry_name}")
                with open(ql_path, 'w') as f:
                    f.write(product_ql)
                shutil.copy2(ql_path, out_ql)
                logger.info(f"已使用预制QL文件并保存到：{out_ql}")
                query_ticket = codeql.run_query(
                    database_path = db_dir,
                    query_path=ql_path,
                    output_path=out_sarif
                )
                codeql.wait_for_completion(query_ticket)
                fallback_result = codeql.get_task_result(query_ticket)
                if fallback_result['success']:
                    logger.info("使用预制文件CodeQL运行验证成功！")
                    shutil.copy2(ql_path, out_path)
                    logger.info(f"结果和QL文件已保存在{out_path}")
                    succ = True
                else:
                    logger.warning(f"使用预制文件也失败：{fallback_result['message']}")
                    del_path_no_warn(out_path)
            else:
                logger.warning(f"{entry_name} 没有可用的预制文件，放弃")
                del_path_no_warn(out_path)
        else:
            logger.warning(f"{entry_name} ({language}) 失败，放弃")
            del_path_no_warn(out_path)
    return succ
    
def main():
    entries = []
    for lang_folder in os.listdir(PROJECTS_DIR):
        lang_path = os.path.join(PROJECTS_DIR, lang_folder)
        if not os.path.isdir(lang_path) or lang_folder.startswith('.'):
            continue
        for cve_folder in os.listdir(lang_path):
            cve_path = os.path.join(lang_path, cve_folder)
            if not os.path.isdir(cve_path) or cve_folder.startswith('.'):
                continue
            entries.append((cve_folder, lang_folder, cve_path))
    logger.info(f"待预处理项目：{len(entries)}")
    succ_num = 0
    fail_num = 0
    for cve_folder, lang_folder, cve_path in entries:
        if Process_one(cve_folder, lang_folder):
            succ_num += 1
        else:
            fail_num += 1
    logger.info(f"成功：{succ_num}，失败：{fail_num}")

if __name__ == '__main__':
    main()