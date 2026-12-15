import os
import shutil
import zipfile
import tarfile
import glob
from pathlib import Path
from mylogger import get_logger
from utils import *
from get_vuln_detail import get_vuln_detail


logger = get_logger()
'''
现在第二批题目出现了有合法项目文件，但是没有patch的情况
现在正在考虑更改这部分处理逻辑

原本：必须同时存在合法项目文件和patch
现在：优先找项目文件，找不到才会尝试build repo
'''

# 分为三步：
# 第一步，尝试提取项目文件。提取不出来直接按照失败计
# 第二步，使用MCP尝试查找上一步失败的仓库——注意，这里直接返回commit号，不用生成patch
# 第三步，提取漏洞信息，包括但不限于：已知漏洞路径（一个点或者一条线）、漏洞类型、修复方式

# 1. 尝试从对应cve的文件夹提取压缩包作为项目文件夹。
# 输入：原文件夹，目的文件夹，是否是java项目（java要做额外处理）
def extract_project(original_cve_path, new_cve_path, is_java = False):
    archive_files = []
    for pattern in ['*.zip', '*.tar.gz', '*.tgz', '*.tar.bz2', '*.tbz2', '*.tar']:
        archive_files.extend(glob.glob(os.path.join(original_cve_path, '**' , pattern), recursive=True))
    #java特供——会提供jar包，但是如果找到多个，还是默认你这个不对
    if is_java:
        archive_files.extend(glob.glob(os.path.join(original_cve_path, '**' , '*.jar'), recursive=True))
    if not len(archive_files) == 1:
        logger.warning(f"{original_cve_path} 找到 {len(archive_files)} 个项目文件，预处理失败：{archive_files}")
        return False
    if os.path.getsize(archive_files[0]) == 0:
        logger.warning(f"文件 {archive_files[0]} 为空，预处理失败")
        return False
    if archive_files[0].endswith('.jar'):
        shutil.copy2(archive_files[0], new_cve_path)  #这里暂时是复制过去，后面还是要用
        logger.info(f"JAR文件 {original_cve_path} 处理成功")
        return True
    else:
        if extract_archive(archive_files[0], new_cve_path):
            logger.info(f"压缩文件 {archive_files[0]} 处理成功")
            return True
        else:
            logger.warning(f"{original_cve_path} 提取压缩文件失败，预处理失败")
            return False

# 主函数
# 输入：输入文件夹、输出文件夹
def preprocess_dataset(dataset_dir, formatted_dir):
    # 首先列出所有的项目
    os.makedirs(formatted_dir, exist_ok = True)
    entries = []
    succ = []
    skipped = 0
    for lang_folder in os.listdir(dataset_dir):
        lang_path = os.path.join(dataset_dir, lang_folder)
        if not os.path.isdir(lang_path) or lang_folder.startswith('.'):
            continue
        new_lang_path = os.path.join(formatted_dir, lang_folder)
        os.makedirs(new_lang_path, exist_ok=True)
        for cve_folder in os.listdir(lang_path):
            cve_path = os.path.join(lang_path, cve_folder)
            if not os.path.isdir(cve_path) or cve_folder.startswith('.'):
                continue
            new_cve_path = os.path.join(new_lang_path, cve_folder)
            if os.path.isdir(new_cve_path):
                logger.info(f"文件夹 {new_cve_path} 已存在，跳过")
                skipped += 1
                continue
            entries.append((cve_folder, cve_path, new_cve_path, search_additional_msg(cve_path), lang_folder == 'java'))
    logger.info(f"待预处理项目：{len(entries)}，跳过：{skipped}")
    #这里待处理的项目理论上不应该存在目标文件夹，后面的处理一旦出错记得删除，因为这是上面跳过的重要依据

    #接下来进入主要处理逻辑
    #第一轮，尝试提取存在的项目压缩包，失败者留到下一轮
    failed_1 = []
    for cve, cve_path, new_cve_path, additional_msg, is_java in entries:
        os.makedirs(new_cve_path)
        if not extract_project(cve_path, new_cve_path, is_java):
            failed_1.append((cve, new_cve_path, additional_msg))  #下一轮的大模型需要提供的内容：cve编号、目标文件夹、额外信息
            del_path_no_warn(new_cve_path)
        else:
            succ.append(cve)
    logger.info(f"成功提取项目：{len(entries) - len(failed_1)}，失败：{len(failed_1)}")

    failed_2 = []
    #第二轮，暂时跳过重构仓库的逻辑
    failed_2 = failed_1
    if len(failed_1):
        logger.info(f"跳过重构仓库步骤，失败：{len(failed_2)}")

    #额外一步，提取输入的所有有效信息
    #包含三类：diff/patch、文本类型有效信息、url和commit号
    #其中补丁文件只在本地找，不生成
    #文本类型有效信息就在本地找
    #url和commit号只有failed那里提供（感觉重新写接口太难了）
    useful_message = {}  #键cve号，值是上面三者的字典
    for cve, cve_path, new_cve_path, additional_msg, is_java in entries:
        tmp = {}
        if additional_msg:
            tmp['additional_msg'] = additional_msg
        diff_content = search_diff(cve_path)
        if diff_content:
            tmp['diff'] = diff_content
        if cache.get(cve) is not None:
            url, commit = cache.get(cve)
            tmp['url'] = url
            tmp['commit'] = commit
        if tmp:
            useful_message[cve] = tmp
    #第三步，通过MCP提取有效信息（仅限成功创建的）
    #这一步也要控制成功的
    failed_3 = []
    for cve, cve_path, new_cve_path, additional_msg, is_java in entries:
        if cve not in succ:
            logger.warning(f"漏洞 {cve_path} 因无法提取合法项目而被跳过")
            continue
        msg = useful_message.get(cve)
        if msg is None:
            logger.warning(f"漏洞 {cve_path} 无额外信息提供")
        content = get_vuln_detail(cve, additional_msg)

        if not content:
            failed_3.append((cve, new_cve_path, additional_msg))
            del_path_no_warn(new_cve_path)
            continue
        info_path = os.path.join(new_cve_path, "info.json")
        with open(info_path, "w") as f:
            json.dump(content, f, ensure_ascii=False)

    logger.info(f"最终成功项目：{len(entries) - len(failed_2) - len(failed_3)}，失败：{len(failed_2) + len(failed_3)}")

    
    return failed_2 + failed_3


def search_additional_msg(path):
    result_parts = []
    for root, dirs, files in os.walk(path):
        for file in files:
            file_path = os.path.join(root, file)
            file_size = os.path.getsize(file_path)
            
            # 只处理小于5KB的文件
            if file_size < 5*1024 and not file_path.endswith('.patch') and not file_path.endswith('.diff'):
                with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                    content = f.read()
                file_info = f"文件{file}，内容:{content if content else 'None'}"
                result_parts.append(file_info)
    return '\n'.join(result_parts)

def search_diff(path):  #输入一个路径，返回找到的所有diff内容
    diff_files = []
    for pattern in ['*.diff', '*.patch']:
        diff_files.extend(glob.glob(os.path.join(path, '**', pattern), recursive=True))

    content = ''
    
    for diff_file in diff_files:
        if os.path.getsize(diff_files[0]) == 0:
            logger.warning(f"文件 {diff_files[0]} 为空")
            continue
        with open(diff_file, 'r') as f:
            content += f.read() + '\n\n'
    
    return content

def extract_archive(archive_path, extract_to):
    """
    解压压缩文件到目标目录
    
    Args:
        archive_path: 压缩文件路径
        extract_to: 解压目标目录
        
    Returns:
        bool: 是否成功解压
    """
    try:
        if archive_path.endswith('.zip'):
            with zipfile.ZipFile(archive_path, 'r') as zip_ref:
                file_list = zip_ref.namelist()
                # 如果压缩包内只有一个文件夹，直接解压
                if not (len(file_list) == 1 and file_list[0].endswith('/')):
                    # 如果压缩包深度比较浅，新建一个project文件夹然后解压到里面去
                    extract_to = os.path.join(extract_to, 'project')
                    os.makedirs(extract_to, exist_ok = True)
                zip_ref.extractall(extract_to)
                    
        elif archive_path.endswith(('.tar.gz', '.tgz', '.tar.bz2', '.tbz2', '.tar')):
            mode = 'r:gz' if archive_path.endswith('.tar.gz') else \
                   'r:gz' if archive_path.endswith('.tgz') else \
                   'r:bz2' if archive_path.endswith('.tar.bz2') else \
                   'r:bz2' if archive_path.endswith('.tbz2') else 'r'
                   
            with tarfile.open(archive_path, mode) as tar_ref:
                # 获取所有成员，检查结构
                members = tar_ref.getmembers()
                # 如果只有一个顶层目录，直接解压
                top_level_dirs = set(member.name.split('/')[0] for member in members)
                if not len(top_level_dirs) == 1:
                    # 如果压缩包深度比较浅，新建一个project文件夹然后解压到里面去
                    extract_to = os.path.join(extract_to, 'project')
                    os.makedirs(extract_to, exist_ok = True)
                tar_ref.extractall(extract_to)
        return True
        
    except Exception as e:
        logger.warning(f"解压文件 {archive_path} 时出错: {e}")
        return False

if __name__ == "__main__":

    failed = preprocess_dataset("qwb_targets2", "qwb_targets2_preprocessed")
    logger.info(f"失败的：{failed}")