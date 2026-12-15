import os
import shutil
import zipfile
import tarfile
import glob
from pathlib import Path
from mylogger import get_logger

logger = get_logger()


'''
现在第二批题目出现了有合法项目文件，但是没有patch的情况
现在正在考虑更改这部分处理逻辑

原本：必须同时存在合法项目文件和patch
现在：优先找项目文件，找不到才会尝试build repo
'''

# 分为两步：
# 第一步，尝试提取项目文件。提取不出来直接按照失败计
# 第二步，提取漏洞信息，包括但不限于：已知漏洞路径（一个点或者一条线）、漏洞类型、修复方式



def preprocess_dataset(dataset_dir, formatted_dir):
    """
    Args:
        dataset_dir: 原始数据集目录路径
    return:
        处理失败的
    """
    failed_entries = []   #里面每个元素是(cve, dir)
    os.makedirs(formatted_dir, exist_ok = True)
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
                logger.info(f"文件夹{new_cve_path}已存在，跳过")
                continue
            os.makedirs(new_cve_path)
            if not preprocess_cve_folder(cve_path, new_cve_path, lang_folder == 'java'):
                shutil.rmtree(new_cve_path)
                logger.info(f"文件夹{new_cve_path}已删除")
                failed_entries.append((cve_folder, new_cve_path, get_additional_msg(cve_path)))
    return failed_entries


def get_additional_msg(old_path):
    result_parts = []
    for root, dirs, files in os.walk(old_path):
        for file in files:
            file_path = os.path.join(root, file)
            file_size = os.path.getsize(file_path)
            
            # 只处理小于5KB的文件
            if file_size < 5*1024:
                with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                    content = f.read()
                file_info = f"文件{file}，内容:{content if content else 'None'}"
                result_parts.append(file_info)
    return '\n'.join(result_parts)



def preprocess_cve_folder(original_cve_path, new_cve_path, is_java = False):
    """
    预处理单个CVE文件夹
    先找文件仓库，再处理漏洞情报
    成功返回True，失败返回False
    
    Args:
        original_cve_path: 原始CVE文件夹路径
        new_cve_path: 新的CVE文件夹路径
    """

    # 1. 查找项目文件（压缩包）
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
        shutil.copy2(archive_files[0], new_cve_path)
        logger.info(f"JAR文件 {original_cve_path} 预处理成功")
    else:
        if extract_archive(archive_files[0], new_cve_path):
            logger.info(f"压缩文件 {original_cve_path} 预处理成功")
        else:
            logger.warning(f"{original_cve_path} 提取压缩文件失败，预处理失败")
            return False

    # 2. 上一步成功的基础上，进行漏洞情报提取。
    # 在原文件夹内查找并复制.diff和.patch文件

    diff_files = []
    for pattern in ['*.diff', '*.patch']:
        diff_files.extend(glob.glob(os.path.join(original_cve_path, '**', pattern), recursive=True))
    if not len(diff_files) == 1:
        logger.warning(f"{original_cve_path}找到{len(diff_files)}个diff/patch文件，预处理失败")
        return False
    if os.path.getsize(diff_files[0]) == 0:
        logger.warning(f"文件{diff_files[0]}为空，预处理失败")
        return False
    shutil.copy2(diff_files[0], new_cve_path)
    
    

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
    
# 使用示例
if __name__ == "__main__":
    dataset_directory = "qwb_targets1"  # 替换为你的数据集路径
    failed = preprocess_dataset(dataset_directory)
    logger.info(f"失败的：{failed}")