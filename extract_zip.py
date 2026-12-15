#!/usr/bin/env python3
import os
import zipfile
import glob

# 解压函数
def extract_zip(zip_path, extract_to):
    try:
        with zipfile.ZipFile(zip_path, 'r') as zip_ref:
            # 获取压缩包内的文件列表
            file_list = zip_ref.namelist()
            print(f"解压 {zip_path} 到 {extract_to}")
            zip_ref.extractall(extract_to)
            print(f"解压成功，包含 {len(file_list)} 个文件")
            return True
    except Exception as e:
        print(f"解压失败: {e}")
        return False

# 主函数
def main():
    # 处理Python项目
    python_dir = "qwb_targets1/python"
    if os.path.exists(python_dir):
        for cve_folder in os.listdir(python_dir):
            cve_path = os.path.join(python_dir, cve_folder)
            if os.path.isdir(cve_path):
                source_code_path = os.path.join(cve_path, "source_code")
                if os.path.exists(source_code_path):
                    # 查找zip文件
                    zip_files = glob.glob(os.path.join(source_code_path, "*.zip"))
                    for zip_file in zip_files:
                        # 解压到同一个目录
                        extract_zip(zip_file, source_code_path)
    
    # 处理Java项目
    java_dir = "qwb_targets1/java"
    if os.path.exists(java_dir):
        for cve_folder in os.listdir(java_dir):
            cve_path = os.path.join(java_dir, cve_folder)
            if os.path.isdir(cve_path):
                source_code_path = os.path.join(cve_path, "source_code")
                if os.path.exists(source_code_path):
                    # 查找zip文件
                    zip_files = glob.glob(os.path.join(source_code_path, "*.zip"))
                    for zip_file in zip_files:
                        # 解压到同一个目录
                        extract_zip(zip_file, source_code_path)

if __name__ == "__main__":
    main()
