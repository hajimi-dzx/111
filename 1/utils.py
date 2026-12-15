import os
import shutil
import json
from mylogger import get_logger
from config import *
from openai import OpenAI

logger = get_logger()
def del_path_and_warn(path):
    if not os.path.exists(path):
        return False
    if os.path.isfile(path):
        os.remove(path)
        logger.warning(f"文件存在，删除文件：{path}")
    else:
        shutil.rmtree(path)
        logger.warning(f"目录存在，删除目录：{path}")
    return True

def del_path_no_warn(path):
    if not os.path.exists(path):
        return False
    if os.path.isfile(path):
        os.remove(path)
    else:
        shutil.rmtree(path)
    logger.info(f"成功删除{path}")
    return True

def set_cache(cache_file, key, value):
    try:
        content = {}
        if os.path.isfile(cache_file):
            with open(cache_file, 'r') as f:
                content = json.load(f)
        content[key] = value
        #小巧思：防止dump出错导致内容消失，先dump成字符串再写入
        data = json.dumps(content)
        with open(cache_file, 'w') as f:
            f.write(data)
        logger.debug(f"缓存保存成功，文件{cache_file}，键{key}，值{value}")
        return True
    except Exception as e:
        logger.warning(f"缓存保存失败，错误：{e}")
        return False

def get_cache(cache_file, key):
    try:
        with open(cache_file, 'r') as f:
            content = json.load(f)
        return content[key]
    except Exception as e:
        return None
