from preprocess import preprocess_dataset
from cve_mcp import get_repo
from mylogger import get_logger

logger = get_logger()

input_dir = '../qwb_targets2'
output_dir = f"{input_dir.strip('/')}_formatted"

# 第一步，首先进行预处理并将结果放入qwb_targets1_formatted，没成功的进入第二步
# 第一步的返回结果是一个列表，元素第一项是cve编号，第二项是期望的文件夹（理应不存在，上一步的失败会删除）

failed = preprocess_dataset(input_dir, output_dir)

# 第二步，调用Chrome-MCP尝试将仓库还原

logger.info(f"有{len(failed)}个项目无法自动还原，尝试调用Chrome-MCP")
for cve, supposed_dir, additional_msg in failed:
    logger.info(f"尝试还原{cve}至{supposed_dir}")
    logger.info(f"额外信息：{additional_msg}")
    get_repo(cve, supposed_dir, additional_msg)
    