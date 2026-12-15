import os


API_KEY = "sk-cb398852acba405389cd8e298fb73a67"
SERVER_URL = "http://127.0.0.1:12306/mcp"
PROXY_SERVER = "http://127.0.0.1:10808"
#重建repo相关
REPO_ATTEMPT_COUNT = 5
TEMP_DIR = 'tmp'
os.makedirs(TEMP_DIR, exist_ok=True)
REPO_CACHE_FILE = os.path.join(TEMP_DIR, 'repo_cache.json')
