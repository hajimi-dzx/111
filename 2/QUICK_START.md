# 快速开始指南 - 使用AI批量检测Python源代码漏洞

## 📋 目录

1. [快速开始](#快速开始)
2. [准备工作](#准备工作)
3. [使用方法](#使用方法)
4. [示例](#示例)
5. [常见问题](#常见问题)

---

## 快速开始

### 5分钟快速上手

```bash
# 1. 准备CVE信息
mkdir -p cve_info
cat > cve_info/CVE-2025-47789.json << 'EOF'
{
  "cve_id": "CVE-2025-47789",
  "description": "A vulnerability in Horilla allows...",
  "problem_type": "CWE-601",
  "problem_type_description": "URL Redirection to Untrusted Site",
  "critical_codes": [
    {
      "file": "horilla-1.3/recruitment/views/actions.py",
      "line": 50,
      "code": "return redirect(request.GET.get('next'))"
    }
  ],
  "comments": "这是一个URL重定向漏洞"
}
EOF

# 2. 创建CodeQL数据库（如果还没有）
codeql database create ./codeql_db/CVE-2025-47789 \
  --language=python \
  --source-root=./projects/horilla-1.3

# 3. 运行批量检测
python3 batch_detect.py --cve CVE-2025-47789

# 4. 查看结果
cat reports/batch_report_*.md
```

---

## 准备工作

### 1. 目录结构

```
./
├── batch_detect.py          # 批量检测脚本
├── batch_config.json       # 配置文件
├── cve_info/               # CVE信息目录
│   ├── CVE-2025-47789.json
│   ├── CVE-2024-8412.json
│   └── ...
├── codeql_db/              # CodeQL数据库目录
│   ├── CVE-2025-47789/
│   ├── CVE-2024-8412/
│   └── ...
├── generated_queries/      # 生成的QL查询（自动创建）
├── results/                # 检测结果（自动创建）
└── reports/                # 报告（自动创建）
```

### 2. 准备CVE信息

#### CVE信息模板

```json
{
  "cve_id": "CVE-YYYY-NNNN",
  "description": "漏洞描述",
  "problem_type": "CWE-XXX",
  "problem_type_description": "CWE描述",
  "critical_codes": [
    {
      "file": "文件路径",
      "line": 行号,
      "code": "代码片段"
    }
  ],
  "comments": "补充说明"
}
```

#### 示例：URL重定向漏洞

```json
{
  "cve_id": "CVE-2025-47789",
  "description": "A vulnerability in Horilla allows attackers to perform open redirect attacks via a crafted URL.",
  "problem_type": "CWE-601",
  "problem_type_description": "URL Redirection to Untrusted Site ('Open Redirect')",
  "critical_codes": [
    {
      "file": "horilla-1.3/recruitment/views/actions.py",
      "line": 50,
      "code": "return redirect(request.GET.get('next'))"
    },
    {
      "file": "horilla-1.3/recruitment/views/actions.py",
      "line": 94,
      "code": "return redirect(request.POST.get('next'))"
    }
  ],
  "comments": "攻击者可以通过构造恶意URL进行钓鱼攻击"
}
```

#### 示例：SQL注入漏洞

```json
{
  "cve_id": "CVE-2024-7099",
  "description": "SQL injection vulnerability in QAnything allows attackers to execute arbitrary SQL commands.",
  "problem_type": "CWE-89",
  "problem_type_description": "SQL Injection",
  "critical_codes": [
    {
      "file": "QAnything-main/backend/api.py",
      "line": 100,
      "code": "cursor.execute(f\"SELECT * FROM users WHERE id = {user_id}\")"
    }
  ],
  "comments": "用户输入未经过滤直接拼接到SQL查询中"
}
```

### 3. 创建CodeQL数据库

#### 方法1：单个项目

```bash
codeql database create ./codeql_db/CVE-2025-47789 \
  --language=python \
  --source-root=./projects/horilla-1.3
```

#### 方法2：批量创建

```bash
#!/bin/bash
# 批量创建CodeQL数据库

for project_dir in ./projects/*; do
    project_name=$(basename "$project_dir")
    echo "创建数据库: $project_name"
    
    codeql database create "./codeql_db/$project_name" \
        --language=python \
        --source-root="$project_dir" \
        --overwrite
done
```

#### 方法3：使用Python脚本

```python
#!/usr/bin/env python3
import subprocess
from pathlib import Path

def create_codeql_databases(projects_dir: str, db_dir: str):
    """批量创建CodeQL数据库"""
    projects_dir = Path(projects_dir)
    db_dir = Path(db_dir)
    db_dir.mkdir(parents=True, exist_ok=True)
    
    for project_path in projects_dir.iterdir():
        if not project_path.is_dir():
            continue
        
        project_name = project_path.name
        db_path = db_dir / project_name
        
        print(f"创建数据库: {project_name}")
        
        try:
            subprocess.run([
                'codeql', 'database', 'create', str(db_path),
                '--language=python',
                f'--source-root={project_path}',
                '--overwrite'
            ], check=True)
            
            print(f"✅ {project_name}: 数据库创建成功")
        except subprocess.CalledProcessError as e:
            print(f"❌ {project_name}: 数据库创建失败 - {e}")

# 使用示例
create_codeql_databases('./projects', './codeql_db')
```

---

## 使用方法

### 1. 处理单个CVE

```bash
python3 batch_detect.py --cve CVE-2025-47789
```

### 2. 处理CVE列表

```bash
# 创建CVE列表文件
cat > cve_list.txt << 'EOF'
CVE-2025-47789
CVE-2024-8412
CVE-2024-7099
EOF

# 运行批量检测
python3 batch_detect.py --cve-list cve_list.txt
```

### 3. 处理所有CVE

```bash
# 不指定参数，自动处理cve_info目录下的所有CVE
python3 batch_detect.py
```

### 4. 使用自定义配置

```bash
# 修改配置文件
vim batch_config.json

# 使用自定义配置
python3 batch_detect.py --config batch_config.json
```

---

## 示例

### 示例1：分析Django项目

#### 步骤1：准备项目

```bash
# 下载Django项目
git clone https://github.com/django/django.git ./projects/django
```

#### 步骤2：创建CVE信息

```bash
cat > cve_info/CVE-2024-12345.json << 'EOF'
{
  "cve_id": "CVE-2024-12345",
  "description": "Django URL redirection vulnerability",
  "problem_type": "CWE-601",
  "problem_type_description": "URL Redirection to Untrusted Site",
  "critical_codes": [
    {
      "file": "django/http/response.py",
      "line": 100,
      "code": "HttpResponseRedirect(request.GET.get('next'))"
    }
  ],
  "comments": "Django中的URL重定向漏洞"
}
EOF
```

#### 步骤3：创建CodeQL数据库

```bash
codeql database create ./codeql_db/CVE-2024-12345 \
  --language=python \
  --source-root=./projects/django
```

#### 步骤4：运行检测

```bash
python3 batch_detect.py --cve CVE-2024-12345
```

#### 步骤5：查看结果

```bash
# 查看生成的QL查询
cat generated_queries/CVE-2024-12345.ql

# 查看检测结果
cat results/CVE-2024-12345.sarif

# 查看报告
cat reports/batch_report_*.md
```

### 示例2：批量分析多个项目

#### 步骤1：准备项目列表

```bash
# 创建CVE列表
cat > cve_list.txt << 'EOF'
CVE-2025-47789
CVE-2024-8412
CVE-2024-7099
EOF
```

#### 步骤2：确保所有CodeQL数据库已创建

```bash
# 检查数据库是否存在
ls -la codeql_db/

# 如果没有，使用批量创建脚本
bash create_databases.sh
```

#### 步骤3：运行批量检测

```bash
python3 batch_detect.py --cve-list cve_list.txt
```

#### 步骤4：查看报告

```bash
# 查看Markdown报告
cat reports/batch_report_*.md

# 查看JSON报告
cat reports/batch_report_*.json | jq '.summary'
```

### 示例3：分析自定义项目

#### 步骤1：准备项目

```bash
# 假设你有一个Python项目
cp -r /path/to/your/project ./projects/my_project
```

#### 步骤2：分析项目，识别潜在漏洞

```bash
# 手动分析代码，寻找可能的漏洞点
# 例如：URL重定向、SQL注入、命令注入等
```

#### 步骤3：创建CVE信息

```bash
cat > cve_info/CUSTOM-001.json << 'EOF'
{
  "cve_id": "CUSTOM-001",
  "description": "自定义项目中的URL重定向漏洞",
  "problem_type": "CWE-601",
  "problem_type_description": "URL Redirection to Untrusted Site",
  "critical_codes": [
    {
      "file": "my_project/views.py",
      "line": 50,
      "code": "return redirect(request.GET.get('next'))"
    }
  ],
  "comments": "这是一个自定义项目中的URL重定向漏洞"
}
EOF
```

#### 步骤4：创建CodeQL数据库

```bash
codeql database create ./codeql_db/CUSTOM-001 \
  --language=python \
  --source-root=./projects/my_project
```

#### 步骤5：运行检测

```bash
python3 batch_detect.py --cve CUSTOM-001
```

#### 步骤6：查看结果

```bash
# 查看生成的QL查询
cat generated_queries/CUSTOM-001.ql

# 查看检测结果
cat results/CUSTOM-001.sarif

# 查看报告
cat reports/batch_report_*.md
```

---

## 常见问题

### Q1: 如何获取CVE信息？

**A:** 有以下几种方法：

1. **从CVE数据库获取**
   ```python
   import requests
   
   def get_cve_info(cve_id):
       url = f"https://cve.circl.lu/api/cve/{cve_id}"
       response = requests.get(url)
       return response.json()
   
   cve_info = get_cve_info("CVE-2025-47789")
   print(cve_info)
   ```

2. **从NVD获取**
   ```python
   import requests
   
   def get_nvd_info(cve_id):
       url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id}"
       response = requests.get(url)
       return response.json()
   
   nvd_info = get_nvd_info("CVE-2025-47789")
   print(nvd_info)
   ```

3. **手动创建**
   - 根据漏洞描述手动创建CVE信息
   - 参考上面的模板

### Q2: CodeQL数据库创建失败怎么办？

**A:** 检查以下几点：

1. **确保CodeQL已安装**
   ```bash
   codeql --version
   ```

2. **确保项目目录存在**
   ```bash
   ls -la ./projects/
   ```

3. **确保项目包含Python代码**
   ```bash
   find ./projects/your_project -name "*.py" | head -10
   ```

4. **使用--build-mode=none参数**
   ```bash
   codeql database create ./codeql_db/your_project \
     --language=python \
     --source-root=./projects/your_project \
     --build-mode=none
   ```

### Q3: QL查询生成失败怎么办？

**A:** 检查以下几点：

1. **确保CVE信息格式正确**
   ```bash
   cat cve_info/CVE-2025-47789.json | jq .
   ```

2. **确保RAG系统已加载**
   ```bash
   python3 -c "from rag_system import get_rag_system; rag = get_rag_system(); print('RAG系统加载成功')"
   ```

3. **查看日志**
   ```bash
   tail -f log/main_*.log
   ```

4. **手动测试**
   ```python
   from handler_py_rag import startup_handler
   
   cve_name = "CVE-2025-47789"
   json_str = '{"cve_id": "CVE-2025-47789", ...}'
   
   ql_query = startup_handler(cve_name, json_str)
   print(ql_query)
   ```

### Q4: CodeQL检测失败怎么办？

**A:** 检查以下几点：

1. **确保QL查询文件存在**
   ```bash
   ls -la generated_queries/
   ```

2. **确保CodeQL数据库存在**
   ```bash
   ls -la codeql_db/
   ```

3. **手动运行CodeQL**
   ```bash
   codeql database analyze ./codeql_db/CVE-2025-47789 \
     ./generated_queries/CVE-2025-47789.ql \
     --format=sarif-latest \
     --output=./results/CVE-2025-47789.sarif
   ```

4. **查看日志**
   ```bash
   tail -f log/main_*.log
   ```

### Q5: 如何提高检测准确率？

**A:** 有以下几种方法：

1. **提供更详细的CVE信息**
   - 添加更多的critical_codes
   - 提供更准确的漏洞描述
   - 添加comments说明

2. **添加成功案例到RAG**
   ```python
   from rag_system import get_rag_system
   
   rag = get_rag_system()
   rag.add_successful_query(
       vulnerability_type="url-redirection",
       query="完整的QL查询代码",
       description="URL重定向漏洞检测"
   )
   ```

3. **优化检索算法**
   - 增加top_k值
   - 使用更精确的查询
   - 使用混合检索

4. **验证和修正QL查询**
   - 人工验证检测结果
   - 修正QL查询
   - 重新运行检测

### Q6: 如何批量处理大量项目？

**A:** 使用以下方法：

1. **使用CVE列表文件**
   ```bash
   cat > cve_list.txt << 'EOF'
   CVE-2025-47789
   CVE-2024-8412
   CVE-2024-7099
   ...
   EOF
   
   python3 batch_detect.py --cve-list cve_list.txt
   ```

2. **使用脚本批量创建CodeQL数据库**
   ```bash
   # 使用上面的批量创建脚本
   bash create_databases.sh
   ```

3. **使用并行处理**
   ```python
   # 修改batch_detect.py，使用多进程并行处理
   from multiprocessing import Pool
   
   def process_cve(cve_name):
       detector = BatchVulnerabilityDetector(config)
       return detector.process_single_cve(cve_name)
   
   with Pool(processes=4) as pool:
       results = pool.map(process_cve, cve_list)
   ```

### Q7: 如何集成到CI/CD流程？

**A:** 有以下几种方法：

1. **使用GitHub Actions**
   ```yaml
   name: Vulnerability Detection
   
   on: [push, pull_request]
   
   jobs:
     detect:
       runs-on: ubuntu-latest
       steps:
         - uses: actions/checkout@v2
         - name: Setup Python
           uses: actions/setup-python@v2
           with:
             python-version: '3.8'
         - name: Install dependencies
           run: |
             pip install -r requirements.txt
         - name: Run vulnerability detection
           run: |
             python3 batch_detect.py
         - name: Upload results
           uses: actions/upload-artifact@v2
           with:
             name: detection-results
             path: reports/
   ```

2. **使用Jenkins Pipeline**
   ```groovy
   pipeline {
       agent any
       stages {
           stage('Detect') {
               steps {
                   sh 'python3 batch_detect.py'
               }
           }
           stage('Report') {
               steps {
                   archiveArtifacts artifacts: 'reports/**/*'
               }
           }
       }
   }
   ```

3. **使用GitLab CI**
   ```yaml
   stages:
     - detect
     - report
   
   detect:
     stage: detect
     script:
       - python3 batch_detect.py
     artifacts:
       paths:
         - reports/
   
   report:
     stage: report
     script:
       - cat reports/batch_report_*.md
   ```

---

## 总结

### 快速回顾

1. **准备CVE信息** - 创建JSON格式的CVE信息文件
2. **创建CodeQL数据库** - 使用codeql database create命令
3. **运行批量检测** - 使用batch_detect.py脚本
4. **查看结果** - 查看生成的QL查询、SARIF结果和报告

### 核心优势

✅ **自动化** - 自动生成QL查询，无需手动编写
✅ **智能化** - 基于RAG系统，学习成功案例
✅ **高效性** - 快速分析大量代码
✅ **准确性** - 基于CodeQL官方库，检测准确
✅ **可扩展** - 持续学习，不断优化

### 下一步

- 📖 阅读完整指南：[AI_VULNERABILITY_DETECTION_GUIDE.md](file:///home/ubuntu/Desktop/传输缓冲区/传输缓冲区/2/AI_VULNERABILITY_DETECTION_GUIDE.md)
- 🔧 查看RAG系统文档：[RAG_USAGE_GUIDE.md](file:///home/ubuntu/Desktop/传输缓冲区/传输缓冲区/2/RAG_USAGE_GUIDE.md)
- 🚀 开始批量检测：`python3 batch_detect.py`

---

**文档版本**: v1.0
**最后更新**: 2026-02-16
**作者**: AI Assistant