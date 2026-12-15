#!/usr/bin/env python3
"""
用户源代码漏洞检测脚本 - 简化版

功能：
1. 接收用户提供的Python源代码文件或目录
2. 创建CodeQL数据库
3. 使用预定义的QL查询检测漏洞
4. 生成检测报告
"""

import os
import sys
import json
import subprocess
import argparse
from pathlib import Path
from datetime import datetime

class SimpleUserCodeDetector:
    def __init__(self, source_path, output_dir=None, verbose=False):
        self.source_path = Path(source_path)
        self.output_dir = Path(output_dir) if output_dir else self.source_path.parent / "user_source_code"
        self.verbose = verbose
        
        self.results_dir = self.output_dir / "results"
        self.reports_dir = self.output_dir / "reports"
        self.codeql_db_dir = self.output_dir / "codeql_db"
        
        self.detection_results = []
        
    def log(self, message):
        if self.verbose:
            print(f"[{datetime.now().strftime('%H:%M:%S')}] {message}")
        else:
            print(message)
    
    def create_directories(self):
        self.log("创建必要的目录...")
        self.results_dir.mkdir(parents=True, exist_ok=True)
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        self.codeql_db_dir.mkdir(parents=True, exist_ok=True)
        self.log("✅ 目录创建完成")
    
    def find_python_files(self):
        self.log(f"查找Python文件: {self.source_path}")
        
        python_files = []
        
        if self.source_path.is_file():
            if self.source_path.suffix == '.py':
                python_files.append(self.source_path)
        elif self.source_path.is_dir():
            for py_file in self.source_path.rglob('*.py'):
                python_files.append(py_file)
        
        self.log(f"✅ 找到 {len(python_files)} 个Python文件")
        return python_files
    
    def create_codeql_database(self):
        self.log("创建CodeQL数据库...")
        
        db_name = "user_code_db"
        db_path = self.codeql_db_dir / db_name
        
        if db_path.exists():
            self.log(f"数据库已存在，使用现有数据库: {db_path}")
            return db_path
        
        cmd = [
            "codeql",
            "database",
            "create",
            str(db_path),
            "--language=python",
            "--source-root",
            str(self.source_path.parent if self.source_path.is_file() else self.source_path),
            "--overwrite"
        ]
        
        self.log(f"执行命令: {' '.join(cmd)}")
        result = subprocess.run(cmd, capture_output=True, text=True)
        
        if result.returncode == 0:
            self.log(f"✅ 成功创建CodeQL数据库: {db_path}")
            return db_path
        else:
            self.log(f"❌ 创建CodeQL数据库失败:")
            self.log(result.stderr)
            return None
    
    def get_predefined_queries(self):
        self.log("使用预定义的QL查询...")
        
        queries = [
            {
                "name": "camera-path-traversal",
                "cwe_id": "CWE-22",
                "description": "Integer overflow in file operations",
                "ql_file": Path("queries/python/CVE-CAMERA-001.ql")
            }
        ]
        
        self.log(f"✅ 共找到 {len(queries)} 个预定义查询")
        return queries
    
    def run_queries(self, db_path, queries):
        self.log("运行QL查询...")
        
        results = []
        
        for query_info in queries:
            ql_file = query_info['ql_file']
            
            if not ql_file.exists():
                self.log(f"  ⚠️  查询文件不存在: {ql_file}")
                continue
            
            self.log(f"  运行 {query_info['name']} 查询...")
            
            sarif_file = self.results_dir / f"{query_info['name']}.sarif"
            
            cmd = [
                "codeql",
                "database",
                "analyze",
                str(db_path),
                str(ql_file),
                "--format=sarif-latest",
                "--output",
                str(sarif_file)
            ]
            
            self.log(f"    执行命令: {' '.join(cmd)}")
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
            
            if result.returncode == 0:
                self.log(f"    ✅ 查询完成: {query_info['name']}")
                
                vulnerabilities = self.parse_sarif(sarif_file, query_info)
                
                if vulnerabilities:
                    self.log(f"    检测到 {len(vulnerabilities)} 个漏洞")
                    results.extend(vulnerabilities)
                else:
                    self.log(f"    未检测到漏洞")
            else:
                self.log(f"    ❌ 查询失败: {query_info['name']}")
                self.log(f"    {result.stderr}")
        
        self.log(f"✅ 共检测到 {len(results)} 个漏洞")
        return results
    
    def parse_sarif(self, sarif_file, query_info):
        vulnerabilities = []
        
        try:
            with open(sarif_file, 'r', encoding='utf-8') as f:
                sarif_data = json.load(f)
            
            runs = sarif_data.get('runs', [])
            
            for run in runs:
                results = run.get('results', [])
                
                for result in results:
                    locations = result.get('locations', [])
                    
                    for location in locations:
                        physical_location = location.get('physicalLocation', {})
                        artifact_location = physical_location.get('artifactLocation', {})
                        region = physical_location.get('region', {})
                        
                        vulnerability = {
                            'type': query_info['name'],
                            'cwe_id': query_info['cwe_id'],
                            'description': query_info['description'],
                            'file': artifact_location.get('uri', 'unknown'),
                            'line': region.get('startLine', 0),
                            'column': region.get('startColumn', 0),
                            'message': result.get('message', {}).get('text', ''),
                            'severity': self._get_severity(result)
                        }
                        
                        vulnerabilities.append(vulnerability)
        
        except Exception as e:
            self.log(f"    解析SARIF文件失败: {e}")
        
        return vulnerabilities
    
    def _get_severity(self, result):
        level = result.get('level', 'warning')
        
        severity_map = {
            'error': 'HIGH',
            'warning': 'MEDIUM',
            'note': 'LOW'
        }
        
        return severity_map.get(level, 'MEDIUM')
    
    def generate_report(self, vulnerabilities):
        self.log("生成检测报告...")
        
        report_file = self.reports_dir / "detection_report.md"
        
        with open(report_file, 'w', encoding='utf-8') as f:
            f.write(f"# 用户源代码漏洞检测报告\n\n")
            f.write(f"**检测时间**: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write(f"**源代码路径**: {self.source_path}\n\n")
            
            f.write("---\n\n")
            
            f.write("## 📊 检测概览\n\n")
            f.write(f"- **检测的文件数量**: {len(self.find_python_files())}\n")
            f.write(f"- **检测到的漏洞数量**: {len(vulnerabilities)}\n")
            f.write(f"- **漏洞类型数量**: {len(set(v['type'] for v in vulnerabilities))}\n\n")
            
            if vulnerabilities:
                f.write("---\n\n")
                f.write("## 🚨 漏洞详情\n\n")
                
                for i, vuln in enumerate(vulnerabilities, 1):
                    f.write(f"### 漏洞 #{i}\n\n")
                    f.write(f"- **类型**: {vuln['type']}\n")
                    f.write(f"- **CWE ID**: {vuln['cwe_id']}\n")
                    f.write(f"- **描述**: {vuln['description']}\n")
                    f.write(f"- **严重性**: {vuln['severity']}\n")
                    f.write(f"- **文件**: {vuln['file']}\n")
                    f.write(f"- **行号**: {vuln['line']}\n")
                    f.write(f"- **列号**: {vuln['column']}\n")
                    f.write(f"- **消息**: {vuln['message']}\n\n")
                    f.write("---\n\n")
                
                f.write("---\n\n")
                f.write("## 📈 漏洞类型统计\n\n")
                
                type_stats = {}
                for vuln in vulnerabilities:
                    vuln_type = vuln['type']
                    if vuln_type not in type_stats:
                        type_stats[vuln_type] = 0
                    type_stats[vuln_type] += 1
                
                for vuln_type, count in sorted(type_stats.items(), key=lambda x: x[1], reverse=True):
                    f.write(f"- **{vuln_type}**: {count} 个\n")
                
                f.write("\n---\n\n")
                f.write("## 🎯 严重性统计\n\n")
                
                severity_stats = {}
                for vuln in vulnerabilities:
                    severity = vuln['severity']
                    if severity not in severity_stats:
                        severity_stats[severity] = 0
                    severity_stats[severity] += 1
                
                for severity, count in sorted(severity_stats.items(), key=lambda x: x[1], reverse=True):
                    f.write(f"- **{severity}**: {count} 个\n")
                
                f.write("\n---\n\n")
                f.write("## 💡 修复建议\n\n")
                f.write("1. **验证用户输入**: 对所有用户输入进行验证和清理\n")
                f.write("2. **使用参数化查询**: 防止SQL注入\n")
                f.write("3. **输出编码**: 防止XSS攻击\n")
                f.write("4. **避免硬编码凭证**: 使用环境变量或配置文件\n")
                f.write("5. **使用安全的随机数生成器**: 使用secrets模块\n")
                f.write("6. **边界检查**: 防止整数溢出/下溢\n")
                f.write("7. **最小权限原则**: 限制文件访问权限\n")
                f.write("8. **日志脱敏**: 避免在日志中记录敏感信息\n")
            else:
                f.write("✅ **未检测到漏洞！**\n\n")
                f.write("您的代码看起来很安全。建议定期进行安全审计。\n")
        
        self.log(f"✅ 报告已生成: {report_file}")
        return report_file
    
    def detect(self):
        self.log("=" * 80)
        self.log("用户源代码漏洞检测")
        self.log("=" * 80)
        self.log(f"源代码路径: {self.source_path}")
        self.log(f"输出目录: {self.output_dir}")
        self.log("=" * 80)
        self.log("")
        
        python_files = self.find_python_files()
        
        if not python_files:
            self.log("❌ 未找到Python文件")
            return False
        
        self.create_directories()
        
        db_path = self.create_codeql_database()
        
        if not db_path:
            self.log("❌ 创建CodeQL数据库失败")
            return False
        
        queries = self.get_predefined_queries()
        
        if not queries:
            self.log("❌ 未找到预定义查询")
            return False
        
        vulnerabilities = self.run_queries(db_path, queries)
        
        report_file = self.generate_report(vulnerabilities)
        
        self.log("")
        self.log("=" * 80)
        self.log("✅ 检测完成！")
        self.log("=" * 80)
        self.log(f"检测报告: {report_file}")
        self.log(f"检测结果: {self.results_dir}")
        self.log("=" * 80)
        
        return True

def main():
    parser = argparse.ArgumentParser(description='用户源代码通用漏洞检测工具')
    parser.add_argument('source_path', help='Python源代码文件或目录')
    parser.add_argument('--output', '-o', help='输出目录')
    parser.add_argument('--verbose', '-v', action='store_true', help='详细输出')
    
    args = parser.parse_args()
    
    detector = SimpleUserCodeDetector(
        source_path=args.source_path,
        output_dir=args.output,
        verbose=args.verbose
    )
    
    success = detector.detect()
    
    sys.exit(0 if success else 1)

if __name__ == '__main__':
    main()
