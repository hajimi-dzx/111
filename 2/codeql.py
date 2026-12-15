# -*- coding: utf-8 -*-
"""
Created on Mon Oct 20 08:54:35 2025

@author: 84401
"""

from config import CODE_QL_PATH, IS_WINDOWS

import subprocess
import threading
import uuid
import json
import os
import time
from datetime import datetime
from enum import Enum
from typing import Dict, Any, Optional, List

from mylogger import get_logger
logger = get_logger()


class TaskStatus(Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


class CodeQLTask:
    def __init__(self, ticket: str, task_type: str, command: List[str]):
        self.ticket = ticket
        self.task_type = task_type
        self.command = command
        self.status = TaskStatus.PENDING
        self.start_time = None
        self.end_time = None
        self.output = ""
        self.error = ""
        self.return_code = None
        self.thread = None

    def run(self):
        """在后台线程中运行任务"""
        self.status = TaskStatus.RUNNING
        self.start_time = datetime.now()
        logger.debug(' '.join(self.command))
        try:
            # 执行命令并捕获输出
            process = subprocess.Popen(
                self.command,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding='utf8',
                shell = IS_WINDOWS,
            )
            
            stdout, stderr = process.communicate()
            self.return_code = process.returncode
            self.output = stdout
            self.error = stderr
            
            if self.return_code == 0:
                self.status = TaskStatus.COMPLETED
            else:
                self.status = TaskStatus.FAILED
                
        except Exception as e:
            self.status = TaskStatus.FAILED
            self.error = str(e)
            self.return_code = -1
            
        finally:
            self.end_time = datetime.now()


class CodeQLInterface:
    def __init__(self, codeql_path: str = CODE_QL_PATH):
        self.codeql_path = codeql_path
        self.tasks: Dict[str, CodeQLTask] = {}
        
        # 验证codeql命令是否可用
        try:
            subprocess.run([codeql_path, "--version"], 
                         capture_output=True, check=True)
        except (subprocess.CalledProcessError, FileNotFoundError):
            raise ValueError(f"CodeQL命令不可用: {codeql_path}")

    def _generate_ticket(self) -> str:
        """生成唯一的任务票据"""
        return str(uuid.uuid4())

    def create_database(self, source_path: str, database_path: str, 
                       language: str, build_command: Optional[str] = None) -> str:
        """
        创建CodeQL数据库
        
        Args:
            source_path: 源代码路径
            database_path: 数据库保存路径
            language: 编程语言 (cpp, java, javascript, python等)
            build_command: 构建命令 (对于需要编译的语言)
            
        Returns:
            ticket: 任务票据
        """
        command = [self.codeql_path, "database", "create", database_path, 
                  "--language", language, "--source-root", source_path, "--overwrite", "--build-mode=none"]
        if build_command:
            command.extend(["--command", build_command])
        
        ticket = self._generate_ticket()
        task = CodeQLTask(ticket, "create_database", command)
        self.tasks[ticket] = task
        
        # 在后台线程中运行任务
        thread = threading.Thread(target=task.run)
        task.thread = thread
        thread.start()
        
        return ticket

    def run_query(self, database_path: str, query_path: str, 
                 output_path: str) -> str:
        """
        运行CodeQL查询
        
        Args:
            database_path: 数据库路径
            query_path: 查询文件路径
            output_path: 结果输出路径 (可选)
            additional_packs: 额外的包路径列表
            
        Returns:
            ticket: 任务票据
        """
        command = [self.codeql_path, "database", "analyze", 
                  database_path, query_path, "--format=sarif-latest", f"--output={output_path}", 
                  "--no-group-results"]  #保证和vscode一致
        
        ticket = self._generate_ticket()
        task = CodeQLTask(ticket, "run_query", command)
        self.tasks[ticket] = task
        
        # 在后台线程中运行任务
        thread = threading.Thread(target=task.run)
        task.thread = thread
        thread.start()
        
        return ticket

    def get_task_status(self, ticket: str) -> Dict[str, Any]:
        """
        获取任务状态（以后可能的Web调用）
        
        Args:
            ticket: 任务票据
            
        Returns:
            包含任务状态的字典
        """
        result = {
            "ticket": ticket,
            "task_type": None,
            "status": None,
            "start_time": None,
            "end_time": None,
            "message": f"Ticket {ticket} not found.",
            "output": None
        }
        
        if ticket not in self.tasks:
            return result
        task = self.tasks[ticket]
        
        result["task_type"] = task.task_type
        result["status"] = task.status.value
        result["start_time"] = task.start_time.isoformat() if task.start_time else None
        result["end_time"] = task.end_time.isoformat() if task.end_time else None
        
        if task.status == TaskStatus.RUNNING:
            result["message"] = "任务正在运行中..."
            
        elif task.status == TaskStatus.PENDING:
            result["message"] = "任务等待中..."
            
        elif task.status == TaskStatus.COMPLETED:
            result["message"] = "任务已完成"
            result["output"] = task.output
                
        elif task.status == TaskStatus.FAILED:
            result["message"] = "任务执行失败，原因：" + task.error
        
        return result
    def get_task_result(self, ticket: str) -> Dict[str, Any]:
        """
        获取任务结果（日常调用）
        
        Args:
            ticket: 任务票据
            
        Returns:
            包含任务结果的字典
            {"success"
             "message"
             }
        """
        if ticket not in self.tasks:
            return {
                "success":False,
                "message":f"Ticket {ticket} not found."
            }
        
        task = self.tasks[ticket]
        result = {
            "success":None,
            "message":None,
            "running":None
            }
        if task.status == TaskStatus.RUNNING:
            result["message"] = "任务正在运行中..."
            result["running"] = True
        elif task.status == TaskStatus.PENDING:
            result["message"] = "任务等待中..."
            result["running"] = True
        elif task.status == TaskStatus.COMPLETED:
            result["message"] = "任务已完成"
            result["success"] = True
            result["running"] = False
                
        elif task.status == TaskStatus.FAILED:
            result["message"] = task.error
            result["running"] = False
            result["success"] = False
        
        return result
        
        
    def wait_for_completion(self, ticket: str, timeout: Optional[float] = None) -> Dict[str, Any]:
        """
        等待任务完成
        
        Args:
            ticket: 任务票据
            timeout: 超时时间(秒)
            
        Returns:
            最终的任务状态
        """
        if ticket not in self.tasks:
            return {
                "status": "not_found",
                "message": f"未找到票据: {ticket}"
            }
        
        task = self.tasks[ticket]
        if task.thread:
            task.thread.join(timeout)
        
        return self.get_task_status(ticket)

    def cleanup_task(self, ticket: str):
        """
        清理已完成的任务
        
        Args:
            ticket: 任务票据
        """
        if ticket in self.tasks:
            task = self.tasks[ticket]
            if task.status in [TaskStatus.COMPLETED, TaskStatus.FAILED]:
                del self.tasks[ticket]
    
    def decode_bqrs(self, bqrs_file, output_format = "json"):
        """
        使用CodeQL命令行工具解码BQRS文件
        
        Args:
            bqrs_file (str): BQRS文件路径
            output_format (str): 输出格式，如 "csv", "json", "sarif" 等
        
        Returns:
            str: 解码后的内容，如果失败返回None
        """
        
        try:
            if not os.path.exists(bqrs_file):
                print(f"错误: BQRS文件不存在: {bqrs_file}")
                return None

            decode_command = [self.codeql_path, "bqrs", "decode", "--format", "text", bqrs_file] 
            result = subprocess.run(
                decode_command,
                capture_output=True,
                text=True,
                check=True
            )
            return result.stdout
            
        except subprocess.CalledProcessError as e:
            print(f"命令执行失败，退出码: {e.returncode}")
            print(f"错误输出: {e.stderr}")
            return None
        except FileNotFoundError:
            print("错误: 未找到codeql命令，请确保CodeQL已安装并添加到PATH")
            return None
        except Exception as e:
            print(f"解码过程中发生未知错误: {e}")
            return None

if __name__ == "__main__":
    # 初始化CodeQL接口
    codeql = CodeQLInterface()
    
    try:
        # 示例1: 创建数据库
        print("开始创建数据库...")
        db_ticket = codeql.create_database(
            source_path="./test/testcpp",
            database_path="./test/testdb",
            language="cpp"
        )
        print(f"数据库创建任务票据: {db_ticket}")
        
        # 检查数据库创建状态
        while True:
            result = codeql.get_task_result(db_ticket)
            print(f"数据库创建状态: {result['running']} - {result['message']}")
            
            if not result["running"]:
                break
                
            time.sleep(2)  # 每2秒检查一次
        
        # 示例2: 运行查询
        if result['success']:
            print("开始运行查询...")
            query_ticket = codeql.run_query(
                database_path="./test/testdb",
                query_path="./test/memory_leak_cpp.ql",
                output_path="./test/results.bqrs"
            )
            print(f"查询任务票据: {query_ticket}")
            
            # 等待查询完成
            final_status = codeql.wait_for_completion(query_ticket)
            print(f"查询最终状态: {final_status}")
            
            # 清理任务
            codeql.cleanup_task(db_ticket)
            codeql.cleanup_task(query_ticket)
            
    except Exception as e:
        print(f"发生错误: {e}")
