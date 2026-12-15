# -*- coding: utf-8 -*-
"""
RAG系统 - 检索增强生成
用于提升AI生成QL代码的能力
"""
import os
import json
from pathlib import Path
from typing import List, Dict, Optional
import re
from dataclasses import dataclass
from collections import Counter
import hashlib

from mylogger import get_logger

logger = get_logger()

@dataclass
class Document:
    """文档类"""
    id: str
    content: str
    metadata: Dict
    embedding: Optional[List[float]] = None

class SimpleEmbedding:
    """简单的文本嵌入实现（基于TF-IDF）"""
    
    def __init__(self):
        self.vocab = {}
        self.idf = {}
        self.documents = []
    
    def fit(self, documents: List[str]):
        """训练嵌入模型"""
        self.documents = documents
        self._build_vocab()
        self._compute_idf()
    
    def _build_vocab(self):
        """构建词汇表"""
        word_doc_count = Counter()
        
        for doc in self.documents:
            words = self._tokenize(doc)
            unique_words = set(words)
            for word in unique_words:
                word_doc_count[word] += 1
        
        self.vocab = {word: idx for idx, word in enumerate(word_doc_count.keys())}
    
    def _tokenize(self, text: str) -> List[str]:
        """分词"""
        # 简单的分词：转换为小写，按非字母数字分割
        text = text.lower()
        words = re.findall(r'\b\w+\b', text)
        return words
    
    def _compute_idf(self):
        """计算IDF"""
        n_docs = len(self.documents)
        for word in self.vocab:
            doc_count = sum(1 for doc in self.documents if word in self._tokenize(doc))
            self.idf[word] = max(1.0, n_docs / (doc_count + 1))
    
    def embed(self, text: str) -> List[float]:
        """将文本转换为向量"""
        if not self.vocab:
            return []
        
        words = self._tokenize(text)
        word_count = Counter(words)
        
        # 创建TF-IDF向量
        vector = [0.0] * len(self.vocab)
        for word, count in word_count.items():
            if word in self.vocab:
                idx = self.vocab[word]
                tf = count / len(words)
                idf = self.idf.get(word, 1.0)
                vector[idx] = tf * idf
        
        return vector

class VectorStore:
    """向量存储"""
    
    def __init__(self):
        self.documents: List[Document] = []
        self.embedding_model = SimpleEmbedding()
        self.indexed = False
    
    def add_document(self, doc: Document):
        """添加文档"""
        self.documents.append(doc)
        self.indexed = False
    
    def add_documents(self, docs: List[Document]):
        """批量添加文档"""
        self.documents.extend(docs)
        self.indexed = False
    
    def index(self):
        """构建索引"""
        if not self.documents:
            logger.warning("没有文档需要索引")
            return
        
        # 训练嵌入模型
        texts = [doc.content for doc in self.documents]
        self.embedding_model.fit(texts)
        
        # 为每个文档生成嵌入
        for doc in self.documents:
            doc.embedding = self.embedding_model.embed(doc.content)
        
        self.indexed = True
        logger.info(f"索引构建完成，共 {len(self.documents)} 个文档")
    
    def search(self, query: str, top_k: int = 3) -> List[Document]:
        """搜索最相关的文档"""
        if not self.indexed:
            self.index()
        
        if not self.documents:
            return []
        
        # 生成查询向量
        query_embedding = self.embedding_model.embed(query)
        
        if not query_embedding:
            return self.documents[:top_k]
        
        # 计算相似度（余弦相似度）
        similarities = []
        for doc in self.documents:
            if doc.embedding:
                similarity = self._cosine_similarity(query_embedding, doc.embedding)
                similarities.append((similarity, doc))
        
        # 按相似度排序
        similarities.sort(key=lambda x: x[0], reverse=True)
        
        # 返回top_k个文档
        return [doc for _, doc in similarities[:top_k]]
    
    def _cosine_similarity(self, vec1: List[float], vec2: List[float]) -> float:
        """计算余弦相似度"""
        if len(vec1) != len(vec2):
            return 0.0
        
        dot_product = sum(a * b for a, b in zip(vec1, vec2))
        norm1 = sum(a * a for a in vec1) ** 0.5
        norm2 = sum(b * b for b in vec2) ** 0.5
        
        if norm1 == 0 or norm2 == 0:
            return 0.0
        
        return dot_product / (norm1 * norm2)

class RAGSystem:
    """RAG系统"""
    
    def __init__(self, store_dir: str = "./rag_store"):
        self.store_dir = Path(store_dir)
        self.store_dir.mkdir(exist_ok=True)
        self.vector_store = VectorStore()
        self.loaded = False
    
    def load_documents(self):
        """加载文档"""
        if self.loaded:
            return
        
        # 加载成功QL示例
        self._load_successful_queries()
        
        # 加载CodeQL知识文档
        self._load_knowledge_docs()
        
        # 构建索引
        self.vector_store.index()
        self.loaded = True
        logger.info(f"RAG系统加载完成，共 {len(self.vector_store.documents)} 个文档")
    
    def _load_successful_queries(self):
        """加载成功的QL查询示例"""
        examples_dir = self.store_dir / "examples"
        if not examples_dir.exists():
            examples_dir.mkdir(exist_ok=True)
            return
        
        for file in examples_dir.glob("*.json"):
            try:
                with open(file, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                
                if isinstance(data, list):
                    for item in data:
                        self._add_query_document(item)
                elif isinstance(data, dict):
                    self._add_query_document(data)
            except Exception as e:
                logger.error(f"加载文件 {file} 失败: {e}")
    
    def _add_query_document(self, item: Dict):
        """添加查询文档"""
        if 'query' not in item:
            return
        
        doc_id = hashlib.md5(item['query'].encode()).hexdigest()
        
        # 构建文档内容
        content_parts = []
        
        # 添加漏洞类型
        if 'vulnerability_type' in item:
            content_parts.append(f"漏洞类型: {item['vulnerability_type']}")
        
        # 添加描述
        if 'description' in item:
            content_parts.append(f"描述: {item['description']}")
        
        # 添加查询代码
        content_parts.append(f"查询代码:\n{item['query']}")
        
        # 添加元数据
        if 'metadata' in item:
            metadata = item['metadata']
            content_parts.append(f"元数据: {json.dumps(metadata, ensure_ascii=False)}")
        
        content = "\n\n".join(content_parts)
        
        # 创建文档
        doc = Document(
            id=doc_id,
            content=content,
            metadata={
                'type': 'successful_query',
                'vulnerability_type': item.get('vulnerability_type', 'unknown'),
                'file': item.get('file', ''),
                'query': item.get('query', '')
            }
        )
        
        self.vector_store.add_document(doc)
    
    def _load_knowledge_docs(self):
        """加载知识文档"""
        # 加载Python知识文档
        python_knowledge_dir = Path('./python_knowledge')
        if python_knowledge_dir.exists():
            for file in python_knowledge_dir.glob("*.md"):
                try:
                    with open(file, 'r', encoding='utf-8') as f:
                        content = f.read()
                    
                    doc_id = hashlib.md5(content.encode()).hexdigest()
                    
                    doc = Document(
                        id=doc_id,
                        content=content,
                        metadata={
                            'type': 'knowledge',
                            'file': file.name,
                            'source': 'python_knowledge'
                        }
                    )
                    
                    self.vector_store.add_document(doc)
                except Exception as e:
                    logger.error(f"加载知识文档 {file} 失败: {e}")
        
        # 加载Java知识文档
        java_knowledge_dir = Path('./java_knowledge')
        if java_knowledge_dir.exists():
            for file in java_knowledge_dir.glob("*.md"):
                try:
                    with open(file, 'r', encoding='utf-8') as f:
                        content = f.read()
                    
                    doc_id = hashlib.md5(content.encode()).hexdigest()
                    
                    doc = Document(
                        id=doc_id,
                        content=content,
                        metadata={
                            'type': 'knowledge',
                            'file': file.name,
                            'source': 'java_knowledge'
                        }
                    )
                    
                    self.vector_store.add_document(doc)
                    logger.info(f"加载Java知识文档: {file.name}")
                except Exception as e:
                    logger.error(f"加载Java知识文档 {file} 失败: {e}")
    
    def retrieve(self, query: str, vulnerability_type: str = None, top_k: int = 3) -> List[Dict]:
        """检索相关文档"""
        if not self.loaded:
            self.load_documents()
        
        # 构建检索查询
        search_query = query
        if vulnerability_type:
            search_query = f"{vulnerability_type} {query}"
        
        # 搜索文档
        docs = self.vector_store.search(search_query, top_k=top_k * 2)
        
        # 过滤和排序结果
        results = []
        for doc in docs:
            # 如果指定了漏洞类型，优先返回匹配的文档
            if vulnerability_type and doc.metadata.get('vulnerability_type') == vulnerability_type:
                results.append({
                    'content': doc.content,
                    'metadata': doc.metadata,
                    'relevance': 'high'
                })
            else:
                results.append({
                    'content': doc.content,
                    'metadata': doc.metadata,
                    'relevance': 'medium'
                })
        
        # 按相关性排序
        results.sort(key=lambda x: 0 if x['relevance'] == 'high' else 1)
        
        return results[:top_k]
    
    def add_successful_query(self, vulnerability_type: str, query: str, 
                          description: str = "", metadata: Dict = None):
        """添加成功的查询到示例库"""
        examples_dir = self.store_dir / "examples"
        examples_dir.mkdir(exist_ok=True)
        
        # 创建文档
        doc = {
            'vulnerability_type': vulnerability_type,
            'query': query,
            'description': description,
            'metadata': metadata or {},
            'timestamp': str(Path.cwd().stat().st_mtime)
        }
        
        # 保存到文件
        file_path = examples_dir / f"{vulnerability_type}.json"
        existing_docs = []
        
        if file_path.exists():
            try:
                with open(file_path, 'r', encoding='utf-8') as f:
                    existing_docs = json.load(f)
            except Exception:
                pass
        
        existing_docs.append(doc)
        
        with open(file_path, 'w', encoding='utf-8') as f:
            json.dump(existing_docs, f, ensure_ascii=False, indent=2)
        
        # 重新加载文档
        self.loaded = False
        self.load_documents()
        
        logger.info(f"成功查询已添加到示例库: {vulnerability_type}")

# 全局RAG实例
_rag_system = None

def get_rag_system() -> RAGSystem:
    """获取RAG系统实例"""
    global _rag_system
    if _rag_system is None:
        _rag_system = RAGSystem()
        _rag_system.load_documents()
    return _rag_system

if __name__ == '__main__':
    # 测试RAG系统
    rag = RAGSystem()
    rag.load_documents()
    
    # 测试检索
    query = "URL重定向漏洞检测"
    results = rag.retrieve(query)
    
    print(f"检索到 {len(results)} 个相关文档:")
    for i, result in enumerate(results):
        print(f"\n=== 文档 {i+1} ===")
        print(f"相关性: {result['relevance']}")
        print(f"类型: {result['metadata'].get('type', 'unknown')}")
        print(f"内容预览: {result['content'][:200]}...")
