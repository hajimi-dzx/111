# Java CodeQL 数据流分析基础

## 数据流分析概述

CodeQL for Java 提供了强大的数据流分析能力，用于检测安全漏洞。

## 基本概念

### TaintTracking 模块

TaintTracking 模块提供了污点跟踪分析的基础框架：

```ql
import semmle.code.java.dataflow.TaintTracking
```

### DataFlow::ConfigSig 接口

DataFlow::ConfigSig 是一个签名接口，用于定义数据流配置：

```ql
module MyConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node source) {
    // 定义污点源
  }

  predicate isSink(DataFlow::Node sink) {
    // 定义污点汇
  }

  predicate isAdditionalFlowStep(DataFlow::Node node1, DataFlow::Node node2) {
    // 定义额外的流步骤（可选）
  }
}
```

### TaintTracking::Global

TaintTracking::Global 是一个泛型模块，用于创建全局数据流分析：

```ql
module MyFlow = TaintTracking::Global<MyConfig>;
import MyFlow::PathGraph
```

## 查询模板

### 基本查询模板

```ql
/**
 * @name 漏洞名称
 * @description 漏洞描述
 * @id java/vulnerability-id
 * @kind path-problem
 * @problem.severity error
 * @security-severity 9.8
 * @tags security
 *       external/cwe/cwe-xxx
 */

import java
import semmle.code.java.dataflow.TaintTracking
import semmle.code.java.dataflow.FlowSources

module MyConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node source) {
    source instanceof RemoteFlowSource
  }

  predicate isSink(DataFlow::Node sink) {
    exists(MethodCall mc |
      sink.asExpr() = mc and
      mc.getMethod().hasName("dangerousMethod")
    )
  }

  predicate isAdditionalFlowStep(DataFlow::Node node1, DataFlow::Node node2) {
    false
  }
}

module MyFlow = TaintTracking::Global<MyConfig>;
import MyFlow::PathGraph

from MyFlow::PathNode source, MyFlow::PathNode sink
where MyFlow::flowPath(source, sink)
select sink.getNode(), source, sink, "漏洞描述"
```

## 常见污点源

### RemoteFlowSource

RemoteFlowSource 表示来自远程输入的污点源：

```ql
import semmle.code.java.dataflow.FlowSources

predicate isSource(DataFlow::Node source) {
  source instanceof RemoteFlowSource
}
```

### 其他常见源

- `Parameter` - 方法参数
- `Field` - 类字段
- `ArrayAccess` - 数组访问

## 常见污点汇

### 方法调用

```ql
predicate isSink(DataFlow::Node sink) {
  exists(MethodCall mc |
    sink.asExpr() = mc and
    mc.getMethod().hasName("execute")
  )
}
```

### 参数匹配

```ql
predicate isSink(DataFlow::Node sink) {
  exists(MethodCall mc |
    sink.asExpr() = mc.getAnArgument() and
    mc.getMethod().hasName("dangerousMethod")
  )
}
```

## 路径图导入

对于路径问题查询，需要导入路径图：

```ql
module MyFlow = TaintTracking::Global<MyConfig>;
import MyFlow::PathGraph
```

## 注意事项

1. **模块命名**：模块名称应该清晰且具有描述性
2. **谓词实现**：所有谓词必须正确实现
3. **导入顺序**：确保所有必要的模块都已导入
4. **类型匹配**：确保类型引用正确
5. **路径问题**：对于路径问题，使用 `PathNode` 和 `flowPath`