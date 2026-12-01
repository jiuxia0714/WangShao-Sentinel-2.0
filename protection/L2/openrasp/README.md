# L2 · OpenRASP 运行时防护接入

OpenRASP 填补 WAF 与应用系统调用之间的空白：在函数调用层拦截 SQL 拼接、
命令执行、反序列化、SSRF、路径穿越等行为。

## 支持范围（官方 agent）

| 语言 | 支持 | 接入方式 |
|---|---|---|
| Java | 是 | `-javaagent:/opt/openrasp/rasp.jar` |
| PHP | 是 | `openrasp.so` 扩展 + `rasp.properties` |
| Python / Node.js / Go | 否 | 使用 L2 的 Seccomp/AppArmor + L1 WAF 组合防护 |

## Java 接入示例

```dockerfile
COPY rasp.jar /opt/openrasp/rasp.jar
COPY rasp.properties /opt/openrasp/rasp.properties
ENV JAVA_OPTS="-javaagent:/opt/openrasp/rasp.jar -Dopenrasp.root=/opt/openrasp"
```

## PHP 接入示例

```ini
extension=/opt/openrasp/openrasp.so
openrasp.root_dir=/opt/openrasp
```

## 与 L2 沙箱的关系

OpenRASP 负责**应用层语义**，Seccomp/AppArmor 负责**系统层边界**，两者互补：
即使 RASP 规则被绕过，沙箱仍能阻止 shell 派生、非授权文件访问与异常出网。
