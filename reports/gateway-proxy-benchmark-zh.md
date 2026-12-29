# NexusClaw 零依赖 AI 治理反向代理网关 — 10,000 次请求压测与治理基准报告

## 1. 客观适用边界声明

在参考本文的吞吐量与延迟数据前，建议团队先结合自身阶段判断是否需要引入独立的 AI 治理反向代理网关：

- **不建议引入本网关的场景**：若项目处于 1-2 周的单人概念验证（POC）阶段、个人效率脚本或不含真实客户敏感信息与多角色合规审计要求的轻量内部应用，直接调用大模型厂商 API，或采用 Dify、Coze、n8n 等轻量工作流编排工具，在开发速度与运维成本上更具优势。
- **适合引入本网关的场景**：当多个企业业务角色（`frontline_agent`、`regional_manager`、`admin_compliance`、`external_readonly`）共同访问 OpenAI 兼容、阿里云 DashScope 或 Anthropic 等上游模型接口（例如某头部定制家居企业的售前售后协作助手、某医疗设备企业的临床与维保知识库问答），并且安全合规团队明确要求入模前确定性 PII 脱敏、零第三方运行时供应链依赖、跨分片 SSE 流式安全还原以及可离线验真的防篡改审计账本时，本网关可直接作为生产 Sidecar 或边缘代理部署。

## 2. 测试环境与方法说明

- **运行环境**：Node.js `v24.10.0`（0 个外部运行时依赖；仅使用原生内置 `node:sqlite`、`node:crypto`、`node:http`、`node:stream`）
- **压测框架**：`scripts/run-10k-stress.mjs` 直接调用可组合的 `createGatewayHandler()` HTTP 处理管道（与 `bin/nexusclaw-proxy.mjs` 挂载到 `http.createServer` 的是同一套逻辑），上游接入确定性模拟服务，并在所有 SSE 流式响应中**刻意将每一个保险库占位符切分到 3 个不规则分片**（例如 `"[CN_PH"`、`"ONE_a1b"`、`"2c3d4]"`），以真实检验边界前瞻状态机。
- **审计持久化**：全部 10,000 次请求均实时写入本地持久化 SQLite3 WAL 数据库（`results/stress-10k-audit.sqlite`），并逐行计算 SHA-256 哈希链。
- **口径说明**：本报告中的延迟数据反映纯网关治理开销（角色鉴权、JSON 校验、Unicode 绕过规范化、9 类校验和 PII 保险库替换、高危模式拦截、SSE 前瞻还原、Prometheus 指标计数及 SQLite3 哈希链落盘），未计入公网大模型推理 RTT（通常在 300 ms 至 3,000 ms），以便客观隔离网关自身耗时。

## 3. 总体实测指标（`results/stress-10k-report.json`）

| 测试维度 | 实测数值 | 说明 |
| --- | --- | --- |
| 总请求数 | 10,000 次 | 10,000 通过 / 0 失败（通过率 100.0%） |
| 总耗时 | 928.03 ms | 包含全部 10,000 行持久化 SQLite3 写入 |
| 综合吞吐量 | 10,775.53 req/s | 单进程 Node.js 事件循环 |
| 延迟 — Min / Mean | 0.029 ms / 0.088 ms | 亚毫秒级治理开销 |
| 延迟 — p50 / p95 / p99 | 0.072 ms / 0.121 ms / 0.353 ms | 99 分位仍低于 0.4 ms |
| 延迟 — Max | 3.922 ms | WAL Checkpoint 与 V8 GC 尾延迟毛刺 |
| 上游原始 PII 泄露数 | 0 / 9,000 转发请求 | 对每一条发送至上游的序列化请求体逐一核验 |
| SSE 跨分片占位符还原准确率 | 3,500 / 3,500（100.0%） | 0 次半截占位符泄露，0 次越权明文泄露 |
| BOM/SKU 工业编码误杀率 | 0 / 1,000（0.0%） | `BOM-2026-...`、`SKU: ...`、`SN: ...`、`PART-...` 全部完整保留 |
| `"SSN: "` 边界召回率 | 500 / 500（100.0%） | 前置 `\b` 确保 `"SN"` 序列号规则绝不误抑制 `"SSN: "` |
| 故障关闭拦截率 | 1,000 / 1,000（100.0%） | 400 缺失/非法角色、300 违规指令、300 畸形 JSON |
| SQLite3 万行哈希链校验耗时 | 32.457 ms | 10,000 / 10,000 行 SHA-256 链完整通过（库文件 3.72 MB） |

## 4. 分场景压测明细（`results/stress-10k-summary.csv`）

| 压测队列 | 协议 | 模式 | 请求数 | 通过率 | p50 (ms) | p95 (ms) | p99 (ms) | Max (ms) | 有效吞吐 |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `openai_json_pii` | OpenAI | JSON | 2,500 | 100.0% | 0.068 | 0.116 | 0.328 | 3.922 | 12,094.98 req/s |
| `openai_sse_split_tokens` | OpenAI | SSE | 2,000 | 100.0% | 0.090 | 0.178 | 0.425 | 1.674 | 9,050.11 req/s |
| `dashscope_json_and_sse` | DashScope | 混合 | 1,800 | 100.0% | 0.072 | 0.102 | 0.244 | 1.726 | 11,819.17 req/s |
| `anthropic_json_and_sse` | Anthropic | 混合 | 1,700 | 100.0% | 0.075 | 0.113 | 0.217 | 2.195 | 11,015.58 req/s |
| `bom_sku_hard_negatives` | OpenAI | JSON | 1,000 | 100.0% | 0.058 | 0.088 | 0.170 | 2.146 | 13,203.33 req/s |
| `fail_closed_security` | 混合 | JSON | 1,000 | 100.0% | 0.047 | 0.118 | 0.554 | 2.375 | 13,835.59 req/s |

![Gateway 10k Latency and Throughput](../charts/gateway-10k-latency-throughput.svg)

## 5. 关键工程发现与生产部署注意事项

1. **SSE 流式治理开销可控**：在所有占位符被人为切分的 `openai_sse_split_tokens` 队列中，单次请求平均耗时为 `0.110 ms`（`p99: 0.425 ms`），仅比非流式 JSON（均值 `0.083 ms`）增加约 `0.027 ms`。由于 `StreamingTokenRestorer` 仅对合法占位符前缀执行最多 23 字符的有界缓冲，普通文本直通输出，对大模型首字延迟（TTFT）几乎无体感影响。
2. **压测暴露并修复的真实正则边界缺陷**：首轮压测中，`BLOCK_SHELL_DESTRUCTIVE` 规则在 `rm -rf /` 末尾误加了 `\b`；由于 `/` 属于非单词字符，当其后跟随空格时无法触发词边界匹配，导致 100 条 Shell 攻击样本漏拦（拦截率跌至 90%）。移除非单词字符后的无效 `\b` 后，全部 1,000 条安全拦截用例立即恢复 100.0% 拦截。
3. **生产上线需提前规划的局限性**：
   - SQLite3 WAL 非常适合单实例或 Sidecar 模式的低延迟防篡改本地留痕（万行全量校验仅 `32.457 ms`）；若采用多副本水平扩容集群，应配合定时将已签名哈希段归档至中心化只追加对象存储或共享审计库，并在边缘代理（NGINX / Kong / Envoy）启用全局分布式限流作为补充。
   - 确定性校验和引擎专注于结构化 PII（身份证、手机号、银行卡、IBAN、SSN、邮箱、MyNumber、台湾身份证、德国税号），不能替代面向非结构化长文本（如未公开财报预测或完整自然语言地址）的语义级 DLP 分类器，两者可按需叠加使用。

## 6. 一键复现命令

```bash
npm run all
```

执行后将离线重新生成 `results/stress-10k-report.json`、`results/stress-10k-summary.csv`、`results/stress-10k-audit.sqlite` 与 `charts/gateway-10k-latency-throughput.svg`，并运行 `test/gateway.test.mjs` 中的全部 22 项自动化测试。
