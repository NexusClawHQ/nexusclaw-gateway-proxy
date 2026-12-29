# NexusClaw 零外部依赖生产级 AI 治理反向代理网关 (`nexusclaw-gateway-proxy`)

> **适用边界声明（请先阅读）**：如果您正在开展 1-2 周的单人概念验证（POC）、个人自动化任务，或处理不含真实客户隐私数据与多角色审计要求的内部工具，直接调用大模型原生 API 或使用 Dify、Coze、n8n 等轻量工作流工具会更省心、上手更快。本反向代理网关面向多角色并发访问大模型接口的企业生产场景（例如某头部定制家居企业的客服与订单协作、某医疗设备企业的售后与合规问答），在**零外部运行时依赖**的前提下提供入模前确定性 PII 脱敏、跨分片 SSE 流式按角色还原、YAML 策略热更新与防篡改 SQLite3 审计账本。

## 架构概览

`nexusclaw-gateway-proxy` 部署在企业业务应用（或 NGINX / Kong / Envoy 边缘代理）与上游大模型接口之间。整个运行时仅使用 **Node.js 24 原生内置模块**（`node:http`、`node:https`、`node:crypto`、`node:sqlite`、`node:fs`、`node:path`、`node:stream`、`node:events`、`node:perf_hooks`），无需安装任何第三方运行时依赖包。

```
业务应用 / Sidecar (携带 X-NexusClaw-Role: frontline_agent | regional_manager | admin_compliance)
        |
        v
+---------------------------------------------------------------------------------+
|                   nexusclaw-gateway-proxy (零外部运行时依赖)                     |
|                                                                                 |
|  1. 故障关闭（Fail-Closed）角色鉴权 + 协议白名单 + 按角色限流 (config/policy.yaml)|
|  2. 入模前校验和 PII 保险库（9类实体 + ZWSP/BiDi 规范化 + BOM/SKU 工业编码保护）  |
|  3. 危险指令/工具调用拦截（破坏性 SQL、Shell 命令、凭据外泄特征）                 |
|  4. 多协议上游适配器（OpenAI 兼容 | 阿里云 DashScope | Anthropic Messages）       |
|  5. 跨分片边界安全的 SSE 前瞻还原器（按角色掩码展示或带回执还原）                 |
|  6. SQLite3 WAL SHA-256 哈希链审计账本（仅记录元数据，绝不落盘原始 PII）          |
|  7. 可观测与运维接口：/health、/metrics (Prometheus)、/admin/*                   |
+---------------------------------------------------------------------------------+
        |
        v (仅发送带类型保险库占位符，上游模型零接触原始 PII)
上游模型服务（OpenAI / DeepSeek / vLLM / Ollama / 阿里云通义千问 DashScope / Anthropic）
```

## 核心工程能力

1. **三协议上游适配器（`src/protocols.mjs`）**：
   - **OpenAI 兼容协议（`POST /v1/chat/completions`）**：兼容 OpenAI、DeepSeek、vLLM、Ollama 及 Qwen OpenAI 兼容接口，支持非流式 JSON、SSE 流式（`data: {...}\n\n` 与 `[DONE]`）、多模态 `content[]` 数组、`reasoning_content` 以及 `tool_calls[].function.arguments`。
   - **阿里云 DashScope（`POST /api/v1/services/aigc/text-generation/generation`）**：支持 `input.messages` 与 `input.prompt`，还原 `output.choices` 与 `output.text`，并完整支持增量 SSE 流式输出。
   - **Anthropic Messages（`POST /v1/messages`）**：支持 `system`、`messages[]` 内容块（`text`、`tool_use`、`tool_result`）、`content[].text` 以及 Anthropic SSE（`event: content_block_delta`）。

2. **入模前确定性校验和 PII 引擎与 BOM/SKU 防误杀（`src/pii-engine.mjs`）**：
   - 基于数学校验和识别 9 类敏感实体：中国大陆居民身份证号（GB 11643-1999 ISO 7064 Mod 11-2）、中国大陆手机号、银行卡号（IIN 网络前缀 + Luhn 算法）、ISO 13616 IBAN（Mod-97-10）、美国 SSN、电子邮箱、日本 MyNumber（12位校验位）、中国台湾地区身份证号及德国 Steuer-ID（BZSt 频次规则 + ISO 7064 Mod 11,10）。
   - **Unicode 绕过规范化**：识别并清除零宽字符（`\u200B`）、双向控制覆盖符（`\u202E`）、全角数字与连字符同形字，同时精确映射回原始文本区间。
   - **工业 BOM/SKU 负样本保护**：对 `BOM`、`SKU`、`SN`、`PN`、`PART`、`LOT`、`MAT` 等工业物料编码前缀使用前置词边界 `\b`，既可完整保留 `BOM-2026-13800138000`、`SKU: 6222021001112222333`、`SN: 123-45-6789` 等产线编号，又确保 `"SSN: 123-45-6789"` 不会被 `SN` 规则误抑制。

3. **跨分片边界安全的 SSE 流式前瞻还原器（`src/sse-stream-filter.mjs`）**：
   - 当上游模型将占位符（如 `[CN_PHONE_a1b2c3d4]`）任意切分到多个 SSE 分片（如 `"[CN_PH"`、`"ONE_a1b"`、`"2c3d4]"`）时，状态机仅对合法的占位符前缀进行有界缓冲（最长 23 字符），完整拼合后按 `X-NexusClaw-Role` 策略即时输出。
   - 不含 `[` 或非占位符括号（如 `[1, 2]`、`[备注]`）的普通文本零停顿直通输出。
   - `frontline_agent` 与 `regional_manager` 角色仅见脱敏掩码（如 `138****8000`）；`external_readonly` 保留占位符；`admin_compliance` 合规角色可按需还原原值并自动签发 SHA-256 还原审计回执头 `X-NexusClaw-Restore-Receipt`。

4. **YAML 策略热加载与异常自动回滚（`src/policy-loader.mjs`）**：
   - 内置零依赖严格 YAML 子集解析器与 Schema / 正则预编译校验器。
   - 调用 `POST /admin/policy/reload`（或服务端开启 `--watch`）时先完整解析并验证新策略，通过后原子切换；若配置文件存在语法错误或非法正则，自动回滚保留上一份有效策略（返回 `HTTP 422`），不中断在线业务流量。

5. **SQLite3 防篡改 SHA-256 哈希链审计账本（`src/audit-ledger.mjs`）**：
   - 基于 Node.js 内置 `node:sqlite`（`DatabaseSync`，开启 WAL 模式）。
   - 逐条记录 `request_id`、`ts`、`protocol`、`role`、`model`、`pii_count`、`entity_types_json`、`decision`、`latency_ms`、`prev_hash`、`entry_hash`，**严禁落盘任何原始 PII 明文**。
   - `GET /admin/audit/verify` 全表重算 SHA-256 哈希链，若数据库任意单列被手工修改，立即返回 `HTTP 409` 并指出首个被篡改记录的 `firstBrokenId`。

6. **可观测性与生产部署模板（`openapi.yaml`、`deploy/`）**：
   - `openapi.yaml` 提供符合 OpenAPI 3.1.0 规范的 7 个端点完整接口定义。
   - `GET /metrics` 输出标准 Prometheus 指标：`nexusclaw_proxy_requests_total`、`nexusclaw_proxy_pii_redacted_total`、`nexusclaw_proxy_blocked_total`、`nexusclaw_proxy_latency_ms_bucket` 与 `nexusclaw_proxy_policy_reloads_total`。
   - `deploy/` 目录开箱提供 `Dockerfile`、`docker-compose.yml`、`nginx-sidecar.conf`、`kong-upstream.yaml` 与 `envoy-filter.yaml`。

## 快速启动与验证

```bash
# 一键执行：10,000 次真实网关压测 + 生成矢量 SVG 图表 + 22 项自动化测试
npm run all

# 启动离线演示服务（内置跨分片 SSE 模拟上游，便于本地联调）
npm run start:demo

# 启动生产反向代理服务并开启 YAML 策略热更新监听
UPSTREAM_OPENAI_URL=https://api.openai.com \
UPSTREAM_DASHSCOPE_URL=https://dashscope.aliyuncs.com \
UPSTREAM_ANTHROPIC_URL=https://api.anthropic.com \
node --no-warnings=ExperimentalWarning bin/nexusclaw-proxy.mjs --port 8787 --watch
```

## 10,000 次请求压力测试实测摘要

以下结果基于 Node.js `v24.10.0` 运行 `npm run stress` 实测采集，所有 10,000 条请求均经完整 `createGatewayHandler()` 处理管道并真实写入持久化 SQLite3 文件 `results/stress-10k-audit.sqlite`（不含外部大模型公网 RTT）：

| 实测指标 | 实测数值 |
| --- | --- |
| 总执行请求数 | 10,000 次（通过率 100.0%，失败 0 次） |
| 综合吞吐量 | 10,775.53 req/s（总耗时 928.03 ms） |
| 网关处理延迟 | p50: 0.072 ms / p95: 0.121 ms / p99: 0.353 ms / max: 3.922 ms |
| 上游模型原始 PII 泄露数 | 0 / 9,000 转发请求（0.0%） |
| SSE 跨分片占位符还原准确率 | 3,500 / 3,500 流式请求（100.0%，0 次半截占位符泄露） |
| BOM/SKU 工业编码误杀率 | 0 / 1,000（0.0%） |
| `"SSN: "` 边界召回率（区分 `"SN: "`） | 500 / 500（100.0%） |
| 故障关闭拦截率 | 1,000 / 1,000（100.0%：400 越权角色 / 300 违规模式 / 300 畸形 JSON） |
| SQLite3 万行 SHA-256 链校验耗时 | 32.457 ms（10,000 / 10,000 行全部通过） |
| 自动化测试套件（`npm test`） | 22 / 22 全部通过 |

完整分场景测试数据请参阅 `reports/gateway-proxy-benchmark-zh.md` 及图表 `charts/gateway-10k-latency-throughput.svg`。

## 接口端点一览

| HTTP 方法 | 路径 | 功能说明 | 鉴权要求 |
| --- | --- | --- | --- |
| `POST` | `/v1/chat/completions` | OpenAI / DeepSeek / vLLM / Ollama 代理（JSON + SSE） | `X-NexusClaw-Role` |
| `POST` | `/api/v1/services/aigc/text-generation/generation` | 阿里云 DashScope 代理（JSON + SSE） | `X-NexusClaw-Role` |
| `POST` | `/v1/messages` | Anthropic Messages 代理（JSON + SSE） | `X-NexusClaw-Role` |
| `GET` | `/health` | 策略哈希、SQLite 审计链状态与运行时长 | 内网访问 |
| `GET` | `/metrics` | Prometheus 文本指标暴露（v0.0.4） | 内网访问 |
| `GET` | `/admin/audit/verify` | SQLite3 SHA-256 哈希链实时完整性校验 | `admin_access: true` |
| `POST` | `/admin/policy/reload` | 触发 YAML 策略热更新（失败自动回滚） | `admin_access: true` |
