# PCAP UDP 分片重组服务（FastAPI + dpkt + Docker Compose）

设备上报缺数时，网管把镜像口抓到的 Ethernet PCAP 上传到本服务：原件先落盘，
再用 **dpkt 逐包回读**，只处理 **IPv4 UDP 分片**，按 `(源地址, 目的地址, IP ID)`
分组重组。分片支持乱序与重复；收齐的报文每个 key **只返回一份十六进制 UDP 载荷**，
缺片的分组**只报源、目的地址和 IP ID**。支持按请求设置待拼载荷内存上限，超限时
把分片溢写到磁盘，但**所有齐片报文仍会完整还原**。回包给出三项规定指标：
待拼载荷内存峰值、分片额外写盘字节数、原抓包回读包数。

---

## 1. 需求对照

| 需求 | 实现位置 | 说明 |
| --- | --- | --- |
| FastAPI 接收 Ethernet PCAP | `app/main.py` | `POST /api/v1/pcap/reassemble`，multipart `file` |
| 原件存盘后用 dpkt 逐包读 | `app/main.py` → `app/pcap.py` | 上传流先写入 `data/pcaps/<request_id>_<文件名>`，再用 `dpkt.pcap.Reader` 迭代 |
| 只处理 IPv4 UDP 分片 | `app/pcap.py::extract_ipv4_udp_fragment` | 仅 `p==17` 且 `MF=1` 或分片偏移≠0；未分片 UDP、IPv6、TCP/ICMP/ARP 等一律跳过（仍计入回读包数） |
| 同地址对 IP ID 单份抓包不复用 | `app/reassembly.py` | 分组键 `(src, dst, ip_id)`，依赖题目保证；完成后迟到的同 key 帧按重复处理 |
| 分片乱序/重复 | `app/reassembly.py` | 按分片起始偏移落位；同起始偏移的重复片去重计数 |
| 齐片只返回一份 hex UDP 载荷 | `completed[].udp_payload_hex` | 每个 key 恰好一条结果，hex 为 UDP 头之后的载荷 |
| 缺片只报源/目的/IP ID | `missing[]` | 缺片对象严格只有 `src`、`dst`、`ip_id` 三个字段 |
| 可设待拼内存上限，按每读完一包后内存中待拼字节计 | `max_pending_bytes` + `ReassemblyEngine.checkpoint()` | 每个包读入后、新分片入内存后各做一次记账峰值 |
| 超限也要还原所有齐片报文 | 溢写机制 `_enforce_limit/_evict_group` | 超限只触发磁盘溢写，绝不丢片、绝不因限额失败 |
| 回包列三项指标 | `metrics` | `pending_memory_peak_bytes`、`fragment_extra_disk_written_bytes`、`pcap_packets_read` |
| Docker Compose 启动 | `Dockerfile`、`docker-compose.yml` | 一键 `docker compose up --build` |
| 可试齐片/缺片/低内存的 API 请求 | `examples/api_requests.sh`、`samples/` | 自带确定性样例 PCAP 与 `expected.json` 真值 |
| 交付前核对改动并自测 | `tests/`、`scripts/self_test.py`、`test-results/` | 15 个 pytest 用例 + 23 项一键自检 + 真实 uvicorn/curl 实测 |

---

## 2. 目录结构

```
.
├── app/
│   ├── __init__.py
│   ├── config.py          # 环境变量/数据目录/默认限额/上传大小
│   ├── reassembly.py      # 流式重组引擎：分组、去重、补全判定、溢写、指标记账
│   ├── pcap.py            # dpkt 逐包读取、Ethernet/VLAN/IPv4/UDP 分片提取
│   └── main.py            # FastAPI 路由、Pydantic 响应模型、原件落盘
├── scripts/
│   ├── generate_samples.py  # 生成 complete.pcap / missing.pcap / expected.json
│   └── self_test.py         # 不依赖 pytest 的一键自检（引擎 + TestClient）
├── tests/
│   └── test_reassembly.py   # pytest：样例端到端、60 组随机对拍、HTTP API
├── examples/
│   └── api_requests.sh      # 齐片/缺片/低内存/query 限额/422 错误的 curl 序列
├── samples/                 # 预置确定性样例（生成器可随时重建）
│   ├── complete.pcap        # 14 包：2 条齐片报文（乱序+重复）+ 4 个干扰包
│   ├── missing.pcap         # 10 包：1 条齐片 + 1 条缺中间片 + 3 个干扰包
│   └── expected.json        # 每条报文的真值 hex、key、包数、逐片事件流
├── test-results/            # 自测与 curl 实测响应留存（*.json/*.log，gitignore）
├── Dockerfile
├── docker-compose.yml
├── .env.example
├── requirements.txt         # 运行时依赖（版本即本机实测版本）
└── requirements-dev.txt     # pytest / httpx / pyyaml（仅测试用）
```

运行期数据目录 `data/`（已 gitignore）：

- `data/pcaps/<request_id>_<原名>.pcap`：**原件留存**，每次请求一个文件；
- `data/spill/<request_id>/frag-<hash>.bin`：超限额时的分片溢写记录，请求结束即删除。

---

## 3. 用 Docker Compose 启动（推荐）

```bash
# 1) 构建并后台启动（首次会拉 python:3.11-slim 并安装依赖）
docker compose up --build -d

# 2) 健康检查 / 交互文档
curl http://127.0.0.1:8000/healthz
# 浏览器打开 http://127.0.0.1:8000/docs 可直接在 Swagger 上上传试跑

# 3) 跑齐片 / 缺片 / 低内存三组请求（脚本会自动生成缺失的样例）
bash examples/api_requests.sh http://127.0.0.1:8000

# 4) 查看日志 / 停止
docker compose logs -f pcap-reassembly
docker compose down
```

可选配置（复制 `.env.example` 为 `.env` 后由 Compose 自动读取）：

| 变量 | 默认 | 含义 |
| --- | --- | --- |
| `PORT` | `8000` | 宿主机映射端口 |
| `DEFAULT_MAX_PENDING_BYTES` | 空（不限） | 调用方未传限额时的服务端默认值；`0` 表示每片都溢写 |
| `MAX_UPLOAD_BYTES` | `104857600`（100 MiB） | 上传大小上限，超出返回 413 |

Compose 把宿主机 `./data` 挂载到容器 `/data`，原件与溢写文件都落在该卷；
容器内置 `HEALTHCHECK` 打 `/healthz`。

> 本交付所在沙箱**没有 Docker 守护进程也没有 root/sudo**，因此未能在沙箱内实际执行
> `docker compose build`；已用与 `requirements.txt` 完全相同的依赖版本在本机直接运行
> `uvicorn app.main:app`（与 Dockerfile 的 CMD 一致）完成真实 HTTP 验证，
> Compose/YAML/Dockerfile 已通过语法与结构核对。详见第 7 节“实测结果”和第 8 节“未完成项”。

---

## 4. 不带 Docker 的本地运行

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# 生成/重建样例 PCAP（仓库已附带生成好的 samples/，可跳过）
python3 scripts/generate_samples.py

# 启动服务
uvicorn app.main:app --host 0.0.0.0 --port 8000

# 另一个终端：
bash examples/api_requests.sh
```

测试与自检：

```bash
pip install -r requirements-dev.txt
python3 -m pytest -q          # 15 passed
python3 scripts/self_test.py  # 23/23 passed，报告写 test-results/self-test-report.json
```

---

## 5. API 说明

### `POST /api/v1/pcap/reassemble`

`Content-Type: multipart/form-data`

| 字段 | 位置 | 必填 | 说明 |
| --- | --- | --- | --- |
| `file` | form | 是 | 经典 libpcap 格式 Ethernet 抓包（`DLT_EN10MB=1`；也兼容 `DLT_RAW` 与 802.1Q VLAN 帧） |
| `max_pending_bytes` | form 字段 | 否 | 待拼载荷内存上限（字节，≥0） |
| `max_pending_bytes` | query | 否 | 等价写法：`?max_pending_bytes=512` |
| `X-Max-Pending-Bytes` | 请求头 | 否 | 第三种传法 |

优先级：form > query > header > 环境变量 `DEFAULT_MAX_PENDING_BYTES` > 不限。
非法（负数/非整数）返回 `422`；非 PCAP/损坏文件返回 `400`；空文件 `400`；超限上传 `413`。

### 响应（实测精简示例，低内存 512 场景）

```json
{
  "request_id": "fd7109be711a",
  "status": "ok",
  "original_pcap": "/workspace/data/pcaps/fd7109be711a_complete.pcap",
  "uploaded_bytes": 10081,
  "max_pending_bytes": 512,
  "packets_read": 14,
  "fragment_packets_seen": 10,
  "duplicate_fragments": 2,
  "reassembled_count": 2,
  "missing_count": 0,
  "completed": [
    {
      "src": "10.10.0.1", "dst": "10.10.0.2", "ip_id": 1001,
      "udp_src_port": 5001, "udp_dst_port": 6001, "udp_length": 4208,
      "udp_payload_bytes": 4200,
      "udp_payload_hex": "5544502d5245504c41592d434f4d504c4554452d..."
    }
  ],
  "missing": [],
  "metrics": {
    "pending_memory_peak_bytes": 1136,
    "pending_memory_settled_peak_bytes": 112,
    "fragment_extra_disk_written_bytes": 7216,
    "pcap_packets_read": 14
  },
  "accounting": {
    "max_pending_bytes": 512,
    "resident_pending_bytes_at_end": 0,
    "spill_records_written": 8,
    "groups_evicted_to_disk": 7
  }
}
```

缺片场景的 `missing` 形如（严格只有三个键）：

```json
"missing": [ { "src": "10.20.0.5", "dst": "10.20.0.6", "ip_id": 4004 } ]
```

### 三个规定指标的口径（重要）

- **`pcap_packets_read`**：dpkt 从原件迭代出的**全部记录数**（含 ARP/TCP/ICMP/未分片 UDP/坏帧），
  与生成器写入的包数一致。
- **`pending_memory_peak_bytes`（待拼载荷内存峰值）**：按题目要求“每次读完一包后仍留在内存中的
  待拼字节”记账。每个分片**先进入内存**，随后在该包处理点取快照；峰值是所有快照的最大值。
  记账对象是“尚未定稿分组的、去重后的分片载荷字节数”，已定稿报文的分片立即释放。
  因此当单个分片大于限额、或同一包前已驻留其他分片时，该快照可能**瞬时高于**配置限额——
  这正是题目规定的计量点，服务不会因此拒绝或丢数据。
- **`fragment_extra_disk_written_bytes`（分片额外写盘字节数）**：因内存限额被溢写到
  `data/spill` 的**分片载荷字节累计数**（去重后的唯一分片；每条记录另含 8 字节头，
  不计入该指标）。该计数只增不减；分组重组成功、溢写文件删除后计数保留。
- 额外的 `pending_memory_settled_peak_bytes` 是“溢写/定稿结算后”的稳态驻留峰值，
  用于观察限额的实际约束效果（例如限额 512 时该值仅 112，限额 0 时为 0）。

### 内存上限与溢写策略

1. 每包读入 → 解析出分片 → 新分片字节计入所属分组的内存字典（按起始偏移去重）；
2. 取峰值快照；
3. 若 `max_pending_bytes` 已设置且当前内存待拼字节 > 限额：按“驻留字节最多的分组优先”
   （key 作确定性 tie-break）把整组分片以 `!II(start,len)+data` 记录追加到该组溢写文件，
   直到内存回到限额以内；磁盘写失败时该组分片保留在内存（正确性优先）；
4. 每次入片后尝试补全判定：见过 `MF=0` 末片即得到总长，且各区间从 0 开始无缝铺满
   `[0,total)` 才算齐；齐则拼出 IP 载荷、解析前 8 字节 UDP 头、取 `UDP 载荷 = 组装结果[8:]`
   （并用 UDP length 字段做合理裁剪），产出一条 hex 结果并释放该组；
5. 请求结束时仍未齐的分组进入 `missing`（仅 key）；溢写目录整体清理，原件保留。

---

## 6. 可试场景与预期数值（样例由 `scripts/generate_samples.py` 确定性生成）

`complete.pcap`（14 包）：4 个干扰包（ARP 请求、TCP SYN、未分片 UDP、ICMP echo）
+ 报文 A `10.10.0.1→10.10.0.2 id=1001`（4200 字节载荷 → UDP 4208 → 5 个 1024 分片，
写入顺序 `[4,0,3,1,2]` 乱序，随后重复第 2 片）+ 报文 B `10.10.0.3→10.10.0.4 id=2002`
（3000 字节 → 3008 → 3 片，顺序 `[2,0,1]`，重复首片）。

`missing.pcap`（10 包）：3 个干扰包 + 齐片 C `10.20.0.1→10.20.0.2 id=3003`（2500 字节，
3 片乱序+1 重复）+ 缺片 D `10.20.0.5→10.20.0.6 id=4004`（3000 字节，缺少 offset=1024
的中间片，末片重复一次）。

实测（真实 uvicorn + curl，响应留存于 `test-results/`）：

| 请求 | 限额 | 回读包数 | 齐片 | 缺片 | 内存峰值 | 结算后峰值 | 额外写盘字节 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `01_complete` | 不限 | 14 | 2（A/B hex 与真值一致） | 0 | 4208 | 3184 | 0 |
| `02_missing` | 不限 | 10 | 1（C，hex 一致） | 1（D key） | 2508 | 1984 | 0 |
| `03_low_memory_form`（`max_pending_bytes=512`） | 512 | 14 | 2（hex 与场景 01 完全一致） | 0 | 1136 | 112 | **7216**（=4208+3008，全部分片字节） |
| `04_low_memory_query_zero`（query `=0`） | 0 | 14 | 2（hex 一致） | 0 | 1024 | 0 | **7216** |
| `05_invalid_limit`（`-1`） | — | — | — | — | — | — | HTTP 422 |

另对 `missing.pcap` 以 512 限额直跑引擎：C 仍正确还原、D 仍报缺，峰值 1484、
额外写盘 4492（=C 的 2508 + D 已到分片 1984）。VLAN（802.1Q）分片抓包也做过专项验证：
6 个分片的报文 hex 完全还原。

---

## 7. 自测与核对结果（交付前实际执行）

- `python3 scripts/generate_samples.py`：生成两个 PCAP 与 `expected.json`，dpkt 回读记录数
  分别为 14 / 10，datalink=1（Ethernet）。
- `python3 -m pytest -q`：**15 passed**。覆盖：
  - 两个样例在 `None/1e9/512/0/37` 等限额下的载荷 hex、缺片 key 形态与精确指标值；
  - **60 组随机化差分测试**：随机报文数、载荷长度（含 0）、分片大小（8/64/128/512/1024/1480，
    均 8 字节对齐）、乱序、25% 重复注入、1/3 概率丢片、随机限额；引擎的峰值/写盘字节与
    独立参考记账模型逐项相等，齐片 hex 等于生成真值，丢片 key 全部进入 `missing`；
  - FastAPI TestClient HTTP：上传 200、原件字节级落盘、form/query/header 三种限额、
    负数 422、垃圾文件 400、空文件 400、`/healthz`。
- `python3 scripts/self_test.py`：**23/23 PASS**，报告 `test-results/self-test-report.json`，
  并把三个 HTTP 场景响应存为 `selftest-01/02/03-*.json`。
- 真实进程验证：以 `python3 -m uvicorn app.main:app --host 127.0.0.1 --port 8000`
  启动（与容器 CMD 相同），执行 `bash examples/api_requests.sh`，5 个请求结果与第 6 节表格一致；
  `test-results/01..05_*.json` 为原始响应，`test-results/uvicorn.log` 无异常堆栈；
  请求后 `data/spill/<request_id>/` 已清理，`data/pcaps/` 保留 4 份原件。
- 静态核对：`python3 -m compileall app scripts tests` 通过；`docker-compose.yml` 经 PyYAML
  解析结构正确；`/openapi.json` 暴露 3 个路径与完整响应 schema。

本沙箱环境说明：系统 Python 3.11 初始无 pip/dpkt/FastAPI 且无 root、无 Docker；
我通过 get-pip 把 pip 装到用户目录并按 `requirements.txt` 同版本安装了依赖完成上述实测。

---

## 8. 已实现 / 未完成项与限制

**已实现并实测通过**

1. FastAPI multipart 接收 + 原件流式落盘 + dpkt 逐包迭代回读（计数为全部记录）。
2. 严格只处理 IPv4（`dpkt.ip.IP`）、协议 17（UDP）的分片（MF=1 或 offset≠0）；
   跳过未分片 UDP 及其他协议；兼容普通 Ethernet、802.1Q VLAN、DLT_RAW。
3. `(src,dst,ip_id)` 分组；乱序落位、同偏移重复去重、末片总长与无缝覆盖判定；
   齐片产出唯一一份 UDP 载荷 hex（含端口/长度元数据），缺片仅三字段 key。
4.  per-request 内存上限（form/query/header/环境变量）+ 分片溢写磁盘 + 三项规定指标
   （另附结算后稳态峰值与溢写计数）；超限不丢任何齐片。
5. Dockerfile + docker-compose（含健康检查、数据卷、端口/限额/上传大小环境变量、`.env.example`）。
6. 确定性样例生成器、curl 示例脚本、pytest 套件、一键自检与留存的实测响应。

**未完成 / 受限项（如实说明）**

1. **未能在本沙箱实际运行 Docker Compose**：环境中没有 `docker`/`podman` 等运行时，
   也没有 sudo/root，无法构建镜像或起容器；Compose 的运行验证需在有 Docker 的环境执行
   （`docker compose up --build` 后跑 `bash examples/api_requests.sh` 即可复现第 6 节数值）。
   应用本身已用锁定版本依赖通过等价 uvicorn 进程与 HTTP curl 实测。
2. 仅支持**经典 libpcap**（pcap 魔数）；未接入 `dpkt.pcapng.Reader`（pcapng 上传会得到 400
   明确报错）。任务原文为 Ethernet PCAP，样例与测试均为经典 pcap。
3. 按需求范围**不重组未分片 UDP、IPv6 UDP 分片及其他协议**；样例中的未分片 UDP 仅作干扰包计数。
4. 原件在 `data/pcaps/` **永久留存**，尚未实现保留期/自动清理与下载接口；溢写临时文件请求结束即删。
5. 服务为同步请求-响应模型，无鉴权、无多用户隔离、无异步任务队列；超大抓包的处理耗时与
   上传大小受 `MAX_UPLOAD_BYTES` 约束（默认 100 MiB，可配）。
6. 内存上限是“记账阈值 + 溢写触发”而非硬分配上限：大于限额的单个分片会先进入内存并计入
   峰值快照，随后立即溢写；这与题目规定的记账点一致，若希望峰值本身也严格不超过限额，
   可在后续版本改为“分片入内存前按限额直接落盘”的策略（指标口径需相应调整）。
