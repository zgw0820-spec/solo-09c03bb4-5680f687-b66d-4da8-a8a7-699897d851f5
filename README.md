# PCAP UDP 分片重组服务（FastAPI + dpkt + Docker Compose）

设备上报缺数时，网管把镜像口抓到的 Ethernet PCAP 上传到本服务：原件先落盘，
再用 **dpkt 逐包回读**，只处理 **IPv4 UDP 分片**，按 `(源地址, 目的地址, IP ID)`
分组重组。分片支持乱序与重复；收齐的报文每个 key **只返回一份十六进制 UDP 载荷**，
缺片的分组**只报源、目的地址和 IP ID**。支持按请求设置待拼载荷内存上限，超限时
把分片溢写到磁盘，但**所有齐片报文仍会完整还原**。还支持按请求设置**分片溢写
字节上限**：启用后所有分组共用**一个暂存文件**（避免每组一个溢写文件耗尽 inode），
文件长度始终不超限，已重组分组释放的槽位供后续分片复用，空位分散时先搬移（紧凑化）
再写入，确实放不下则整次报错并清理本次暂存。回包给出规定指标：待拼载荷内存峰值、
分片额外写盘字节数、原抓包回读包数，以及暂存文件长度峰值和紧凑化搬移字节数。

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
| 按请求设置分片溢写字节上限，只用一个暂存文件且长度不超限 | `max_spill_bytes` + `StagingFile`（`app/reassembly.py`） | 启用后所有分组共用 `staging.bin`；首适应槽位分配，文件长度受硬上限约束 |
| 拼齐分组的空间供后续分片复用，空位分散也继续处理 | `StagingFile._insert_free_slot/_alloc/_compact` | 释放槽位进空闲链表并合并相邻项；单槽放不下但合计放得下时紧凑化后再写 |
| 确实放不下则整次报错、清本次暂存、保留原 PCAP | `SpillQuotaExceeded` → `main.py` 返回 **507** | `finally` 清理请求级暂存目录，原件留在 `data/pcaps/` |
| 成功时结果与未限盘一致，另报暂存峰值与搬移字节 | `metrics.staging_file_peak_bytes` / `staging_relocated_bytes` | 同一内存限额下齐片、缺片与原指标逐项相等（差分测试覆盖） |
| Docker Compose 启动 | `Dockerfile`、`docker-compose.yml` | 一键 `docker compose up --build` |
| 可试齐片/缺片/低内存/空间复用/额度不足的 API 请求 | `examples/api_requests.sh`、`samples/` | 自带确定性样例 PCAP 与 `expected.json` 真值 |
| 交付前核对改动并自测 | `tests/`、`scripts/self_test.py`、`test-results/` | 30 个 pytest 用例 + 34 项一键自检 + 真实 uvicorn/curl 实测 |

---

## 2. 目录结构

```
.
├── app/
│   ├── __init__.py
│   ├── config.py          # 环境变量/数据目录/默认限额/上传大小
│   ├── reassembly.py      # 流式重组引擎：分组、去重、补全判定、溢写、单暂存文件、紧凑化、指标记账
│   ├── pcap.py            # dpkt 逐包读取、Ethernet/VLAN/IPv4/UDP 分片提取
│   └── main.py            # FastAPI 路由、Pydantic 响应模型、原件落盘
├── scripts/
│   ├── generate_samples.py  # 生成 complete.pcap / missing.pcap / expected.json
│   └── self_test.py         # 不依赖 pytest 的一键自检（引擎 + TestClient）
├── tests/
│   ├── test_reassembly.py   # pytest：样例端到端、60 组随机对拍、HTTP API（15 例）
│   └── test_spill_cap.py    # pytest：暂存上限、槽位复用、紧凑化、507 额度不足（15 例）
├── examples/
│   └── api_requests.sh      # 齐片/缺片/低内存/空间复用/额度不足/422 错误的 curl 序列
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
- `data/spill/<request_id>/frag-<hash>.bin`：未设溢写上限时的传统逐组分片溢写文件，请求结束即删除；
- `data/spill/<request_id>/staging.bin`：设置 `max_spill_bytes` 后**全请求唯一**的暂存文件
  （紧凑化期间短暂出现 `staging.bin.compact` 临时文件并原子替换），请求结束（含 507 失败）即删除。

---

## 3. 用 Docker Compose 启动（推荐）

```bash
# 1) 构建并后台启动（首次会拉 python:3.11-slim 并安装依赖）
docker compose up --build -d

# 2) 健康检查 / 交互文档
curl http://127.0.0.1:8000/healthz
# 浏览器打开 http://127.0.0.1:8000/docs 可直接在 Swagger 上上传试跑

# 3) 跑齐片 / 缺片 / 低内存 / 暂存复用 / 额度不足八组请求（脚本会自动生成缺失的样例）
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
| `DEFAULT_MAX_SPILL_BYTES` | 空（旧行为） | 调用方未传 `max_spill_bytes` 时的默认暂存上限；留空则沿用每组一个溢写文件、不限长度的旧行为 |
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
python3 -m pytest -q          # 30 passed
python3 scripts/self_test.py  # 34/34 passed，报告写 test-results/self-test-report.json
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
| `max_spill_bytes` | form 字段 | 否 | 分片溢写字节上限（字节，≥0）；启用后所有分组共用一个暂存文件，长度始终不超限 |
| `max_spill_bytes` | query | 否 | 等价写法：`?max_spill_bytes=4300` |
| `X-Max-Spill-Bytes` | 请求头 | 否 | 第三种传法 |

两个限额的优先级各自独立且一致：form > query > header > 对应环境变量
（`DEFAULT_MAX_PENDING_BYTES` / `DEFAULT_MAX_SPILL_BYTES`）> 不限/旧行为。
非法（负数/非整数）返回 `422`；非 PCAP/损坏文件返回 `400`；空文件 `400`；超限上传 `413`；
暂存额度确实放不下时整次分析返回 **`507 Insufficient Storage`**，本次暂存清理、原 PCAP 保留。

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
    "pcap_packets_read": 14,
    "staging_file_peak_bytes": 0,
    "staging_relocated_bytes": 0
  },
  "accounting": {
    "max_pending_bytes": 512,
    "max_spill_bytes": null,
    "resident_pending_bytes_at_end": 0,
    "spill_records_written": 8,
    "groups_evicted_to_disk": 7,
    "staging_file_used": false,
    "staging_live_bytes_at_end": 0
  }
}
```

启用暂存上限的响应（`max_pending_bytes=0&max_spill_bytes=4300`，实测场景 06）额外给出：

```json
{
  "max_pending_bytes": 0,
  "max_spill_bytes": 4300,
  "metrics": {
    "pending_memory_peak_bytes": 1024,
    "pending_memory_settled_peak_bytes": 0,
    "fragment_extra_disk_written_bytes": 7216,
    "pcap_packets_read": 14,
    "staging_file_peak_bytes": 4268,
    "staging_relocated_bytes": 0
  },
  "accounting": {
    "spill_records_written": 8,
    "groups_evicted_to_disk": 8,
    "staging_file_used": true,
    "staging_live_bytes_at_end": 0
  }
}
```

额度不足时返回 HTTP 507（实测场景 07，`max_spill_bytes=256` 装不下 1036 字节的首条记录）：

```json
{
  "detail": "fragment spill cap (max_spill_bytes=256) exceeded: spill cap 256 bytes cannot hold a 1036-byte fragment record. the whole analysis was aborted; this request's staging files were cleaned up and the original PCAP was retained"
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
  `data/spill` 的**分片载荷字节累计数**（去重后的唯一分片；每条记录另含固定长度记录头，
  不计入该指标）。该计数只增不减；分组重组成功、暂存槽位释放后计数保留。
- 额外的 `pending_memory_settled_peak_bytes` 是“溢写/定稿结算后”的稳态驻留峰值，
  用于观察限额的实际约束效果（例如限额 512 时该值仅 112，限额 0 时为 0）。

### 暂存上限两个新指标的口径（启用 `max_spill_bytes` 时）

- **`staging_file_peak_bytes`（暂存文件长度峰值）**：全请求唯一暂存文件 `staging.bin`
  的长度高水位，**始终不超过 `max_spill_bytes`**（上限约束的是文件长度，记录含
  12 字节 `!III(group_id,start,length)` 头）。未启用暂存上限或本次无溢写时为 0。
- **`staging_relocated_bytes`（搬移旧分片多写的字节数）**：空闲槽位过于分散、没有任何
  单个槽位能放下新记录、但空闲空间合计足够时，引擎把仍在盘上的存活记录紧凑化重写到
  文件前端；该指标累计紧凑化过程中**重写的分片载荷字节**（不含记录头）。槽位直接复用、
  无需紧凑化时为 0。

### 内存上限与溢写策略

1. 每包读入 → 解析出分片 → 新分片字节计入所属分组的内存字典（按起始偏移去重）；
2. 取峰值快照；
3. 若 `max_pending_bytes` 已设置且当前内存待拼字节 > 限额：按“驻留字节最多的分组优先”
   （key 作确定性 tie-break）把整组分片溢写，直到内存回到限额以内；
   - 未设 `max_spill_bytes`：以 `!II(start,len)+data` 记录追加到该组自己的溢写文件，
     磁盘写失败时该组分片保留在内存（正确性优先）；
   - 已设 `max_spill_bytes`：所有分组的记录写进同一个 `staging.bin`，见下节；
4. 每次入片后尝试补全判定：见过 `MF=0` 末片即得到总长，且各区间从 0 开始无缝铺满
   `[0,total)` 才算齐；齐则拼出 IP 载荷、解析前 8 字节 UDP 头、取 `UDP 载荷 = 组装结果[8:]`
   （并用 UDP length 字段做合理裁剪），产出一条 hex 结果并释放该组；
5. 请求结束时仍未齐的分组进入 `missing`（仅 key）；溢写目录整体清理，原件保留。

### 单暂存文件的空间管理（`max_spill_bytes` 启用时）

1. 每条溢写记录为 `!III(group_id, start, length) + 分片载荷`，分组用会话内数字 id 标识；
2. 分配顺序：**先在空闲槽位里按地址序首适应（first fit）找洞**，找不到再从文件尾部扩展，
   两者都受 `max_spill_bytes` 硬约束 —— 文件长度任何时刻都不超限；
3. 分组重组成功后，它占有的记录槽位归还空闲链表并与相邻洞合并，**后续分组直接复用**，
   文件不会因累计溢写量增长（实测场景 06：累计溢写载荷 7216 字节，文件峰值仅 4268）；
4. 新记录没有任何单个空闲槽放得下、但“盘上存活字节 + 新记录 ≤ 上限”时，把存活记录
   紧凑化重写到临时文件 `staging.bin.compact` 再 `os.replace` 原子替换，重写载荷计入
   `staging_relocated_bytes`，随后在紧凑出的连续空间里落新记录；
5. 若“盘上存活字节 + 新记录 > 上限”（或单条记录本身就大于上限），抛 `SpillQuotaExceeded`，
   API 返回 507：**整次分析失败、本次暂存目录清理、原 PCAP 原样保留**。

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
| `06_spill_cap_reuse`（`pending=0, spill=4300`） | 0 / 盘 4300 | 14 | 2（hex 与场景 01 一致） | 0 | 1024 | 0 | 7216；**暂存峰值 4268、搬移 0** |
| `07_spill_cap_exceeded`（`pending=0, spill=256`） | 0 / 盘 256 | — | — | — | — | — | **HTTP 507**，暂存清理、原件保留 |
| `08_invalid_spill_cap`（`spill=-2`） | — | — | — | — | — | — | HTTP 422 |

场景 06 是空间复用的直接证据：8 条溢写记录的载荷累计 7216 字节，但报文 A 的 5 条记录
（4268 字节，含记录头）重组完成后释放槽位，报文 B 的分片复用这些槽位写入，暂存文件
**长度峰值停在 4268 而不是 7216+，且 `staging_relocated_bytes=0`**（首适应直接命中空槽）。

紧凑化（分散空位复用）由引擎级测试确定性复现：构造两个被存活记录隔开的空闲洞
（62 与 212 字节），新记录 260 字节放不进任何单洞但合计空间足够，引擎紧凑化后写入，
`staging_relocated_bytes=450`（两个存活分组的载荷 300+150 被重写一次），文件峰值
始终不超过上限（见 `tests/test_spill_cap.py`）。

另对 `missing.pcap` 以 512 限额直跑引擎：C 仍正确还原、D 仍报缺，峰值 1484、
额外写盘 4492（=C 的 2508 + D 已到分片 1984）。VLAN（802.1Q）分片抓包也做过专项验证：
6 个分片的报文 hex 完全还原。

---

## 7. 自测与核对结果（交付前实际执行）

- `python3 scripts/generate_samples.py`：生成两个 PCAP 与 `expected.json`，dpkt 回读记录数
  分别为 14 / 10，datalink=1（Ethernet）。
- `python3 -m pytest -q`：**30 passed**。覆盖：
  - 两个样例在 `None/1e9/512/0/37` 等限额下的载荷 hex、缺片 key 形态与精确指标值；
  - **60 组随机化差分测试**：随机报文数、载荷长度（含 0）、分片大小（8/64/128/512/1024/1480，
    均 8 字节对齐）、乱序、25% 重复注入、1/3 概率丢片、随机限额；引擎的峰值/写盘字节与
    独立参考记账模型逐项相等，齐片 hex 等于生成真值，丢片 key 全部进入 `missing`；
  - FastAPI TestClient HTTP：上传 200、原件字节级落盘、form/query/header 三种限额、
    负数 422、垃圾文件 400、空文件 400、`/healthz`；
  - **暂存上限专项 15 例**（`tests/test_spill_cap.py`）：限盘与不限盘的结果/原指标逐项
    等价、暂存峰值恒不超上限、释放槽位复用且文件不增长、分散空位触发紧凑化且搬移字节
    精确（450）、额度耗尽抛 `SpillQuotaExceeded` 并清理、API 的 form/query/header 传参、
    负数 422、超限 507 且原 PCAP 保留。
- `python3 scripts/self_test.py`：**34/34 PASS**，报告 `test-results/self-test-report.json`，
  并把四个 HTTP 场景响应存为 `selftest-01..04-*.json`。
- 真实进程验证：以 `python3 -m uvicorn app.main:app --host 127.0.0.1 --port 8000`
  启动（与容器 CMD 相同），执行 `bash examples/api_requests.sh`，8 个请求结果与第 6 节表格一致；
  `test-results/01..08_*.json` 为原始响应，`test-results/uvicorn.log` 无异常堆栈；
  请求后 `data/spill/` 无残留文件（含 507 失败请求），`data/pcaps/` 原件全部保留。
- 静态核对：`python3 -m compileall app scripts tests` 通过；`docker-compose.yml` 经 PyYAML
  解析结构正确（含新变量 `DEFAULT_MAX_SPILL_BYTES`）；`/openapi.json` 暴露 3 个路径与
  完整响应 schema（含两个新指标字段与 `max_spill_bytes` 表单参数）。

本沙箱环境说明：系统 Python 3.11 初始无 pip/venv（缺 ensurepip）、dpkt/FastAPI 且无 root、
无 Docker；我用 `python3 -m venv --without-pip` 建虚拟环境后以 get-pip 引导 pip，并按
`requirements.txt` 同版本安装依赖完成上述实测（venv 位于 `.venv/`，已 gitignore）。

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
5. **per-request 分片溢写字节上限 `max_spill_bytes`**：启用后所有分组共用一个
   `staging.bin`（单 inode），首适应槽位分配 + 相邻洞合并实现空间复用，分散空位时
   原子紧凑化继续处理，确放不下时整次 507 失败并清理；文件长度恒不超限，另报
   `staging_file_peak_bytes` 与 `staging_relocated_bytes`，成功时齐片/缺片/原指标与
   未限盘完全一致。未启用时旧的逐组溢写文件行为原样保留。
6. Dockerfile + docker-compose（含健康检查、数据卷、端口/两项限额/上传大小环境变量、`.env.example`）。
7. 确定性样例生成器、curl 示例脚本（含空间复用与额度不足场景）、pytest 套件、一键自检与留存的实测响应。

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
7. `max_spill_bytes` 约束的是**暂存文件总长度（含 12 字节/条记录头）**而非纯载荷字节；
   因此可容纳的分片载荷上限会略小于配置值，配置时需为记录头留出余量。紧凑化采用
   “写临时文件 + 原子替换”，紧凑化瞬间需要约一倍存活数据的额外盘空间（同目录临时文件）。
