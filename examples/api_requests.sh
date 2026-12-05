#!/usr/bin/env bash
#
# 试跑 PCAP UDP 分片重组服务的三个典型场景：
#   1) 齐片   —— samples/complete.pcap（两组报文全部收齐，乱序 + 重复）
#   2) 缺片   —— samples/missing.pcap（一组齐片、一组缺中间片）
#   3) 低内存 —— 对 complete.pcap 设置 max_pending_bytes=512，
#                触发分片额外写盘，齐片报文仍全部还原
#
# 用法:
#   bash examples/api_requests.sh [BASE_URL]
# 例如:
#   docker compose up --build -d
#   bash examples/api_requests.sh http://127.0.0.1:8000
#
# 脚本会把每个响应同时打印到终端并保存到 test-results/。
set -euo pipefail

BASE_URL="${1:-${BASE_URL:-http://127.0.0.1:8000}}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
SAMPLES="$ROOT_DIR/samples"
OUT_DIR="$ROOT_DIR/test-results"
mkdir -p "$OUT_DIR"

if [[ ! -f "$SAMPLES/complete.pcap" || ! -f "$SAMPLES/missing.pcap" ]]; then
  echo "[info] sample PCAPs missing, generating with scripts/generate_samples.py ..." >&2
  python3 "$ROOT_DIR/scripts/generate_samples.py"
fi

# Pretty-print JSON when python3 is available; otherwise emit raw JSON.
pretty() {
  if command -v python3 >/dev/null 2>&1; then
    python3 -m json.tool
  else
    cat
  fi
}

post() {
  local name="$1"; shift
  local out="$OUT_DIR/${name}.json"
  echo
  echo "========================================================================"
  echo ">> $name"
  echo ">> curl $*"
  echo "========================================================================"
  # shellcheck disable=SC2068
  curl -sS --fail-with-body "$@" | tee "$out" | pretty
  echo
  echo "[saved] $out"
}

echo "## health check: $BASE_URL/healthz"
curl -sS --fail-with-body "$BASE_URL/healthz" | pretty

# 1) 齐片：默认内存上限（不限），complete.pcap 中两条 UDP 报文都应还原。
post 01_complete \
  -X POST "$BASE_URL/api/v1/pcap/reassemble" \
  -F "file=@$SAMPLES/complete.pcap;type=application/vnd.tcpdump.pcap"

# 2) 缺片：missing.pcap 中 C 组齐片返回 hex，D 组只返回 src/dst/ip_id。
post 02_missing \
  -X POST "$BASE_URL/api/v1/pcap/reassemble" \
  -F "file=@$SAMPLES/missing.pcap;type=application/vnd.tcpdump.pcap"

# 3) 低内存配置：表单字段 max_pending_bytes=512（字节）。
#    预期 metrics.fragment_extra_disk_written_bytes > 0，
#    且两条齐片报文的 udp_payload_hex 与场景 1 完全一致。
post 03_low_memory_form \
  -X POST "$BASE_URL/api/v1/pcap/reassemble" \
  -F "file=@$SAMPLES/complete.pcap;type=application/vnd.tcpdump.pcap" \
  -F "max_pending_bytes=512"

# 4) 等价写法：查询参数 + 0 上限（每个新分片都溢写，峰值最小）。
post 04_low_memory_query_zero \
  -X POST "$BASE_URL/api/v1/pcap/reassemble?max_pending_bytes=0" \
  -F "file=@$SAMPLES/complete.pcap;type=application/vnd.tcpdump.pcap"

# 5) 错误示例：非法内存上限 -> 422。
echo
echo "========================================================================"
echo ">> 05_invalid_limit (expected HTTP 422)"
echo "========================================================================"
curl -sS -o "$OUT_DIR/05_invalid_limit.json" -w "HTTP status: %{http_code}\n" \
  -X POST "$BASE_URL/api/v1/pcap/reassemble" \
  -F "file=@$SAMPLES/complete.pcap;type=application/vnd.tcpdump.pcap" \
  -F "max_pending_bytes=-1" || true
pretty < "$OUT_DIR/05_invalid_limit.json" || true

# 6) 分片溢写字节上限（单暂存文件 + 空间复用）：
#    max_pending_bytes=0 让每个分片都落盘；complete.pcap 全部分片记录共需
#    7216 载荷字节 + 12 字节/记录的头，报文 A（5 片 = 4268 字节）先重组完成、
#    释放其暂存槽位，报文 B 的分片随后复用这些槽位 —— 暂存文件长度峰值停在
#    4268 而不是累计增长，staging_relocated_bytes=0（复用空槽，无需搬移）。
post 06_spill_cap_reuse \
  -X POST "$BASE_URL/api/v1/pcap/reassemble" \
  -F "file=@$SAMPLES/complete.pcap;type=application/vnd.tcpdump.pcap" \
  -F "max_pending_bytes=0" \
  -F "max_spill_bytes=4300"

# 7) 额度确实放不下：256 字节的暂存上限连第一个 1024 字节分片记录（1036 字节）
#    都装不下 -> HTTP 507，整次分析失败，本次暂存被清理、原 PCAP 保留。
echo
echo "========================================================================"
echo ">> 07_spill_cap_exceeded (expected HTTP 507)"
echo "========================================================================"
curl -sS -o "$OUT_DIR/07_spill_cap_exceeded.json" -w "HTTP status: %{http_code}\n" \
  -X POST "$BASE_URL/api/v1/pcap/reassemble" \
  -F "file=@$SAMPLES/complete.pcap;type=application/vnd.tcpdump.pcap" \
  -F "max_pending_bytes=0" \
  -F "max_spill_bytes=256" || true
pretty < "$OUT_DIR/07_spill_cap_exceeded.json" || true

# 8) 非法溢写上限（负数）-> 422。
echo
echo "========================================================================"
echo ">> 08_invalid_spill_cap (expected HTTP 422)"
echo "========================================================================"
curl -sS -o "$OUT_DIR/08_invalid_spill_cap.json" -w "HTTP status: %{http_code}\n" \
  -X POST "$BASE_URL/api/v1/pcap/reassemble" \
  -F "file=@$SAMPLES/complete.pcap;type=application/vnd.tcpdump.pcap" \
  -F "max_spill_bytes=-2" || true
pretty < "$OUT_DIR/08_invalid_spill_cap.json" || true

echo
echo "All demo requests finished. Responses saved under: $OUT_DIR"
