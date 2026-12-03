#!/usr/bin/env bash
# ERIM-style nginx HTTPS/HTTP benchmark runner against Threadlet/LoomOS on FPGA.
# Mirrors ERIM (USENIX Security '19): ApacheBench (ab) requesting 0KB..128KB static
# files over HTTPS (TLSv1.2, ECDHE-RSA-AES128-GCM-SHA256) and HTTP from nginx.
set -euo pipefail

GUEST_IP="${GUEST_IP:-172.16.0.2}"
HTTP_PORT="${HTTP_PORT:-8080}"
HTTPS_PORT="${HTTPS_PORT:-8443}"
REQUESTS_HTTP="${REQUESTS_HTTP:-200}"
REQUESTS_HTTPS="${REQUESTS_HTTPS:-100}"
CONCURRENCY="${CONCURRENCY:-4}"
KEEPALIVE="${KEEPALIVE:-1}"
SIZES="${SIZES:-0 1 2 4 8 16 32 64 128}"
MODE="${MODE:-both}" # http | https | both

AB_KEEPALIVE=""
if [[ "${KEEPALIVE}" == "1" ]]; then
    AB_KEEPALIVE="-k"
fi

# Warm up guest ARP cache (smoltcp drops the very first SYN-ACK while resolving host MAC).
curl --noproxy '*' -sS --max-time 2 "http://${GUEST_IP}:${HTTP_PORT}/0kb.bin" >/dev/null 2>&1 || true
sleep 0.3

run_suite() {
    local proto="$1"
    local port="$2"
    local nreq="$3"
    local extra_flags="$4"

    echo ""
    echo "================================================================================"
    echo " ERIM Nginx Benchmark — ${proto^^} (target=${GUEST_IP}:${port}, n=${nreq}, c=${CONCURRENCY}, keepalive=${KEEPALIVE})"
    echo "================================================================================"
    printf "%-10s %-14s %-16s %-14s %-10s\n" "Size" "Req/sec" "Transfer(KB/s)" "MeanLat(ms)" "Failed"
    printf "%-10s %-14s %-16s %-14s %-10s\n" "----------" "--------------" "----------------" "--------------" "----------"

    for kb in ${SIZES}; do
        local url="${proto}://${GUEST_IP}:${port}/${kb}kb.bin"
        local out
        if ! out="$(ab ${AB_KEEPALIVE} -n "${nreq}" -c "${CONCURRENCY}" ${extra_flags} "${url}" 2>&1)"; then
            printf "%-10s %-14s\n" "${kb}KB" "ERROR"
            echo "${out}" | tail -n 10 >&2
            continue
        fi
        local rps xfer lat failed
        rps="$(echo "${out}" | awk '/^Requests per second:/ {print $4}')"
        xfer="$(echo "${out}" | awk '/^Transfer rate:/ {print $3}')"
        lat="$(echo "${out}" | awk '/^Time per request:/ && /\(mean\)/ {print $4; exit}')"
        failed="$(echo "${out}" | awk '/^Failed requests:/ {print $3}')"
        printf "%-10s %-14s %-16s %-14s %-10s\n" "${kb}KB" "${rps:-N/A}" "${xfer:-N/A}" "${lat:-N/A}" "${failed:-N/A}"
    done
}

if [[ "${MODE}" == "http" || "${MODE}" == "both" ]]; then
    run_suite "http" "${HTTP_PORT}" "${REQUESTS_HTTP}" ""
fi

if [[ "${MODE}" == "https" || "${MODE}" == "both" ]]; then
    run_suite "https" "${HTTPS_PORT}" "${REQUESTS_HTTPS}" "-f TLS1.2 -Z ECDHE-RSA-AES128-GCM-SHA256"
fi
