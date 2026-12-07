#!/bin/sh
# Download a file or binary from the host into the running LoomOS guest over tap0.
#
# Usage (inside LoomOS):
#   download_from_host.sh /path/to/src /path/to/dst
#
# Start the host server once (in another host terminal):
#   /home/qxh/Atropos/script/host_file_server.sh
# (or managed automatically by /home/qxh/Atropos/script/fpga_session.py start)
#
# Optional environment overrides:
#   HOST_IP=172.16.0.1   (default: 172.16.0.1)
#   HOST_PORT=18080      (default: 18080)
#   NO_CHMOD=1           (skip chmod +x on destination)

if [ "$#" -lt 2 ]; then
    echo "Usage: download_from_host.sh <host_src_path> <guest_dst_path>"
    echo "Env:   HOST_IP=${HOST_IP:-172.16.0.1} HOST_PORT=${HOST_PORT:-18080}"
    exit 1
fi

SRC="$1"
DST="$2"
HOST_IP="${HOST_IP:-172.16.0.1}"
HOST_PORT="${HOST_PORT:-18080}"

# Strip leading slash(es) for HTTP URL path
SRC_REL="$SRC"
while [ "${SRC_REL#/}" != "$SRC_REL" ]; do
    SRC_REL="${SRC_REL#/}"
done

# If destination is an existing directory, place file inside it
if [ -d "$DST" ]; then
    BASE="$(busybox basename "$SRC")"
    DST="${DST%/}/${BASE}"
fi

DST_DIR="$(busybox dirname "$DST")"
if [ -n "$DST_DIR" ] && [ ! -d "$DST_DIR" ]; then
    busybox mkdir -p "$DST_DIR" || exit 1
fi

URL="http://${HOST_IP}:${HOST_PORT}/${SRC_REL}"

# Note: LoomOS ramfs does not implement renameat2 (mv), so write directly to DST.
if [ -f "$DST" ]; then
    busybox rm -f "$DST"
fi

OK=0
if [ -x /bin/host_fetch ]; then
    if /bin/host_fetch "$HOST_IP" "$HOST_PORT" "$SRC_REL" "$DST"; then
        OK=1
    fi
else
    for ATTEMPT in 1 2 3; do
        if busybox wget -q -O "$DST" "$URL"; then
            OK=1
            break
        fi
        if [ -f "$DST" ]; then
            busybox rm -f "$DST"
        fi
    done
fi

if [ "$OK" -ne 1 ]; then
    if [ -f "$DST" ]; then
        busybox rm -f "$DST"
    fi
    echo "[download_from_host] FAILED to fetch ${URL}"
    echo "  Make sure host server is running: /home/qxh/Atropos/script/host_file_server.sh"
    exit 1
fi

if [ "${NO_CHMOD:-0}" != "1" ]; then
    busybox chmod +x "$DST"
fi

echo "[download_from_host] OK: ${URL} -> ${DST}"
busybox ls -lh "$DST"
