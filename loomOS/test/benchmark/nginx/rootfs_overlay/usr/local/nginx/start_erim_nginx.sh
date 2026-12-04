#!/bin/sh
echo "[erim-nginx] Starting nginx (HTTP :8080, HTTPS TLSv1.2 ECDHE-RSA-AES128-GCM-SHA256 :8443, ERIM_SEG_MODE=${ERIM_SEG_MODE:-0})..."
exec /usr/local/nginx/sbin/nginx -p /usr/local/nginx -c /usr/local/nginx/conf/nginx.conf
