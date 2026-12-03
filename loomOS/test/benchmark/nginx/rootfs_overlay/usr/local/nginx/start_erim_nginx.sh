#!/bin/sh
echo "[erim-nginx] Starting nginx (HTTP :8080, HTTPS TLSv1.2 ECDHE-RSA-AES128-GCM-SHA256 :8443)..."
exec /usr/local/nginx/sbin/nginx -p /usr/local/nginx -c /usr/local/nginx/conf/nginx.conf
