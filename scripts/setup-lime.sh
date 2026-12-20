#!/usr/bin/env bash
# LIME X3DH server (E2E encryption for FlexisipChat) for SolAgent quickstart.
# Usage: curl -fsSL https://download.xdexboard.com/flexisip/setup-lime.sh \
#          | sudo bash -s -- <domain> <flexisip-password>
# Installs xmobile-lime (pinned patched lime-server 1.3: catalog hooks + generic
# federation), MySQL DB `lime`, nginx HTTPS endpoint, digest auth via
# xmobile_sip.accounts and 2-day log rotation.
# Source repo: https://github.com/solplatform/xmobile-lime (mirror tarball on
# download.xdexboard.com/flexisip/xmobile-lime.tar.gz).
set -euo pipefail
DOMAIN="${1:?usage: setup-lime.sh <domain> <flexisip-password>}"
DB_PASS="${2:?usage: setup-lime.sh <domain> <flexisip-password>}"
if [ "$(id -u)" -ne 0 ]; then echo "Run as root" >&2; exit 1; fi
LIME_WEB=/var/www/xmobile-lime
LIME_ETC=/etc/xmobile-lime
LIME_LOG=/var/opt/belledonne-communications/log/lime-server
check_lime() {
  [ -f "$LIME_ETC/lime-server.conf" ] || return 1
  [ -f "$LIME_WEB/lime.php" ] && [ -f "$LIME_WEB/authenticated_lime.php" ] || return 1
  grep -q 'lime_catalog_outbound_credentials' "$LIME_WEB/lime.php" || return 1
  grep -q 'lime_catalog_inbound_hash' "$LIME_WEB/authenticated_lime.php" || return 1
  [ -f "$LIME_WEB/lime-catalog-federation.php" ] || return 1
  code="$(curl -sk --max-time 15 --resolve "${DOMAIN}:443:127.0.0.1" \
    -X POST -H "From: <sip:probe@${DOMAIN}>" -o /dev/null -w '%{http_code}' \
    "https://${DOMAIN}/lime-server/lime-server.php" || true)"
  [ "$code" = 401 ]
}
if check_lime; then echo "LIME already installed for ${DOMAIN}; redeploying pinned xmobile-lime (update)"; fi
apt-get update -qq
if ! php -m 2>/dev/null | grep -qi pdo_mysql; then
  apt-get install -y -qq php-mysql || apt-get install -y -qq "php$(php -r 'echo PHP_MAJOR_VERSION.".".PHP_MINOR_VERSION;' 2>/dev/null)-mysql"
fi
command -v php >/dev/null 2>&1 || apt-get install -y -qq php-fpm php-mysql
for svc in php-fpm php8.5-fpm php8.4-fpm php8.3-fpm; do
  systemctl enable --now "$svc" >/dev/null 2>&1 && break || true
done
PHP_SOCK="$(ls /run/php/php*-fpm.sock /run/php/php-fpm.sock 2>/dev/null | head -1 || true)"
if [ -z "$PHP_SOCK" ]; then echo "php-fpm socket not found" >&2; exit 1; fi
mkdir -p "$LIME_WEB/lime-server" "$LIME_ETC" "$LIME_LOG" /var/log/xmobile-lime /var/www/certbot
# Always deploy pinned patched sources (also upgrades an existing stock install).
ARCH=/tmp/xmobile-lime.tar.gz
curl -4 -fsSL --connect-timeout 20 --max-time 120 -o "$ARCH" \
  "https://download.xdexboard.com/flexisip/xmobile-lime.tar.gz" \
  || curl -4 -fsSL --connect-timeout 20 --max-time 300 -o "$ARCH" \
     "https://github.com/solplatform/xmobile-lime/archive/refs/heads/main.tar.gz"
rm -rf /tmp/lime-src && mkdir -p /tmp/lime-src
tar -xzf "$ARCH" -C /tmp/lime-src --strip-components=1
SRC=/tmp/lime-src/src; [ -f "$SRC/lime-server.php" ] || SRC=/tmp/lime-src
BACKUP="/var/backups/xmobile-lime-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$BACKUP"; cp -a "$LIME_WEB"/*.php "$BACKUP/" 2>/dev/null || true
cp -a "$SRC/." "$LIME_WEB/"
rm -rf /tmp/lime-src "$ARCH"
grep -q 'lime_catalog_outbound_credentials' "$LIME_WEB/lime.php" \
  || { echo "xmobile-lime source lacks outbound catalog hook" >&2; exit 1; }
grep -q 'lime_catalog_inbound_hash' "$LIME_WEB/authenticated_lime.php" \
  || { echo "xmobile-lime source lacks inbound catalog hook" >&2; exit 1; }
[ -f "$LIME_WEB/lime-catalog-federation.php" ] \
  || { echo "xmobile-lime source lacks lime-catalog-federation.php" >&2; exit 1; }
ln -sfn ../lime-server.php "$LIME_WEB/lime-server/lime-server.php"
cp /etc/ssl/certs/ca-certificates.crt "$LIME_ETC/cafile.pem" 2>/dev/null || : > "$LIME_ETC/cafile.pem"
if curl -4 -fsSL --connect-timeout 10 --max-time 60 -o /tmp/xmobile-root-ca.pem \
     "https://download.xdexboard.com/flexisip/xmobile-catalog-root-ca.pem" 2>/dev/null; then
  cat /tmp/xmobile-root-ca.pem >> "$LIME_ETC/cafile.pem"
  rm -f /tmp/xmobile-root-ca.pem
fi
chmod 644 "$LIME_ETC/cafile.pem"
chown -R www-data:www-data "$LIME_WEB" "$LIME_LOG" /var/log/xmobile-lime
DB_PASS_SQL="${DB_PASS//\'/\'\'}"
mysql <<SQL
CREATE DATABASE IF NOT EXISTS lime CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER IF NOT EXISTS 'lime'@'localhost' IDENTIFIED BY '${DB_PASS_SQL}';
ALTER USER 'lime'@'localhost' IDENTIFIED BY '${DB_PASS_SQL}';
GRANT ALL PRIVILEGES ON lime.* TO 'lime'@'localhost';
GRANT SELECT ON xmobile_sip.accounts TO 'lime'@'localhost';
FLUSH PRIVILEGES;
SQL
if [ ! -f "$LIME_ETC/lime-server.conf" ]; then
  NONCE="$(openssl rand -hex 16)"
  cat > "$LIME_ETC/lime-server.conf" <<EOF
<?php
define("curveIds", array(CurveId::CURVE25519 => "lime"));
define("AUTH_DB_HOST", "127.0.0.1");
define("AUTH_DB_USER", "lime");
define("AUTH_DB_PASSWORD", "${DB_PASS}");
define("AUTH_DB_NAME", "xmobile_sip");
define("AUTH_QUERY", "SELECT password, algorithm FROM accounts WHERE login=? AND domain=? AND activated=1 AND deleted_at IS NULL LIMIT 1");
define("USE_PERSISTENT_CONNECTIONS", false);
define("DOMAIN_AS_AUTH_REALM", false);
define("AUTH_REALM", "${DOMAIN}");
define("LIME_DB_HOST", "127.0.0.1");
define("LIME_DB_USER", "lime");
define("LIME_DB_PASSWORD", "${DB_PASS}");
define("DIGEST_AUTH", true);
define("CLIENT_CERT_AUTH", false);
define("AUTH_NONCE_KEY", "${NONCE}");
define("MIN_NONCE_VALIDITY_PERIOD", 10);
define("lime_logLevel", LogLevel::MESSAGE);
define("lime_logDomain", "LIME");
define("lime_logFile", "${LIME_LOG}/lime-${DOMAIN}.log");
define("lime_accessLogFile", "${LIME_LOG}/lime-${DOMAIN}.access.log");
define("LIME_FOREIGN_SHARED_SECRET", "xmobile-xcom-lime-fed-lab-2026");
define("LIME_CATALOG_CAFILE", "${LIME_ETC}/cafile.pem");
define("LIME_LOCAL_DOMAINS", array("${DOMAIN}"));
include "${LIME_WEB}/lime-catalog-federation.php";
?>
EOF
fi
chmod 640 "$LIME_ETC/lime-server.conf"; chown root:www-data "$LIME_ETC/lime-server.conf"
mkdir -p /etc/lime-server; ln -sfn "$LIME_ETC/lime-server.conf" /etc/lime-server/lime-server.conf
CERT="/etc/letsencrypt/live/${DOMAIN}/fullchain.pem"
KEY="/etc/letsencrypt/live/${DOMAIN}/privkey.pem"
if [ ! -f "$CERT" ]; then CERT=/etc/flexisip/tls/fullchain.pem; KEY=/etc/flexisip/tls/privkey.pem; fi
if [ ! -f "$CERT" ] || [ ! -f "$KEY" ]; then echo "TLS cert not found for ${DOMAIN}" >&2; exit 1; fi
SSL_OPTS=""
[ -f /etc/letsencrypt/options-ssl-nginx.conf ] && SSL_OPTS="include /etc/letsencrypt/options-ssl-nginx.conf;"
[ -f /etc/letsencrypt/ssl-dhparams.pem ] && SSL_OPTS="${SSL_OPTS} ssl_dhparam /etc/letsencrypt/ssl-dhparams.pem;"
cat > "/etc/nginx/sites-available/lime-${DOMAIN}.conf" <<EOF
server {
    listen 80;
    listen [::]:80;
    server_name ${DOMAIN};
    location ^~ /.well-known/acme-challenge/ {
        root /var/www/certbot;
        allow all;
        default_type "text/plain";
        try_files \$uri =404;
    }
    location /lime-server/ { return 301 https://\$host\$request_uri; }
    location / { return 404; }
}
server {
    listen 443 ssl;
    listen [::]:443 ssl;
    server_name ${DOMAIN};
    ssl_certificate ${CERT};
    ssl_certificate_key ${KEY};
    ${SSL_OPTS}
    root ${LIME_WEB};
    index lime-server.php;
    access_log /var/log/nginx/lime.access.log;
    error_log /var/log/nginx/lime.error.log;
    location /lime-server/ { try_files \$uri \$uri/ /lime-server.php; }
    location ~ "^/lime-server/.*\.php(;maddr=[^/]+)?\$" {
        include fastcgi.conf;
        fastcgi_pass unix:${PHP_SOCK};
        fastcgi_param SCRIPT_FILENAME ${LIME_WEB}/lime-server/lime-server.php;
        fastcgi_param lime_config_path ${LIME_ETC}/lime-server.conf;
        fastcgi_param PHP_ADMIN_VALUE "error_reporting=22527";
    }
    location ~ /\. { deny all; }
}
EOF
if [ -L /etc/nginx/sites-enabled/default ] || [ -f /etc/nginx/sites-enabled/default ]; then
  if grep -qs "${DOMAIN}" /etc/nginx/sites-enabled/default; then rm -f /etc/nginx/sites-enabled/default; fi
fi
ln -sfn "/etc/nginx/sites-available/lime-${DOMAIN}.conf" "/etc/nginx/sites-enabled/lime-${DOMAIN}.conf"
nginx -t
systemctl reload nginx
cat > /etc/logrotate.d/xmobile-lime <<'EOF'
/var/opt/belledonne-communications/log/lime-server/*.log {
    daily
    rotate 2
    maxage 2
    missingok
    notifempty
    copytruncate
    su www-data www-data
}
EOF
TABLES="$(mysql -Nse "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema='lime' AND table_name='Users'" 2>/dev/null || echo 0)"
if [ "$TABLES" != 1 ]; then
  (cd "$LIME_WEB" && php lime-createBase.php --config_path "$LIME_ETC/lime-server.conf" --curve C25519)
fi
# Opcache keeps old PHP files after an in-place upgrade: restart active php-fpm.
for svc in php8.5-fpm php8.4-fpm php8.3-fpm php-fpm; do
  if systemctl is-active --quiet "$svc"; then systemctl restart "$svc"; break; fi
done
if ! check_lime; then
  echo "LIME smoke check failed (expected HTTP 401 Digest)" >&2
  exit 1
fi
echo "OK: LIME ${DOMAIN} (https://${DOMAIN}/lime-server/lime-server.php -> 401 Digest)"
