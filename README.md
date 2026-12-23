# xmobile-lime

Pinned, patched LIME X3DH server for SolSIP / FlexisipChat.

Based on Belledonne `lime-server` `release/1.3` (AGPL-3.0-or-later) with the
cross-domain federation patches from the working xmobile deployment:

- `src/lime.php` — patched `httpsPost` (optional `connectIp`, CA/cert handling,
  `Federation POST` log) and catalog hook support
  (`lime_catalog_outbound_credentials()`), not only hard-coded `FOREIGN_DOMAINS`;
- `src/authenticated_lime.php` — inbound foreign digest auth via
  `lime_catalog_inbound_hash($from)`;
- `src/lime-catalog-federation.php` — generic federation for real domains:
  endpoint `https://<foreign-domain>/lime-server/lime-server.php`, digest
  trusted by `LIME_FOREIGN_SHARED_SECRET`; no domain whitelist/catalog;
- `src/lime-server.php`, `src/lime-createBase.php` — upstream entry points.

Stock `lime-server release/1.3` from GitLab (or the old
`lime-server-release-1.3.tar.gz` mirror) lacks the catalog hooks and silently
returns "has no key bundle" for foreign domains. Do not deploy stock files on
SolSIP servers.

## Install

Deploy the patched sources straight from this repository:

```bash
curl -fsSL -o /tmp/lime.tgz https://github.com/solplatform/xmobile-lime/archive/refs/heads/main.tar.gz
rm -rf /tmp/lime-src && mkdir -p /tmp/lime-src
tar -xzf /tmp/lime.tgz -C /tmp/lime-src --strip-components=1
sudo mkdir -p /var/www/xmobile-lime/lime-server
sudo cp -a /tmp/lime-src/src/. /var/www/xmobile-lime/
sudo ln -sfn ../lime-server.php /var/www/xmobile-lime/lime-server/lime-server.php
sudo chown -R www-data:www-data /var/www/xmobile-lime
grep -q lime_catalog_outbound_credentials /var/www/xmobile-lime/lime.php
grep -q lime_catalog_inbound_hash /var/www/xmobile-lime/authenticated_lime.php
sudo systemctl restart php8.5-fpm   # or the active php*-fpm service
```

Server-side config (`/etc/xmobile-lime/lime-server.conf`), MySQL `lime`, nginx
HTTPS vhost, CA bundle and 2-day log rotation are described step by step in
the SolAgent RAG instructions
`sol-agent-server/domains/flexisip/quickstart/09-1a…09-1o*.md`;
conference at `09-1-chat.md`.

## Verify

```bash
php -l /var/www/xmobile-lime/lime.php
php -l /var/www/xmobile-lime/authenticated_lime.php
grep -q lime_catalog_outbound_credentials /var/www/xmobile-lime/lime.php
grep -q lime_catalog_inbound_hash /var/www/xmobile-lime/authenticated_lime.php
curl -sk -X POST -H 'From: <sip:probe@<domain>>' -o /dev/null -w '%{http_code}\n' \
  https://<domain>/lime-server/lime-server.php   # expect 401
```

For federation tests, a `getPeerBundle` for a device on a foreign domain must
return an X3DH `peerBundle` response with a 1-byte flag `0x00`/`0x01` (key
bundle present), not `0x02` (no bundle). Logs:
`/var/opt/belledonne-communications/log/lime-server/lime-<domain>.log`.

See `PATCHES.md` for exact differences from upstream and
`sol-agent-server/domains/flexisip/quickstart/09-*.md` for the SolAgent RAG
instructions.

## License

- `src/*.php` — AGPL-3.0-or-later, inherited from Belledonne `lime-server`;
  keep the original copyright headers.
- Docs in this repository — Apache-2.0 (root `LICENSE`).
