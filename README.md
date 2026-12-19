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

On a SolSIP server (generates `/etc/xmobile-lime/lime-server.conf`, MySQL
`lime`, nginx HTTPS endpoint, CA bundle and log rotation):

```bash
curl -fsSL https://download.xdexboard.com/flexisip/setup-lime.sh \
  | sudo bash -s -- <domain> <flexisip-password>
```

The installer downloads this repository (tarball mirror
`https://download.xdexboard.com/flexisip/xmobile-lime.tar.gz`) and verifies
that the catalog hooks are present. Re-running upgrades stock PHP files and
keeps a backup in `/var/backups/xmobile-lime-*`.

Manual copy (existing install):

```bash
sudo cp -a src/*.php /var/www/xmobile-lime/
sudo chown -R www-data:www-data /var/www/xmobile-lime
sudo systemctl restart php8.5-fpm   # or the active php*-fpm service
```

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
- Wrapper scripts and docs in this repository — Apache-2.0 (root `LICENSE`).
