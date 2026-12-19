# Patches relative to upstream lime-server release/1.3

Upstream: `https://gitlab.linphone.org/BC/public/lime-server` branch `release/1.3`.
Stock files on GitLab: `lime.php` 1230 lines, `authenticated_lime.php` 410 lines.
This repo: `lime.php` 1256 lines, `authenticated_lime.php` 425 lines.

## `src/lime.php`

1. `httpsPost()` accepts optional `$connectIp`; when set, connects to that IP
   while sending logical `Host`, TLS `peer_name`/SNI. Logs
   `Federation POST for <domain> logical=<url> connect=<url>`.
2. `httpsPost()` only sets `ssl.cafile` when non-empty, and only sets
   `ssl.local_cert` when `isset($local_cert_path)` (returns `null`, not `''`:
   PHP `file_get_contents()` throws `Unable to set local cert chain file ''` for
   an empty string).
3. `getPeerBundle` treats a domain as foreign when
   `lime_catalog_outbound_credentials($domain)` exists, even without the
   `FOREIGN_DOMAINS` constant. Credentials map stores URL, cert path, A1,
   username, optional connect IP and CA file.

## `src/authenticated_lime.php`

1. Inbound foreign request authentication falls back to
   `lime_catalog_inbound_hash($from)`: `$from` (our `AUTH_REALM`) becomes the
   foreign username and the catalog hash becomes the expected password hash.
2. Rejects requests with empty/missing `From` before looking up an empty user.

## `src/lime-catalog-federation.php`

Generic replacement for the catalog-based federation file (no domain list or
DNS catalog query):

- local domains: `LIME_LOCAL_DOMAINS` or `AUTH_REALM`;
- foreign endpoint: `https://<domain>/lime-server/lime-server.php`;
- outbound A1: `sha256(AUTH_REALM:foreign_domain:LIME_FOREIGN_SHARED_SECRET)`;
- inbound expected hash: `sha256(foreign_domain:AUTH_REALM:LIME_FOREIGN_SHARED_SECRET)`;
- CA file from `LIME_CATALOG_CAFILE` (system CA + XMobile root CA);
- certificate path is `null` (not an empty string).

## Deployment notes

- After replacing PHP files restart the active `php*-fpm` (opcache keeps old
  files otherwise).
- `php -l` both patched files and check HTTP `401 Digest` on
  `/lime-server/lime-server.php`.
- Both federation peers must run this patched source and define the same
  `LIME_FOREIGN_SHARED_SECRET`; peer `regevent` (`:6065`) is required for
  FlexisipChat `Event: reg`.
