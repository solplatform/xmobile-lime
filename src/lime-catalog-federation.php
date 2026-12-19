<?php
/* Generic LIME federation for real domains (no domain lists / whitelists).
 * Foreign endpoint: https://<foreign-domain>/lime-server/lime-server.php
 * Trust: LIME_FOREIGN_SHARED_SECRET + digest; outbound hash binds local AUTH_REALM and foreign domain. */

function lime_catalog_is_local_domain($domain) {
        if (!defined('LIME_LOCAL_DOMAINS') || !is_array(LIME_LOCAL_DOMAINS)) {
                return defined('AUTH_REALM') && strcasecmp($domain, AUTH_REALM) === 0;
        }
        foreach (LIME_LOCAL_DOMAINS as $localDomain) {
                if (strcasecmp($domain, $localDomain) === 0) return true;
        }
        return false;
}

function lime_catalog_valid_domain($domain) {
        return is_string($domain) &&
                preg_match('/^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$/', strtolower(trim($domain))) === 1;
}

function lime_catalog_resolve_domain($domain) {
        static $cache = array();
        if (!lime_catalog_valid_domain($domain)) return false;
        $domain = strtolower(trim($domain));
        if (lime_catalog_is_local_domain($domain)) return false;
        if (array_key_exists($domain, $cache)) return $cache[$domain];
        return $cache[$domain] = array(
                'url' => 'https://'.$domain.'/lime-server/lime-server.php',
                'ip' => '',
        );
}

function lime_catalog_outbound_credentials($domain) {
        if (!defined('LIME_FOREIGN_SHARED_SECRET') || !defined('AUTH_REALM')) return false;
        $endpoint = lime_catalog_resolve_domain($domain);
        if ($endpoint === false) return false;
        $a1 = hash('sha256', AUTH_REALM.':'.strtolower(trim($domain)).':'.LIME_FOREIGN_SHARED_SECRET);
        $cafile = defined('LIME_CATALOG_CAFILE') ? LIME_CATALOG_CAFILE : '';
        return array($endpoint['url'], null, $a1, AUTH_REALM, $endpoint['ip'], $cafile);
}

function lime_catalog_inbound_hash($foreignDomain) {
        if (!defined('LIME_FOREIGN_SHARED_SECRET') || !defined('AUTH_REALM')) return null;
        if (!lime_catalog_valid_domain($foreignDomain)) return null;
        $domain = strtolower(trim($foreignDomain));
        if (lime_catalog_is_local_domain($domain)) return null;
        return hash('sha256', $domain.':'.AUTH_REALM.':'.LIME_FOREIGN_SHARED_SECRET);
}
?>
