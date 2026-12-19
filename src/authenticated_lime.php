<?php
/*
    authenticated_lime.php
    @copyright 	Copyright (C) 2018-2024  Belledonne Communications SARL

    This program is free software: you can redistribute it and/or modify
    it under the terms of the GNU Affero General Public License as
    published by the Free Software Foundation, either version 3 of the
    License, or (at your option) any later version.

    This program is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
    GNU Affero General Public License for more details.

    You should have received a copy of the GNU Affero General Public License
    along with this program. If not, see <http://www.gnu.org/licenses/>.
*/

include "lime.php";

function auth_get_db_conn() {
	if (USE_PERSISTENT_CONNECTIONS) {
		$conn = mysqli_connect('p:' . AUTH_DB_HOST, AUTH_DB_USER, AUTH_DB_PASSWORD, AUTH_DB_NAME);
	} else {
		$conn = mysqli_connect(AUTH_DB_HOST, AUTH_DB_USER, AUTH_DB_PASSWORD, AUTH_DB_NAME);
	}
	return $conn;
}

// this function applies the same conversion performed using
// the list of unescaped character defined in get_sip_uri_username_noescapes()
// in belle-sip/src/belle_sip_utils.c
function username_escape($username) {
	$unescaped_chars = "0123456789AaBbCcDdEeFfGgHhIiJjKkLlMmNnOoPpQqRrSsTtUuVvWwXxYyZz"; // alphanums are ok
	$unescaped_chars .= "-_.!~*'()"; // marks
	$unescaped_chars .= "&=+$,;?/"; //user-unreserved
	$escaped_username = '';
	$username_len = strlen($username);
	for ($i=0; $i < $username_len; $i++) {
		if (strpos($unescaped_chars, $username[$i]) === false) {
			$escaped_username .= rawurlencode($username[$i]); // current char is not in the list, convert it using rawurlencode (RFC3986)
		} else { // current char is in the list, leave it as it is
			$escaped_username .= $username[$i];
		}
	}

	return $escaped_username;
}

// Nonce are one-time usage, in order to avoid storing them in a table
// The nonce is built using:
// - timestamp : nonce is valid for MIN_NONCE_VALIDITY_PERIOD seconds at minimum and twice it at maximum (our goal is one time usage anyway, typical value shall be 10 )
// - request content : the response uses only the URI which would always be the same php script but we use
// 		the content of the request so a replay is not devastating (it would just be an actual replay, not a different command to server)
// - secret key : avoid an attacker to be able to generate a valid nonce
function auth_get_valid_nonces() {
	$request = file_get_contents('php://input');
	$time = time();
	$time -= $time%MIN_NONCE_VALIDITY_PERIOD; // our nonce will be valid at leat MIN_NONCE_VALIDITY_PERIOD seconds and max twice it, so floor the timestamp
	return array(
		hash_hmac("sha256", $time.':'.$request, AUTH_NONCE_KEY),
		hash_hmac("sha256", $time-MIN_NONCE_VALIDITY_PERIOD.':'.$request, AUTH_NONCE_KEY));
}

function request_authentication($realm = "sip.example.org", $username=null, $domain=null, $foreign_username=null) {
	$has_md5 = false;
	$has_sha256 = false;

	if ($foreign_username != null) { // foreign username passwords are stored in the configuration file, SHA-256 only is supported
		$has_sha256 = true;
	} else {
		if ($username != null) {
			// Get the password/hash from database to include only available password hash in the authenticate header
			$db = auth_get_db_conn();
			$stmt = $db->prepare(AUTH_QUERY);
			if (!$stmt) {
				lime_log (LogLevel::ERROR, "Unable to execute ".AUTH_QUERY.".\nDebugging errno: " . $db->errno . "\nDebugging error: " . $db->error . "\n");
				$has_md5 = true;
				$has_sha256 = true;
			} else {
				if ($stmt->param_count == 1) {
					$stmt->bind_param('s', $username); // compatibility with older config files: domain is not included in the query
				} else {
					$stmt->bind_param('ss', $username, $domain);
				}
				$stmt->execute();

				if ($query_result = $stmt->get_result()) {
					while ($row = $query_result->fetch_assoc()) {
						$algorithm = $row['algorithm'];
						if ($algorithm == 'CLRTXT') {
							lime_access_log(LogLevel::DEBUG, "User  " . $username. " has clear text password in db \n");
							$has_md5 = true;
							$has_sha256 = true;
							break; // with clear text password, we can reconstruct MD5 or SHA256 hash, don't parse anything else from base
						} elseif ($algorithm == 'MD5' ) {
							lime_access_log(LogLevel::DEBUG, "User  " . $username. " has md5 password in db \n");
							$has_md5 = true;
						} elseif ($algorithm == 'SHA-256') {
							lime_access_log(LogLevel::DEBUG, "User  " . $username. " has sha256 password in db \n");
							$has_sha256 = true;
						} else {
							lime_access_log(LogLevel::WARNING, "User  " . $username. " uses unrecognised hash algorithm ".$algorithm." to store password in db \n");
						}
					}
				}

				$stmt->close();
			}
			$db->close();
		} else { // we don't have the username authorize both MD5 and SHA256
			$has_md5 = true;
			$has_sha256 = true;
		}
	}

	if (($has_md5 || $has_sha256) == false) {
		lime_access_log(LogLevel::WARNING, "User  " . $username. " not found in db upon request_authentification\n");
		// reply anyway with both hash authorized
		$has_md5 = true;
		$has_sha256 = true;
	}

	http_response_code(401);
	if ($has_md5 == true) {
		header('WWW-Authenticate: Digest realm="' . $realm.
			'",qop="auth",algorithm=MD5,nonce="' . auth_get_valid_nonces()[0] . '",opaque="' . md5($realm) . '"');
	}

	if ($has_sha256 == true) {
		header('WWW-Authenticate: Digest realm="' . $realm.
			'",qop="auth",algorithm=SHA-256,nonce="' . auth_get_valid_nonces()[0] . '",opaque="' . md5($realm) . '"',false);
	}

	exit();
}

// when foreign username is not null, credentials are provided from the configuration file
function authenticate($auth_digest, $realm = "sip.example.org", $domain = 'sip.example.org', $foreign_username = null, $foreign_hash = null) { // realm is used to perform the auth, but the user DB should be indexed using the domain, they are likely to be the same
	// Parse the client authentication data
	preg_match_all('@(?i)(realm|username|nonce|uri|nc|cnonce|qop|response|opaque|algorithm)=[\'"]?([^\'",]+)@', $auth_digest, $a);
	$data = array_combine($a[1], $a[2]);
	$username = $data['username'];

	// Is the nonce valid?
	$valid_nonces = auth_get_valid_nonces();
	if (!hash_equals($valid_nonces[0], $data['nonce']) && !hash_equals($valid_nonces[1], $data['nonce'])) {
		lime_access_log(LogLevel::DEBUG, "User  " . $username. " tried to log using invalid nonce");
		return false;
	}

	// check that the authenticated URI and server URI match
	if($data['uri'] != $_SERVER['REQUEST_URI']) {
		lime_access_log(LogLevel::DEBUG, "User  " . $username. " tried to log using unmatching URI in auth and server request");
		return false;
	}

	// Check opaque is correct(even if we use a fixed value: md5($realm))
	if(!hash_equals(md5($realm), $data['opaque'])) {
		lime_access_log(LogLevel::DEBUG, "User  " . $username. " tried to log using invalid auth opaque value");
		return false;
	}

	// for foreign servers, credentials are always using SHA-256 and A1 is provided
	if (isset($foreign_username) && isset($foreign_hash)) {
		$hash_algo = 'sha256';
		$A1 = $foreign_hash;
	} else {
		// Get the password/hash from database
		$db = auth_get_db_conn();
		$stmt = $db->prepare(AUTH_QUERY);
		if (!$stmt) {
			lime_log(LogLevel::ERROR, "Unable to execute ".AUTH_QUERY.".\nDebugging errno: " . $db->errno . "\nDebugging error: " . $db->error . "\n");
			return false;
		}
		if ($stmt->param_count == 1) {
			$stmt->bind_param('s', $username); // compatibility with older config files: domain is not included in the query
		} else {
			$stmt->bind_param('ss', $username, $domain);
		}
		$stmt->execute();

	        // Default requested to MD5 if not specified in header
		if (array_key_exists('algorithm', $data)) {
			$requested_algorithm = $data['algorithm'];
		} else {
			$requested_algorithm = 'MD5';
		}

		$password = null;
		if ($query_result = $stmt->get_result()) {
			while ($row = $query_result->fetch_assoc()) {
				$password = $row['password'];
				$algorithm = $row['algorithm'];
				if ($algorithm == 'CLRTXT') {
					lime_access_log(LogLevel::DEBUG, "User  " . $username. " using clear text password from db \n");
					break; // with clear text password, we can reconstruct MD5 or SHA256 hash, don't parse anything else from base
				} elseif ($algorithm == $requested_algorithm ) {
					lime_access_log(LogLevel::DEBUG, "User  " . $username. " using ". $row['algorithm'] ." password from db \n");
					break; // we found the requested hash in base, don't parse anything else
				} else { // algo used to store the password in base won't allow to reconstruct the one given in the header, keep parsing query result
					$password = null;
					$algorithm = null;
				}
			}
		}

		$stmt->close();
		$db->close();

		if (is_null($password)) {
			lime_access_log (LogLevel::DEBUG, "Unable to find password for User: " . $username . " in format " . $requested_algorithm );
			return false;
		}

		//select right hash
		switch ($requested_algorithm) {
			case 'MD5':
				$hash_algo = 'md5';
				break;
			case 'SHA-256':
				$hash_algo = 'sha256';
				break;
			default:
				lime_access_log(LogLevel::WARNING, "Unsupported algo " . $requested_algorithm . " for User:" . $username ."\n");
				break;
		}

		if ($algorithm == 'CLRTXT') {
			$A1 = hash($hash_algo, $username.':'.$data['realm'].':'.$password);
		} else {
			$A1 = $password;
		}
	}

	$A2 = hash($hash_algo, getenv('REQUEST_METHOD').':'.$data['uri']);
	$valid_response = hash($hash_algo, $A1.':'.$data['nonce'].':'.$data['nc'].':'.$data['cnonce'].':'.$data['qop'].':'.$A2);
	
	// Compare with the client response
	if(hash_equals($valid_response, $data['response'])) {
		return $username;
	} else {
		return false;
	}
}

function lime_auth_and_process_request() {
	if (array_key_exists('HTTP_X_LIME_USER_IDENTITY', $_SERVER)) {
		$from = $_SERVER['HTTP_X_LIME_USER_IDENTITY'];
	} else { // legacy: lime user Id(shall be the GRUU) was set in the From Http header
		if (array_key_exists('HTTP_FROM', $_SERVER)) {
			$from = $_SERVER['HTTP_FROM'];
		} else {
			$from = null;
		}
	}

	if (defined('CLIENT_CERT_AUTH') && CLIENT_CERT_AUTH === true) {
		if (array_key_exists('SSL_CLIENT_VERIFY', $_SERVER) && ($_SERVER['SSL_CLIENT_VERIFY'] == 'SUCCESS')) {
			/* get all entries Subject altName DNS: it shall hold the user sip:uri */
			$usernames = array();
			$i=0;
			$SAN_DNS= "SSL_CLIENT_SAN_DNS_0";
			while (array_key_exists($SAN_DNS, $_SERVER)) {
				if ($_SERVER[$SAN_DNS] !== '') {
					array_push($usernames, $_SERVER[$SAN_DNS]);
					lime_access_log(LogLevel::DEBUG, "Receive a valid client certificate SAN DNS is ".$_SERVER[$SAN_DNS]);
				}
				// check next record
				$i++;
				$SAN_DNS = sprintf("SSL_CLIENT_SAN_DNS_%d", $i);
			}

			/* Compatibility with certificates using CN - shall be deprecated, use altNames DNS instead */
			/* add the subject CN is our list of names */
			if (array_key_exists('SSL_CLIENT_S_DN_CN', $_SERVER) && $_SERVER['SSL_CLIENT_S_DN_CN'] !== '') {
				array_push($usernames, $_SERVER['SSL_CLIENT_S_DN_CN']);
				lime_access_log(LogLevel::DEBUG, "Receive a valid client certificate CN is ".$_SERVER['SSL_CLIENT_S_DN_CN']);
			}


			// Check that the userId given by HTTP header (shall be the GRUU) match the username and domain given by the certificate
			// auth username may contain chars we must escape to turn it into a GRUU compatible(URL like) format
			foreach ($usernames as $authenticated_username) {
				$pattern = $authenticated_username.';gr=';
				if (strpos($from, $pattern) === 0) {
					lime_process_request($from, $pattern);
					lime_log(LogLevel::ERROR, "Internal Error: something went wrong, execution path gets out of lime_process_request back to client cert auth code");
					exit(); // we shall never reach this point, but just in case, if so exit
				} else { // it can be an allowed foreign domain
					if (defined('FOREIGN_DOMAINS_USERNAME') && is_array(FOREIGN_DOMAINS_USERNAME) && count(FOREIGN_DOMAINS_USERNAME)>0) {
						if ($from === $authenticated_username) { // This userId is safe to use, it matches a subject altname or a CN
							foreach (FOREIGN_DOMAINS_USERNAME as $allowed_username => $hash) { // do we have it in our white list
								if ($allowed_username === $from) {
									lime_process_request($from, '', TRUE); // The optional third parameter set to TRUE limit the available request to getPeerBundle
									lime_log(LogLevel::ERROR, "Internal Error: something went wrong, execution path gets out of lime_process_request back to client cert auth code");
									exit(); // we shall never reach this point, but just in case, if so exit
								}
							}
						}
					}
				}
			}

			// GRUU and authenticated user are not matching
			lime_access_log(LogLevel::DEBUG, "A User is trying to impersonate another Lime user: passed the client certificate based authentication but provides unmatching ".$from." to Lime as username. Certificate usernames are: ".print_r($usernames ,true));
			http_response_code(403);
			exit();
		}
	}

	if (!defined("DIGEST_AUTH") || DIGEST_AUTH === true) { // DIGEST_AUTH must be enabled by default on older configuration files
		// Check the nonce key value, it's cannot be left empty and must be at least 12 characters
		if (!defined("AUTH_NONCE_KEY") || strlen(AUTH_NONCE_KEY) < 12) {
			http_response_code(500);
			lime_log(LogLevel::ERROR, "Your lime server is badly configured, please set a random string in AUTH_NONCE_KEY at least 12 characters long");
			exit();
		}

		// Check if a friend foreign domain is trying to log in
		$foreign_username = null;
		$foreign_password_hash = null;
		if (defined('FOREIGN_DOMAINS_USERNAME') && is_array(FOREIGN_DOMAINS_USERNAME) && count(FOREIGN_DOMAINS_USERNAME)>0) {
			foreach (FOREIGN_DOMAINS_USERNAME as $allowed_username => $hash) { // do we have it in our white list
				if ($allowed_username === $from) {
					$foreign_username = $from;
					$foreign_password_hash = $hash;
					lime_access_log(LogLevel::DEBUG, "Lime server from domain ".$foreign_username." is authenticating using digest auth");
					// When a foreign domain logs in, its username is its own domain, perform the digest auth using local auth realm as realm
					// so it must be defined in the config file
					if (!defined("AUTH_REALM")) {
						http_response_code(500);
						lime_log(LogLevel::ERROR, "Your lime server is badly configured: if a foreign domain server is allowed to log in using digest auth, you must specify your auth realm");
						exit();
					}
					$auth_realm = AUTH_REALM;
				}
			}
		}
		if (!isset($foreign_username) && function_exists('lime_catalog_inbound_hash') && is_string($from)) {
			$catalogHash = lime_catalog_inbound_hash($from);
			if ($catalogHash !== null) {
				$foreign_username = $from;
				$foreign_password_hash = $catalogHash;
				$auth_realm = AUTH_REALM;
				lime_access_log(LogLevel::DEBUG, "Catalog LIME server from domain ".$foreign_username." is authenticating using digest auth");
			}
		}

		if (!isset($foreign_username)) {
			if ($from === null || $from === '') {
				$auth_realm = defined("AUTH_REALM") ? AUTH_REALM : "sip.example.org";
				lime_access_log(LogLevel::DEBUG, "No Lime user identity in request from IP ".$_SERVER['REMOTE_ADDR']);
				request_authentication($auth_realm);
				exit();
			}
			// From is the GRUU('sip:username@domain;gr=*;), we need to extract the username and domain from it:
			// from position 4(skip 'sip:') until the first occurence of @
			// pass it through rawurldecode has GRUU may contain escaped characters
			$username = rawurldecode(substr($from,4,strpos($from, '@')-4));
			$domain = rawurldecode(substr($from, strpos($from, '@')+1, strpos($from, ';') - strpos($from, '@') - 1 ));
			if (!defined("AUTH_REALM")) {
				$auth_realm = $domain; // If no auth realm is specified in config, use the domain as auth realm
			} else {
				$auth_realm = AUTH_REALM;
				// default behavior is to have matching domain and auth realm, setting the DOMAIN_AS_AUTH_REALM to False allow to have auth_realm and domain not matching
				if(!defined("DOMAIN_AS_AUTH_REALM") || DOMAIN_AS_AUTH_REALM !== False) {
					if ($auth_realm !== $domain) {
						lime_access_log(LogLevel::DEBUG, "User ".$username." uses forbidden domain ".$domain." IP ".$_SERVER['REMOTE_ADDR']);
						http_response_code(403);
						exit();
					}
				}
			}
		} else {
			$username = $foreign_username;
			$domain = null;
		}

		// Get authentication header if there is one
		if (array_key_exists('PHP_AUTH_DIGEST', $_SERVER) && !empty($_SERVER['PHP_AUTH_DIGEST'])) {
			$authorization = $_SERVER['PHP_AUTH_DIGEST'];
		}

		// Authentication
		if (!empty($authorization)) {
			lime_access_log(LogLevel::DEBUG, "There is a digest authentication header for " . $from ." (username ".$username." on domain ".$domain." requesting Auth on realm ".$auth_realm." )\nAuthorization = ". $authorization);
			$authenticated_username = authenticate($authorization, $auth_realm, $domain, $foreign_username, $foreign_password_hash);

			if ($authenticated_username !== false) {
				lime_access_log(LogLevel::DEBUG, "Authentication successful for " . $from ."with username ".$username." and domain ".$domain." on realm ".$auth_realm);
			} else {
				lime_access_log(LogLevel::DEBUG, "Authentication failed for " . $from . " requesting authorization for user ".$username." on realm ".$auth_realm);
				request_authentication($auth_realm, $username, $domain, $foreign_username);
			}
		} else {
			lime_access_log(LogLevel::DEBUG, "There is no authentication digest header for " . $from . " requesting authorization for user ".$username." on realm ".$auth_realm);
			request_authentication($auth_realm, $username, $domain, $foreign_username);
		}
		if (isset($foreign_username)) { // We authenticated using a foreign server username, process the request without further verification
			// the last param limit the available requests to get key bundles, the second one is used to limit the request number per users which is not applicable to a foreign server request
			lime_process_request($foreign_username, '', TRUE);
			lime_log(LogLevel::ERROR, "Internal Error: something went wrong, execution path gets out of lime_process_request back to client cert auth code");
			exit();
		}

		// Check that the userId given by HTTP header (shall be the GRUU) match the username and domain used in authentication
		// userId MUST be "sip:<auth username>@<domain>;gr=<...>
		// auth username may contain chars we must escape to turn it into a GRUU compatible(URL like) format
		$pattern = 'sip:'.username_escape($authenticated_username).'@'.$domain.';gr=';

		if (strpos($from, $pattern) === 0) {
			lime_process_request($from, $pattern);
			lime_log(LogLevel::ERROR, "Internal Error: something went wrong, execution path gets out of lime_process_request back to client cert auth code");
			exit();
		} else { // GRUU and authenticated user are not matching! Someone is trying to be nasty
			lime_access_log(LogLevel::WARNING, "User ".$authenticated_username." (".username_escape($authenticated_username).") is trying to impersonate another Lime user: passed the flexisip based authentication but provides unmatching ".$from." to Lime as username.");
			http_response_code(403);
			exit();
		}
	}
}

?>
