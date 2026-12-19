<?php
/*
    lime.php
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


function lime_get_db_conn($lime_db_name) {
	return mysqli_connect(LIME_DB_HOST, LIME_DB_USER, LIME_DB_PASSWORD, $lime_db_name);
}

function lime_db_begin_transaction($db) {
	// Start a transaction : before version 5.6.5, begin_transaction doesn't support READ_WRITE flag
	if ($db->server_version < 50605) {
		$db->begin_transaction();
	} else {
		$db->begin_transaction(MYSQLI_TRANS_START_READ_WRITE);
	}
}

abstract class LogLevel {
	const DISABLED = 0;
	const ERROR = 1;
	const WARNING = 2;
	const MESSAGE = 3;
	const DEBUG = 4;
};

function stringErrorLevel($level) {
	switch($level) {
		case LogLevel::DISABLED: return "DISABLED";
		case LogLevel::ERROR: return "ERROR";
		case LogLevel::WARNING: return "WARNING";
		case LogLevel::MESSAGE: return "MESSAGE";
		case LogLevel::DEBUG: return "DEBUG";
		default: return "UNKNOWN";
	}
}

function lime_log($level, $message) {
	if (lime_logLevel>=$level) {
		if ($level === LogLevel::ERROR) { // in ERROR case, add a backtrace
			file_put_contents(lime_logFile, date("c")." -".lime_logDomain."- ".stringErrorLevel($level)." : $message\n".print_r(debug_backtrace(),true), FILE_APPEND);
		} else {
			file_put_contents(lime_logFile, date("c")." -".lime_logDomain."- ".stringErrorLevel($level)." : $message\n", FILE_APPEND);
		}
	}
}

function lime_access_log($level, $message) {
	if (lime_logLevel>=$level) {
		if(!defined("lime_accessLogFile")) { // old configuration files may not have a dedicated access log file
			file_put_contents(lime_logFile, date("c")." -".lime_logDomain."- ".stringErrorLevel($level)." : $message\n", FILE_APPEND);
		} else {
			file_put_contents(lime_accessLogFile, date("c")." -".lime_logDomain."- ".stringErrorLevel($level)." : $message\n", FILE_APPEND);
		}
	}
}

/**
 * Constants settings
 */
// define the curve Id used on this server, default is curve25519, it will be either load from DB or got from args if we are creation the DB.
// WARNING: value shall be in sync with defines in client code:
// Curve25519 = 1
// Curve448 = 2
// Curve25519/Kyber512 = 3
// Curve25519/MLKem512 = 4
// Curve448/MLKem1024 = 5
abstract class CurveId {
	const CURVE25519 = 1;
	const CURVE448 = 2;
	const CURVE25519K512 = 3;
	const CURVE25519MLK512 = 4;
	const CURVE448MLK1024 = 5;
};

function lime_curveId2String($curveId) {
	switch ($curveId) {
	case CurveId::CURVE25519:
		return "Curve25519";
		break;
	case CurveId::CURVE448:
		return "Curve448";
		break;
	case CurveId::CURVE25519K512:
		return "Curve25519k512";
		break;
	case CurveId::CURVE25519MLK512:
		return "Curve25519mlk512";
		break;
	case CurveId::CURVE448MLK1024:
		return "Curve448mlk1024";
		break;
	default:
		return "Unknown curve Id ".$curveId;
	}
}

define ('X3DH_protocolVersion', 0x01);
define ('X3DH_headerSize', 3);

// WARNING: value shall be in sync with defines in client code */
abstract class MessageTypes {
	const unset_type = 0x00;
	const deprecated_registerUser = 0x01; // The usage of the message type is deprecated, keep it to serve old clients
	const deleteUser = 0x02;
	const postSPk = 0x03;
	const postOPks = 0x04;
	const getPeerBundle = 0x05;
	const peerBundle = 0x06;
	const getSelfOPks = 0x07;
	const selfOPks = 0x08;
	const registerUser = 0x09;
	const error = 0xff;
};

abstract class ErrorCodes {
	const bad_content_type = 0x00;
	const bad_curve = 0x01;
	const missing_senderId = 0x02;
	const bad_x3dh_protocol_version = 0x03;
	const bad_size = 0x04;
	const user_already_in = 0x05;
	const user_not_found = 0x06;
	const db_error = 0x07;
	const bad_request = 0x08;
	const server_failure = 0x09;
	const resource_limit_reached = 0x0a;
	const bad_message_type = 0x0b;
};

abstract class KeyBundleFlag {
	const noOPk = 0x00;
	const OPk = 0x01;
	const noBundle = 0x02;
}

// define keys and signature size in bytes based on the curve used
const keySizes = array(
	// Ik is always Ed key
	// EC only : OPk is EC key -- SPk is EC key + signature
	// KEM/EC only : OPk is EC key + KEM key -- SPk is EC key + KEM key + signature
	CurveId::CURVE25519 => array ('X_pub' => 32, 'ED_pub' => 32, 'Sig' => 64, 'OPk' => 32, 'SPk' => 96, 'Ik' => 32),
	CurveId::CURVE448 => array ('X_pub' => 56, 'ED_pub' => 57, 'Sig' => 114, 'OPk' => 56, 'SPk' => 170, 'Ik' => 57),
	CurveId::CURVE25519K512 => array ('X_pub' => 832, 'ED_pub' => 32, 'Sig' => 64, 'OPk' => 832, 'SPk' => 896, 'Ik' => 32),
	CurveId::CURVE25519MLK512 => array ('X_pub' => 832, 'ED_pub' => 32, 'Sig' => 64, 'OPk' => 832, 'SPk' => 896, 'Ik' => 32),
	CurveId::CURVE448MLK1024 => array ('X_pub' => 1624, 'ED_pub' => 57, 'Sig' => 114, 'OPk' => 1624, 'SPk' => 1738, 'Ik' => 57)
);

function returnError($curveId, $code, $errorMessage) {
	lime_log(LogLevel::WARNING, "return an error message code ".$code." : ".$errorMessage);
	$header = pack("C4",X3DH_protocolVersion, MessageTypes::error, $curveId, $code); // build the response header, append the error code
	file_put_contents('php://output', $header.$errorMessage);
	exit;
}

function returnOk($message) {
	lime_log(LogLevel::DEBUG, "Ok return a message ".bin2hex($message));
	file_put_contents('php://output', $message);
	exit;
}

function lime_checkCurveId($curveId) {
	// curveId must be known
	switch($curveId) {
		// Authorized values
		case CurveId::CURVE25519 :
		case CurveId::CURVE448 :
		case CurveId::CURVE25519K512 :
		case CurveId::CURVE25519MLK512 :
		case CurveId::CURVE448MLK1024 :
			return true;
			break;
		// Any other are invalid
		default:
			return false;
	}

}
// Check server setting:
function lime_checkSettings($curveId) {
	// log Level, if not set or incorrect, disable log
	switch(lime_logLevel) {
		// Authorized values
		case LogLevel::DISABLED :
		case LogLevel::ERROR :
		case LogLevel::WARNING :
		case LogLevel::MESSAGE :
		case LogLevel::DEBUG :
			break;
		// any other default to DISABLED
		default:
			error_log("lime log level setting is invalid ".lime_logLevel.". Disable lime logs");
			define ("lime_logLevel", LogLevel::DISABLED);
	}

	if (defined('curveId')) {
		if (defined('curveIds')) {
			lime_log(LogLevel::ERROR, "Configuration Error: curveId and curveIds are both defined, use one or the other");
			returnError($curveId, ErrorCodes::server_failure, "Lime server is not correctly configured");
		}
		if (!lime_checkCurveId(curveId)) {
			lime_log(LogLevel::ERROR, "Process request but incorrect curveId in server settings (".curveId.").");
			returnError($curveId, ErrorCodes::server_failure, "Lime server is not correctly configured");
		}
	} else if (defined('curveIds')) {
		if (defined('LIME_DB_NAME')) {
			lime_log(LogLevel::ERROR, "Configuration Error: LIME_DB_NAME and curveIds are both defined, when using curveIds, the DB name is set in the curveIds associative array");
			returnError($curveId, ErrorCodes::server_failure, "Lime server is not correctly configured");
		}
		foreach (curveIds as $curve => $dbname) {
			if (!lime_checkCurveId($curve)) {
				lime_log(LogLevel::ERROR, "Process request but incorrect curveId in server settings (".$curve.").");
				returnError($curveId, ErrorCodes::server_failure, "Lime server is not correctly configured");
			}
		}
	} else {
		lime_log(LogLevel::ERROR, "Configuration Error: neither curveId nor curveIds are defined");
		returnError($curveId, ErrorCodes::server_failure, "Lime server is not correctly configured");
	}

	// Make sure we have php at least 7
	if (!(defined('PHP_MAJOR_VERSION') && PHP_MAJOR_VERSION >= 7)) {
		lime_log(LogLevel::ERROR, "Lime server requests a PHP version >= 7, your server runs ".phpversion());
		returnError($curveId, ErrorCodes::server_failure, "Lime server is not correctly configured");
	}
}

// this function creates the key bundle request to another lime server
function lime_create_keyBundleRequest($curveId, $deviceList) {
	$peersBundleMessage = pack("C3n",X3DH_protocolVersion, MessageTypes::getPeerBundle, $curveId, count($deviceList)); // build the response header
	foreach ($deviceList as $device) {
		// elements in bundle array are : deviceId size, deviceId
		$peersBundleMessage .= pack("n", strlen($device[0])); // size of peer Device Id, 2 bytes in big endian
		$peersBundleMessage .= $device[0]; // peer Device Id
	}
	return $peersBundleMessage;
}

function httpsPost($url, $data, $local_cert_path, $cafile, $username, $foreignDomain, $A1, $connectIp = null){
	$options = array(
		'http' => array(
			'header'  => "Content-type: x3dh/octet-stream\r\nFrom:".$username."\r\n",
			'method'  => 'POST',
			'content' => $data
		),
		'ssl' => array()
	);
	if (!empty($cafile)) {
		$options['ssl']['cafile'] = $cafile;
	}
	if (isset($local_cert_path)) {
		$options['ssl']['local_cert'] = $local_cert_path;
	}
	$requestUrl = $url;
	if (!empty($connectIp)) {
		$urlParts = parse_url($url);
		$logicalHost = $urlParts['host'];
		$port = $urlParts['port'] ?? 443;
		$ipAuthority = filter_var($connectIp, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) ? '['.$connectIp.']' : $connectIp;
		$requestUrl = $urlParts['scheme'].'://'.$ipAuthority.':'.$port.($urlParts['path'] ?? '/');
		if (!empty($urlParts['query'])) $requestUrl .= '?'.$urlParts['query'];
		$options['http']['header'] = "Host: ".$logicalHost."\r\n".$options['http']['header'];
		$options['ssl']['peer_name'] = $logicalHost;
		$options['ssl']['SNI_enabled'] = true;
	}
	lime_log(LogLevel::MESSAGE, "Federation POST for ".$foreignDomain." logical=".$url." connect=".$requestUrl);
	$context  = stream_context_create($options);
	try {
		$ret = file_get_contents($requestUrl, false, $context);
	} catch (Exception $ex) { // all errors turned into exception, we expect get_content to fail with 401 Unauthorized header
		if (empty($http_response_header)) {
			lime_log(LogLevel::ERROR, "fetching external url $url fails and says: ".$ex->getMessage());
			return false;
		}
		$ret = false;
	}
	if ($ret === false && is_array($http_response_header)) { // Shall we respond to a digest auth?
		if (strpos($http_response_header[0], "401 Unauthorized") !== false) {
			foreach( $http_response_header as $header ) {
				$h = explode( ':', $header, 2 );
				if (isset($h[1]) && (trim($h[0]) === "WWW-Authenticate")) { // Find the www-authentication header request
					preg_match_all('@(realm|username|nonce|uri|nc|cnonce|qop|response|opaque|algorithm)=[\'"]?([^\'",]+)@', trim($h[1]), $a);
					$auth_header = array_combine($a[1], $a[2]);
					if (isset($username) && isset($A1) // we have a username and hash to attempt the digest auth
						&& array_key_exists("algorithm", $auth_header) && $auth_header['algorithm']=="SHA-256") { // the algorithm in the auth header is SHA-256
						// We do have credentials to connect to this domain, the hash is SHA-256 one
						lime_log(LogLevel::DEBUG, "Cross domain authentication using Digest : username ".$username." and hash ".$A1." for domain ".$foreignDomain);
						// Generate the client nonce (random 16 char ASCII string)
						$cnonce = '';
						for ($i=0; $i<16; $i++) {
							$cnonce .= chr(random_int(48,126));
						}
						// Compute response:
						// A2 = sha256 (POST:request_path)
						// reponse = sha256 (A1:nonce:nc:cnonce:qop:A2)
						$request_path = parse_url($url, PHP_URL_PATH);
						$A2 = hash('sha256', "POST:".$request_path);
						$response = hash('sha256', $A1.":".$auth_header['nonce'].":00000001:".$cnonce.":".$auth_header['qop'].":".$A2);
						// Build the Authorization header, nc is always 00000001
						$Authorization = 'Authorization: Digest realm="'.$auth_header['realm'].'", nonce="'.$auth_header['nonce'].'", algorithm=SHA-256, opaque="'.$auth_header['opaque'].'", username="'.$username.'", response="'.$response.'", cnonce="'.$cnonce.'", nc=00000001, qop='.$auth_header['qop'].', uri="'.$request_path.'"'."\r\n";

						// Add the auth header to the context
						$options['http']['header'] .=$Authorization;
						// rerun the request
						$context  = stream_context_create($options);
						try {
							$ret = file_get_contents($requestUrl, false, $context);
						} catch (Exception $ex) {
							lime_log(LogLevel::ERROR, "fetching external url $url fails and says: ".$ex->getMessage());
							return false;
						}
						return $ret;
					}
				}
			}
		}
	}
	return $ret;
}

function lime_parse_foreignKeyBundle($curveId, $foreignDomain, $deviceList, $answer) {
	$answerSize = strlen($answer);
	// check available length before parsing, we must at least have a header
	if ($answerSize < X3DH_headerSize) {
		lime_log(LogLevel::ERROR, "Got an incorrect answer from foreign server ".$foreignDomain." : ".bin2hex($answer));
		return $deviceList;
	}

	// parse header and check it is all correct
	$lime_header=unpack("CprotocolVersion/CmessageType/CcurveId", $answer);

	lime_log(LogLevel::DEBUG, "protocol version ".$lime_header['protocolVersion']." messageType ".$lime_header['messageType']." curveId ".$lime_header['curveId']);

	if ($lime_header['protocolVersion'] != X3DH_protocolVersion) {
		lime_log(LogLevel::ERROR, "Got an incorrect answer from foreign server ".$foreignDomain." : bad protocol version ".$lime_header['protocolVersion']);
		return $deviceList;
	}

	if ($lime_header['curveId'] != $curveId) {
		lime_log(LogLevel::ERROR, "Got an incorrect answer from foreign server ".$foreignDomain." : bad curveId ".$lime_header['curveId']);
		return $deviceList;
	}

	if ($lime_header['messageType'] != MessageTypes::peerBundle) {
		lime_log(LogLevel::ERROR, "Got an incorrect answer from foreign server ".$foreignDomain." : bad messageType ".$lime_header['messageType']);
		return $deviceList;
	}

	// Check the content length, we shall have as much bundle as requested(count(deviceList))
	if ($answerSize < X3DH_headerSize + 2) { // we must have at least 2 bytes to parse peers counts
		lime_log(LogLevel::ERROR, "peers Bundle packet from foreign domain ".$foreignDomain." is expected to be at least ".(X3DH_headerSize+2)." bytes, but we got $answerSize bytes");
		return $deviceList;
	}

	// get the peers number in the first message bytes(unsigned int 16 in big endian)
	$bufferIndex = X3DH_headerSize;
	$peersCount = unpack('n', substr($answer, $bufferIndex))[1];
	if ($peersCount !== count($deviceList)) {
		lime_log(LogLevel::ERROR, "Answer from domain ".$foreignDomain." holds ".$peersCount." bundles but ".count($deviceList)." where requested");
		return $deviceList;
	}
	$bufferIndex+=2; // point to the beginning of first key

	// build an array of arrays like [[deviceId, bundle if any], [deviceId], ...]
	$peersBundle = array();
	for ($i=0; $i<$peersCount; $i++) {
		// check we have enought bytes to parse before calling unpack
		if ($answerSize - $bufferIndex<2) {
			lime_log(LogLevel::ERROR, "Answer from domain ".$foreignDomain." is malformed");
			return $deviceList;
		}
		$idLength = unpack('n', substr($answer, $bufferIndex))[1];
		$bufferIndex+=2;
		if ($answerSize - $bufferIndex<$idLength + 1) { //+1 as we must have at least the flag(OPks/Empty) after the id
			lime_log(LogLevel::ERROR, "Answer from domain ".$foreignDomain." is malformed");
			return $deviceList;
		}
		$deviceId = substr($answer, $bufferIndex, $idLength);
		// find the matching array in our device list
		$bufferIndex+=$idLength;
		$foundDeviceId = FALSE;
		foreach($deviceList as &$bundle) {
			if (strcmp($bundle[0], $deviceId) === 0) {
				$foundDeviceId = TRUE;
				break;
			}
		}
		// Do not unset the $bundle variable here as the previous loop purpose is to set the $bundle reference to the matching array
		// The unset is done after the Ik, SPk, OPk are added to the bundle.

		if ($foundDeviceId === FALSE) {
			lime_log(LogLevel::ERROR, "Answer from domain ".$foreignDomain." holds a non requested device id ".$deviceId);
			continue;
		}

		// Do we have a bundle (with OPk)?
		$flag = unpack('C', $answer[$bufferIndex])[1];
		$bufferIndex++;
		if ($flag == KeyBundleFlag::noBundle) {
			lime_log(LogLevel::DEBUG, "Device ".$deviceId." has no key bundle");
			continue;
		}
		// check we have at least Ik, SPk, SPk_sig, SPk_Id
		$lime_expectedSize = keySizes[$curveId]['Ik']
				+ keySizes[$curveId]['SPk'] + 4;
		if ($flag == KeyBundleFlag::OPk) { // we have an OPk with its id.
			$lime_expectedSize += keySizes[$curveId]['OPk'] + 4;
		}
		if ($answerSize - $bufferIndex<$lime_expectedSize) {
			lime_log(LogLevel::ERROR, "Answer from domain ".$foreignDomain." is malformed");
			return $deviceList;
		}

		// Parse Ik
		$Ik = substr($answer, $bufferIndex, keySizes[$curveId]['Ik']);
		$bufferIndex += keySizes[$curveId]['Ik'];
		// SPk
		$SPk = substr($answer, $bufferIndex, keySizes[$curveId]['X_pub']);
		$bufferIndex += keySizes[$curveId]['X_pub'];
		// SPk_id
		$SPk_id = unpack('N', substr($answer, $bufferIndex))[1]; // SPk id is a 32 bits unsigned integer in Big endian
		$bufferIndex += 4; // 4 bytes of SPk id
		// SPk Sig
		$SPk_sig = substr($answer, $bufferIndex, keySizes[$curveId]['Sig']);
		$bufferIndex += keySizes[$curveId]['Sig'];
		array_push($bundle, $Ik, $SPk, $SPk_id, $SPk_sig);
		if ($flag === KeyBundleFlag::OPk) { // we have an OPk with its id.
			// OPk
			$OPk = substr($answer, $bufferIndex, keySizes[$curveId]['OPk']);
			$bufferIndex += keySizes[$curveId]['OPk'];
			// OPk_id
			$OPk_id = unpack('N', substr($answer, $bufferIndex))[1]; // OPk id is a 32 bits unsigned integer in Big endian
			$bufferIndex += 4; // 4 bytes of OPk id
			array_push($bundle, $OPk, $OPk_id);
		}
		unset($bundle);
	}
	return $deviceList;
}

function lime_process_request($userId, $root_userId=null, $getPeerBundleOnly=FALSE) {
	// retrieve response body from php://input
	$request = file_get_contents('php://input');
	$requestSize = strlen($request);

	lime_log(LogLevel::DEBUG, "Incoming request from ".$userId." is :".bin2hex($request));

	// check available length before parsing, we must at least have a header
	if ($requestSize < X3DH_headerSize) {
		http_response_code(400); // invalid request
		lime_log(LogLevel::DEBUG, "Packet is not even holding a header. Size ".$requestSize);
		exit();
	}

	// parse header
	$lime_header=unpack("CprotocolVersion/CmessageType/CcurveId", $request);
	lime_log(LogLevel::DEBUG, "protocol version ".$lime_header['protocolVersion']." messageType ".$lime_header['messageType']." curveId ".$lime_header['curveId']);
	$curveId = $lime_header['curveId'];

	// set response content type
	header('Content-type: x3dh/octet-stream');

	// Check server setting
	// that will end the script if settings are detected to be incorrect
	// Could be commented out after server settings have been checked to be ok
	lime_checkSettings($curveId);

	$userId = filter_var($userId, FILTER_SANITIZE_URL); // userId is supposed to be a GRUU so it shall pass untouched the sanitize URL action
	if ($userId == '') {
		lime_log(LogLevel::ERROR, "lime server got a request without proper user Id");
		returnError($curveId, ErrorCodes::missing_senderId, "User not correctly identified");
	}

	if ($lime_header['protocolVersion'] != X3DH_protocolVersion) {
		returnError($curveId, ErrorCodes::bad_x3dh_protocol_version, "Server running X3DH procotol version ".X3DH_protocolVersion.". Can't process packet with version ".$lime_header['protocolVersion']);
	}

	// Check the curve Id to serve
	if (defined('curveId')) {
		if ($curveId != curveId) {
			returnError($curveId, ErrorCodes::bad_curve, "Server running X3DH procotol using curve ".(lime_curveId2String(curveId))."(id ".curveId."). Can't process serve client using curveId ".$lime_header['curveId']);
		}
		$lime_db_name = LIME_DB_NAME;
	} else {
		if (!array_key_exists($curveId, curveIds)) {
			$servedCurves = '';
			foreach (curveIds as $curve => $dbname) {
				$servedCurves .= lime_curveId2String($curve)."($curve), ";
			}
			returnError($curveId, ErrorCodes::bad_curve, "Server running X3DH procotol using curves $servedCurves. Can't process serve client using curveId ".$curveId);
		}
		$lime_db_name = curveIds[$curveId];
	}

	// Check we are not abusing our rights and making an illicit request
	if ($getPeerBundleOnly===TRUE && $lime_header['messageType']!==MessageTypes::getPeerBundle) {
		returnError($curveId, ErrorCodes::bad_request, "Server running X3DH procotol using curve ".(lime_curveId2String($curveId))+"(id ".$curveId."). User ".$userId." is limited to peer Bundle request and is trying to do something else : ".$lime_header['messageType']);
	}

	// acknowledge message by sending an empty message with same header (modified in case of getPeerBundle and get selfOPks request)
	$returnHeader = substr($request, 0, X3DH_headerSize);

	// open the db connexion
	$db = lime_get_db_conn($lime_db_name);

	// If we enabled the bundle request regulation, check the DB holds a Requests table
	if (defined('LIME_MAX_BUNDLE_REQUEST_NB') && defined('LIME_MAX_BUNDLE_REQUEST_TIME')
		&& LIME_MAX_BUNDLE_REQUEST_NB>0 && LIME_MAX_BUNDLE_REQUEST_TIME>0) {
		if (($stmt = $db->prepare("SELECT * FROM information_schema.tables WHERE table_schema = '".$lime_db_name."' AND table_name = 'Requests' LIMIT 1")) === FALSE) {
				lime_log(LogLevel::ERROR, "Database appears to be not what we expect: ".$db->error);
				returnError($curveId, ErrorCodes::db_error, "Server database not ready");
		}
		$stmt->execute();
		$result = $stmt->get_result();
		$stmt->close();
		if ($result->num_rows === 0) {
			lime_log(LogLevel::ERROR, "Your DB schema is missing a 'Requests' table needed to enable the key bundle requests regulation");
			returnError($curveId, ErrorCodes::db_error, "Lime server is not correctly configured. Database schema is not the expected one");
		}
	}

	switch ($lime_header['messageType']) {
		/* Deprecated Register User Identity Key : Identity Key <EDDSA Public key size >*/
		case MessageTypes::deprecated_registerUser:
			lime_log(LogLevel::MESSAGE, "Got a deprecated registerUser Message from ".$userId);
			returnError($curveId, ErrorCodes::bad_size, "Deprecated Register User packet is not supported anymore, please update your client");
			break;

		/* Register User Identity Key :
		 * Identity Key <EDDSA Public key size > |
		 * Signed Pre Key <ECDH public key size> | SPk Signature <Signature length> | SPk id <uint32_t big endian: 4 bytes>
		 * OPk number < uint16_t big endian: 2 bytes> | (OPk <ECDH public key size> | OPk id <uint32_t big endian: 4 bytes> ){OPk number} */
		case MessageTypes::registerUser:
			lime_log(LogLevel::MESSAGE, "Got a registerUser Message from ".$userId);
			// check we have at least Ik, SPk, SPk_sig, SPk_Id and OPk_count
			$lime_expectedSize = keySizes[$curveId]['Ik']
					+ keySizes[$curveId]['SPk'] + 4
					+ 2;
			if ($requestSize < X3DH_headerSize + $lime_expectedSize) {
				returnError($curveId, ErrorCodes::bad_size, "Register User packet is expexted to be(at least, without OPks) ".(X3DH_headerSize+$lime_expectedSize)." bytes, but we got $requestSize bytes");
			}
			// get the OPk number
			$bufferIndex = X3DH_headerSize;
			$OPk_number = unpack('n', substr($request, $bufferIndex+$lime_expectedSize-2))[1];
			if (defined('LIME_MAX_OPK_PER_DEVICE') && LIME_MAX_OPK_PER_DEVICE>0 && $OPk_number > LIME_MAX_OPK_PER_DEVICE) { // We are trying to insert more OPk than allowed
				returnError($curveId, ErrorCodes::resource_limit_reached, $userId." is trying to register itself with ".$OPk_number." OPks but server has a limit of ".LIME_MAX_OPK_PER_DEVICE);
			}

			// adjust expected size
			$lime_expectedSize += $OPk_number*(keySizes[$curveId]['OPk'] + 4); // expect: OPk count<2bytes> + number of OPks*(public key size + OPk_Id<4 bytes>)
			// and check again
			if ($requestSize < X3DH_headerSize + $lime_expectedSize) {
				returnError($curveId, ErrorCodes::bad_size, "Register User packet holding ".$OPk_number." OPks is expected to be ".(X3DH_headerSize+$lime_expectedSize)." bytes, but we got $requestSize bytes");
			}

			// Parse Ik
			$Ik = substr($request, $bufferIndex, keySizes[$curveId]['Ik']);
			$bufferIndex += keySizes[$curveId]['Ik'];
			// SPk
			$SPk = substr($request, $bufferIndex, keySizes[$curveId]['X_pub']);
			$bufferIndex += keySizes[$curveId]['X_pub'];
			// SPk Sig
			$Sig = substr($request, $bufferIndex, keySizes[$curveId]['Sig']);
			$bufferIndex += keySizes[$curveId]['Sig'];
			// SPk_id
			$SPk_id = unpack('N', substr($request, $bufferIndex))[1]; // SPk id is a 32 bits unsigned integer in Big endian
			$bufferIndex += 6; // 4 bytes of SPk is, 2 bytes of OPk count

			// Acquire lock on the user table to avoid 2 users being written at the same time with the same name
			$db->query("LOCK TABLES Users WRITE");

			// Check that this usedId is not already in base
			// or if he is, check if we are trying to republish the same: WARNING if we got a match on Ik, SPk and SPk_sig, we just ignore this request
			// but return Ok : this is to restore client base after a crash during user creation.
			if (($stmt = $db->prepare("SELECT Uid,Ik,SPk,SPk_sig,SPk_id FROM Users WHERE UserId = ? LIMIT 1")) === FALSE) {
				lime_log(LogLevel::ERROR, "Database appears to be not what we expect ".$db->error);
				$db->query("UNLOCK TABLES");
				returnError($curveId, ErrorCodes::db_error, "Server database not ready");
			}
			$stmt->bind_param('s', $userId);
			$stmt->execute();
			$row = $stmt->get_result()->fetch_assoc();
			$stmt->close();
			if ($row) { // We found a matching user, check if its Ik, SPk. SPk_sig and SPk_id match
				if ($Ik == $row['Ik'] && $SPk == $row['SPk'] && $Sig == $row['SPk_sig'] && $SPk_id == $row['SPk_id']) { // They match, just return Ok and do nothing
					$db->query("UNLOCK TABLES");
					lime_log(LogLevel::WARNING, "User ".$userId." was already in db, reinsertion with same Ik and SPk required, do nothing and return Ok");
					returnOk($returnHeader);
				} else { // They do not match
					$db->query("UNLOCK TABLES");
					returnError($curveId, ErrorCodes::user_already_in, "Can't insert user ".$userId." - is already present in base and we try to insert a new one with differents Keys");
				}
			}

			// Check we're not reaching limit of device for this user. All devices belonging to a same user share the same root_userId
			if (defined('LIME_MAX_DEVICE_PER_USER') && LIME_MAX_DEVICE_PER_USER >0 && $root_userId!=null) {
				if (($stmt = $db->prepare("SELECT COUNT(*) as device_count FROM Users WHERE UserId LIKE ?")) === FALSE) {
					lime_log(LogLevel::ERROR, "Database appears to be not what we expect ".$db->error);
					$db->query("UNLOCK TABLES");
					returnError($curveId, ErrorCodes::db_error, "Server database not ready");
				}
				$root_userId_regexp = $root_userId."%";
				$stmt->bind_param('s', $root_userId_regexp);
				$stmt->execute();
				$row = $stmt->get_result()->fetch_assoc();
				$stmt->close();
				if (intval($row['device_count'])+1>LIME_MAX_DEVICE_PER_USER) {
					$db->query("UNLOCK TABLES");
					returnError($curveId, ErrorCodes::resource_limit_reached, $userId." is trying to register itself but ".$row['device_count']." devices belonging to ".$root_userId. " are already registered on the server and the limit is set to ".LIME_MAX_DEVICE_PER_USER);
				}
			}

			lime_db_begin_transaction($db);

			// Insert User in DB
			lime_log(LogLevel::DEBUG, "Insert user $userId with Ik :".bin2hex($Ik));
			if (($stmt = $db->prepare("INSERT INTO Users(UserId,Ik,SPk,SPk_sig,SPk_id) VALUES(?,?,?,?,?)")) === FALSE) {
				lime_log(LogLevel::ERROR, "Database appears to be not what we expect ".$db->error);
				$db->rollback();
				$db->query("UNLOCK TABLES");
				returnError($curveId, ErrorCodes::db_error, "Server database not ready");
			}
			$null = NULL;
			$stmt->bind_param('sbbbi', $userId, $null, $null, $null, $SPk_id);
			$stmt->send_long_data(1,$Ik);
			$stmt->send_long_data(2,$SPk);
			$stmt->send_long_data(3,$Sig);
			$status = $stmt->execute();
			$stmt->close();

			if (!$status) {
				lime_log(LogLevel::ERROR, "User $userId INSERT failed error is ".$db->error);
				$db->rollback();
				$db->query("UNLOCK TABLES");
				returnError($curveId, ErrorCodes::db_error, "Error while trying to insert user ".$userId);
			}

			// Now insert all the OPks
			$Uid = $db->insert_id;

			if (($stmt = $db->prepare("INSERT INTO OPk(Uid, OPk, OPk_id) VALUES(?,?,?)")) === FALSE) {
				lime_log(LogLevel::ERROR, "Database appears to be not what we expect ".$db->error);
				$db->rollback();
				$db->query("UNLOCK TABLES");
				returnError($curveId, ErrorCodes::db_error, "Server database not ready");
			}
			$null = NULL;
			$stmt ->bind_param("ibi", $Uid, $null, $OPk_id);

			for ($i = 0; $i<$OPk_number; $i++) {
				$OPk = substr($request, $bufferIndex, keySizes[$curveId]['OPk']);
				$bufferIndex += keySizes[$curveId]['OPk'];
				$stmt->send_long_data(1,$OPk);
				$OPk_id = unpack('N', substr($request, $bufferIndex))[1]; // OPk id is a 32 bits unsigned integer in Big endian
				$bufferIndex += 4;

				if (!$stmt->execute()) {
					$stmt->close();
					$db->rollback();
					$db->query("UNLOCK TABLES");
					returnError($curveId, ErrorCodes::db_error, "Error while trying to insert OPk for user ".$userId.". Backend says :".$db->error);
				}
			}

			$stmt->close();
			$db->commit();

			$db->query("UNLOCK TABLES");

			// we're done
			returnOk($returnHeader);
			break;

		/* Delete user: message is empty(or at least shall be, anyway, just ignore anything present in the messange and just delete the user given in From header */
		case MessageTypes::deleteUser:
			lime_log(LogLevel::MESSAGE, "Got a deleteUser Message from ".$userId);
			if (($stmt = $db->prepare("DELETE FROM Users WHERE UserId = ?")) === FALSE) {
				lime_log(LogLevel::ERROR, "Database appears to be not what we expect ".$db->error);
				returnError($curveId, ErrorCodes::db_error, "Server database not ready");
			}
			$stmt->bind_param('s', $userId);
			$status = $stmt->execute();
			$stmt->close();

			if ($status) {
				returnOk($returnHeader);
			} else {
				lime_log(LogLevel::ERROR, "User $userId DELETE failed err is ".$db->error);
				returnError($curveId, ErrorCodes::db_error, "Error while trying to delete user ".$userId);
			}
			break;

		/* Post Signed Pre Key: Signed Pre Key <ECDH public key size> | SPk Signature <Signature length> | SPk id <uint32_t big endian: 4 bytes> */
		case MessageTypes::postSPk:
			lime_log(LogLevel::MESSAGE, "Got a postSPk Message from ".$userId);

			$lime_expectedSize = keySizes[$curveId]['SPk'] + 4;
			// check message length
			if ($requestSize < X3DH_headerSize + $lime_expectedSize) {
				returnError($curveId, ErrorCodes::bad_size, "post SPK packet is expexted to be ".(X3DH_headerSize+$lime_expectedSize)." bytes, but we got $requestSize bytes");
			}

			// parse message
			$bufferIndex = X3DH_headerSize;
			$SPk = substr($request, $bufferIndex, keySizes[$curveId]['X_pub']);
			$bufferIndex += keySizes[$curveId]['X_pub'];
			$Sig = substr($request, $bufferIndex, keySizes[$curveId]['Sig']);
			$bufferIndex += keySizes[$curveId]['Sig'];
			$SPk_id = unpack('N', substr($request, $bufferIndex))[1]; // SPk id is a 32 bits unsigned integer in Big endian

			// check we have a matching user in DB
			if (($stmt = $db->prepare("SELECT Uid FROM Users WHERE UserId = ? LIMIT 1")) === FALSE) {
				lime_log(LogLevel::ERROR, "Database appears to be not what we expect ".$db->error);
				returnError($curveId, ErrorCodes::db_error, "Server database not ready");
			}
			$stmt->bind_param('s', $userId);
			$stmt->execute();
			$result = $stmt->get_result();
			if ($result->num_rows === 0) { // user not found
				$stmt->close();
				returnError($curveId, ErrorCodes::user_not_found, "Post SPk but ".$userId." not found in db"); // that will exit the script execution
			}

			// get the Uid from previous query
			$row = $result->fetch_assoc();
			$Uid = $row['Uid'];
			$stmt->close();

			// write the SPk
			if (($stmt = $db->prepare("UPDATE Users SET SPk = ?, SPk_sig = ?, SPk_id = ? WHERE Uid = ?")) === FALSE) {
				lime_log(LogLevel::ERROR, "Database appears to be not what we expect ".$db->error);
				returnError($curveId, ErrorCodes::db_error, "Server database not ready");
			}
			$null = NULL;
			$stmt->bind_param('bbii', $null, $null, $SPk_id, $Uid);
			$stmt->send_long_data(0,$SPk);
			$stmt->send_long_data(1,$Sig);

			$status = $stmt->execute();
			$stmt->close();

			if ($status) {
				returnOk($returnHeader);
			} else {
				lime_log(LogLevel::ERROR, "User's $userId SPk INSERT failed err is ".$db->error);
				returnError($curveId, ErrorCodes::db_error, "Error while trying to insert SPK for user $userId. Backend says :".$db->error);
			}
			break;

		/* Post OPks : OPk number < uint16_t big endian: 2 bytes> | (OPk <ECDH public key size> | OPk id <uint32_t big endian: 4 bytes> ){OPk number} */
		case MessageTypes::postOPks:
			lime_log(LogLevel::MESSAGE,"Got a postOPks Message from ".$userId);
			// get the OPks number in the first message bytes(unsigned int 16 in big endian)
			$bufferIndex = X3DH_headerSize;
			$OPk_number = unpack('n', substr($request, $bufferIndex))[1];
			$lime_expectedSize = 2 + $OPk_number*(keySizes[$curveId]['OPk'] + 4); // expect: OPk count<2bytes> + number of OPks*(public key size + OPk_Id<4 bytes>)
			if ($requestSize < X3DH_headerSize + $lime_expectedSize) {
				returnError($curveId, ErrorCodes::bad_size, "post OPKs packet is expected to be ".(X3DH_headerSize+$lime_expectedSize)." bytes, but we got $requestSize bytes");
			}
			$bufferIndex+=2; // point to the beginning of first key

			lime_log(LogLevel::DEBUG, "It contains ".$OPk_number." keys");

			// check we have a matching user in DB
			if (($stmt = $db->prepare("SELECT Uid FROM Users WHERE UserId = ? LIMIT 1")) === FALSE) {
				lime_log(LogLevel::ERROR, "Database appears to be not what we expect ".$db->error);
				returnError($curveId, ErrorCodes::db_error, "Server database not ready");
			}
			$stmt->bind_param('s', $userId);
			$stmt->execute();
			$result = $stmt->get_result();
			if ($result->num_rows === 0) {
				$stmt->close();
				returnError($curveId, ErrorCodes::user_not_found, "Post SPk but ".$userId." not found in db"); // that will exit the script execution
			}

			// get the Uid from previous query
			$row = $result->fetch_assoc();
			$Uid = $row['Uid'];
			$stmt->close();


			// Shall we check the OPk number published on server?
			if (defined('LIME_MAX_OPK_PER_DEVICE') && LIME_MAX_OPK_PER_DEVICE>0) {
				if ($OPk_number > LIME_MAX_OPK_PER_DEVICE) { // we are trying to publish more than we can
					returnError($curveId, ErrorCodes::resource_limit_reached, $userId." is trying to register insert ".$OPk_number." OPks but server has a limit of ".LIME_MAX_OPK_PER_DEVICE);
				} else { // get the count of keys already published
					if (($stmt = $db->prepare("SELECT COUNT(o.OPk_id) as OPkCount FROM Users as u INNER JOIN OPk as o ON u.Uid=o.Uid WHERE UserId = ?")) === FALSE) {
						lime_log(LogLevel::ERROR, "Database appears to be not what we expect ".$db->error);
						returnError($curveId, ErrorCodes::db_error, "Server database not ready");
					}
					$stmt->bind_param('s', $userId);
					if (!$stmt->execute()) {
						returnError($curveId, ErrorCodes::db_error, " Database error in postOPks by ".$userId." : ".$db->error);
					}
					$row = $stmt->get_result()->fetch_assoc();

					if ($row['OPkCount']+$OPk_number > LIME_MAX_OPK_PER_DEVICE) {
						returnError($curveId, ErrorCodes::resource_limit_reached, $userId." is trying to insert ".$OPk_number." OPks but server has a limit of ".LIME_MAX_OPK_PER_DEVICE." and already holds ".$row['OPkCount']." OPks for this device");
					}
				}
			}

			// insert the OPks
			if (($stmt = $db->prepare("INSERT INTO OPk(Uid, OPk, OPk_id) VALUES(?,?,?)")) === FALSE) {
				lime_log(LogLevel::ERROR, "Database appears to be not what we expect ".$db->error);
				returnError($curveId, ErrorCodes::db_error, "Server database not ready");
			}
			$null = NULL;
			$stmt ->bind_param("ibi", $Uid, $null, $OPk_id);

			lime_db_begin_transaction($db);
			for ($i = 0; $i<$OPk_number; $i++) {
				$OPk = substr($request, $bufferIndex, keySizes[$curveId]['OPk']);
				$bufferIndex += keySizes[$curveId]['OPk'];
				$stmt->send_long_data(1,$OPk);
				$OPk_id = unpack('N', substr($request, $bufferIndex))[1]; // OPk id is a 32 bits unsigned integer in Big endian
				$bufferIndex += 4;

				if (!$stmt->execute()) {
					$stmt->close();
					$db->rollback();
					returnError($curveId, ErrorCodes::db_error, "Error while trying to insert OPk for user ".$userId.". Backend says :".$db->error);
				}
			}

			$stmt->close();
			$db->commit();

			returnOk($returnHeader);
			break;

		/* peerBundle :	bundle Count < 2 bytes unsigned Big Endian> |
		 *	(   deviceId Size < 2 bytes unsigned Big Endian > | deviceId
		 *	    Flag<1 byte: 0 if no OPK in bundle, 1 if OPk is present, 2 when no bundle was found for this device> |
		 *	    Ik <EDDSA Public Key Length> |
		 *	    SPk <ECDH Public Key Length> | SPK id <4 bytes>
		 *	    SPk_sig <Signature Length> |
		 *	    (OPk <ECDH Public Key Length> | OPk id <4 bytes>){0,1 in accordance to flag}
		 *	) { bundle Count}
		 */
		case MessageTypes::getPeerBundle:
			lime_log(LogLevel::MESSAGE, "Got a getPeerBundle Message from ".$userId);

			// first parse the message
			if ($requestSize < X3DH_headerSize + 2) { // we must have at least 2 bytes to parse peers counts
				returnError($curveId, ErrorCodes::bad_size, "post SPKs packet is expected to be at least ".(X3DH_headerSize+2)." bytes, but we got $requestSize bytes");
			}
			// get the peers number in the first message bytes(unsigned int 16 in big endian)
			$bufferIndex = X3DH_headerSize;
			$peersCount = unpack('n', substr($request, $bufferIndex))[1];
			if ($peersCount === 0) {
				returnError($curveId, ErrorCodes::bad_request, "Ask for peer Bundles but no device id given");
			}
			$bufferIndex+=2; // point to the beginning of first key

			// Shall we regulate the bundle requests
			$bundle_request_regulation = false;
			if (defined('LIME_MAX_BUNDLE_REQUEST_NB') && defined('LIME_MAX_BUNDLE_REQUEST_TIME')
				&& LIME_MAX_BUNDLE_REQUEST_NB>0 && LIME_MAX_BUNDLE_REQUEST_TIME>0
				&& $getPeerBundleOnly === false) { // getPeerBundleOnly is true when the request comes from an external server not a client: limitation does not apply to external server
				$bundle_request_regulation = true;
			}

			// build an array of arrays like [[deviceId], [deviceId], ...]
			$peersBundle = array();
			// build an array of arrays like [deviceId => <true/false>, deviceId=> <true/false, ...]. True if we serve it unregulated, false if we're over limit
			$peersBundleRegulation = array();
			for ($i=0; $i<$peersCount; $i++) {
				// check we have enought bytes to parse before calling unpack
				if ($requestSize - $bufferIndex<2) {
					returnError($curveId, ErrorCodes::bad_request, "Malformed getPeerBundle request: peers count doesn't match the device id list length");
				}
				$idLength = unpack('n', substr($request, $bufferIndex))[1];
				$bufferIndex+=2;
				if ($requestSize - $bufferIndex<$idLength) {
					returnError($curveId, ErrorCodes::bad_request, "Malformed getPeerBundle request: device id given size doesn't match the string length");
				}
				$peerUserId = substr($request, $bufferIndex, $idLength);
				$peersBundle[] = array($peerUserId);
				$peersBundleRegulation[$peerUserId] = true;
				$bufferIndex+=$idLength;
			}

			lime_log(LogLevel::DEBUG, "Found request from ".$userId ." for ".$peersCount." keys bundles");
			lime_log(LogLevel::DEBUG, print_r($peersBundle, true));

			if ($bundle_request_regulation === true) {
				// First get the counts of already requested bundles
				// Query gets: all requests made by current UserId towards all the id present in the bundle within the time windows
				if (($stmt = $db->prepare("SELECT target, COUNT(*) as nb FROM Requests WHERE source=? AND at > DATE_SUB(NOW(), INTERVAL ? SECOND) AND target IN (".str_repeat('?,', count($peersBundleRegulation) - 1) . '?'.") GROUP BY target")) === FALSE) {
					lime_log(LogLevel::ERROR, "Database appears to be not what we expect. Do you have a Requests table? ".$db->error);
					returnError($curveId, ErrorCodes::db_error, "Server database not ready. Backend says :".$db->error);
				}
				$time_zone = LIME_MAX_BUNDLE_REQUEST_TIME; // cannot pass a non variable to the bind_param function
				$stmt->bind_param("si".str_repeat('s',count($peersBundleRegulation)), $userId, $time_zone, ...array_keys($peersBundleRegulation));
				if (!$stmt->execute()) {
					$stmt->close();
					returnError($curveId, ErrorCodes::db_error, "Error while trying to get registered bundle request in Request table. Backend says :".$db->error);
				}
				$result = $stmt->get_result();

				while ($row = $result->fetch_assoc()) {
					lime_log(LogLevel::DEBUG, print_r($row, true));
					if ($row['nb'] >= LIME_MAX_BUNDLE_REQUEST_NB) {
						$peersBundleRegulation[$row['target']] = false;
					}
				}
				$stmt->close();
			}

			// Check if we shall manage foreign domains requests
			$foreignPeersBundle = array(); // This will be an array like [domainA => [[deviceIds], ...], domainB => [[deviceIds], ...]] storing the foreign bundles.
			$foreignDomainCredentialsMap = array();
			if ((defined('FOREIGN_DOMAINS') && is_array(FOREIGN_DOMAINS) && count(FOREIGN_DOMAINS)>0) ||
				function_exists('lime_catalog_outbound_credentials')) {
				$selfPeersBundle = array(); // store in this one the users from self domain
				// Loop on all requested deviceId and check their domains
				foreach ($peersBundle as $bundle) { // deviceId shall be a GRUU, format is "sip:<username>@<domain>;gr=<...>, extract the realm
					$deviceId = $bundle[0];
					$domain = substr($deviceId,strpos($deviceId, '@')+1); // remove everything before @
					$domain = substr($domain, 0, strpos($domain, ';')); // remove everything after ;

					$foreignCredentials = false;
					if (defined('FOREIGN_DOMAINS') && is_array(FOREIGN_DOMAINS) && array_key_exists($domain, FOREIGN_DOMAINS)) {
						$foreignCredentials = FOREIGN_DOMAINS[$domain];
					} elseif (function_exists('lime_catalog_outbound_credentials')) {
						$foreignCredentials = lime_catalog_outbound_credentials($domain);
					}
					if ($foreignCredentials === false) {
						// this domain is not managed as foreign, could be:
						// - a domain managed locally
						// - an unknown domain
						// in both case set this device into the selfPeersBundle, if it is not managed it will appear in the answer without key bundle
						$selfPeersBundle[] = $bundle;
					} else {
						$foreignDomainCredentialsMap[$domain] = $foreignCredentials;
						if ($peersBundleRegulation[$deviceId] === true) { // this device passed the regulation
							// when it is the first device of this domain, add an array to hold them all
							if (!array_key_exists($domain, $foreignPeersBundle)) {
								$foreignPeersBundle[$domain] = array();
							}
							$foreignPeersBundle[$domain][] = $bundle;
						} else { // too much request on this device, just don't ask for it
							// put it back in the self managed, it won't be found in local and is thus not served
							$selfPeersBundle[] = $bundle;
						}
					}
				}

				// if we collected some devices id from friends domains, request them
				foreach($foreignPeersBundle as $foreignDomain => &$deviceList) {
					$bundleRequestMessage = lime_create_keyBundleRequest($curveId, $deviceList);
					if (defined('FOREIGN_DOMAINS_CAFILE')) {
						$cafile = FOREIGN_DOMAINS_CAFILE;
					} else {
						$cafile = '';
					}
					$foreignDomainCredentials = $foreignDomainCredentialsMap[$foreignDomain];
					if (!empty($foreignDomainCredentials[5])) {
						$cafile = $foreignDomainCredentials[5];
					}
					$foreignDomainCertFile = null;
					$foreignDomainA1 = null;
					$foreignUsername = AUTH_REALM; // Default is to use local auth realm as username to access the foreign domain
					if (!empty($foreignDomainCredentials[1])) {
						$foreignDomainCertFile = $foreignDomainCredentials[1];
					}
					if (!empty($foreignDomainCredentials[2])) {
						$foreignDomainA1 = $foreignDomainCredentials[2];
					}
					if (!empty($foreignDomainCredentials[3])) {
						$foreignUsername = $foreignDomainCredentials[3];
					}

					$foreignDomainConnectIp = $foreignDomainCredentials[4] ?? null;
					$ret = httpsPost($foreignDomainCredentials[0], $bundleRequestMessage, $foreignDomainCertFile, $cafile, $foreignUsername, $foreignDomain, $foreignDomainA1, $foreignDomainConnectIp);

					// parse the answer
					if ($ret === FALSE) { // fail to connect to foreign domain : just keep the device id so they'll be returned without key in the answer
						lime_log(LogLevel::ERROR, "Failed to connect to foreign domain : ".$foreignDomain);
					} else {
						$deviceList = lime_parse_foreignKeyBundle($curveId, $foreignDomain, $deviceList, $ret);
					}
				}
				unset($deviceList);

				$peersBundle = $selfPeersBundle;
			}

			if (count($foreignPeersBundle)>0) {
				lime_log(LogLevel::DEBUG, $userId." looks on local server for the following bundles (".count($peersBundle)." devices)");
				lime_log(LogLevel::DEBUG, print_r($peersBundle, true));
				lime_log(LogLevel::DEBUG, $userId." requests foreign domains bundles:");
				lime_log(LogLevel::DEBUG, print_r($foreignPeersBundle, true));
			}

			$keyBundleErrors = ''; // an empty string to store error message if any
			// collect all Ids in an array
			if (($bundle_request_regulation === false) || (defined('LIME_MAX_BUNDLE_REQUEST_ALWAYS_SERVE') && (LIME_MAX_BUNDLE_REQUEST_ALWAYS_SERVE === true))) {
				// We'll serve all the requests
				$targetIds = array_map(function($bundle) {
					return $bundle[0];
				}, $peersBundle);
			} else { // we may filter some request
				$targetIds = array();
				foreach ($peersBundle as &$bundle) {
					$targetId = $bundle[0];
					if ($peersBundleRegulation[$targetId] === false) {
						lime_log(LogLevel::DEBUG, "User ".$targetId." not served as it reached the key bundle request");
					} else {
						array_push($targetIds, $targetId);
					}
				}
				unset($bundle);
			}

			if (!empty($targetIds)) {
				// Non locking transaction on User table
				$query = "SELECT u.userId, u.Uid, u.Ik, u.SPk, u.SPk_id, u.SPk_sig FROM Users as u WHERE u.UserId IN (".implode(',', array_fill(0, count($targetIds), '?')).")";
				if (($user_stmt = $db->prepare($query)) === FALSE) {
					lime_log(LogLevel::ERROR, "Fail to prepare query".$query."Database appears to be not what we expect ".$db->error);
					returnError($curveId, ErrorCodes::db_error, "Server database not ready");
				}

				// binding params on the user stmt
				$user_stmt->bind_param(str_repeat('s', count($targetIds)), ...$targetIds);

				// execute and fetch results
				$user_stmt->execute();
				$result = $user_stmt->get_result();
				$fetchedUsers = array();
				while ($user_row = $result->fetch_assoc()) {
					$fetchedUsers[$user_row['userId']] = $user_row;
				}
				$user_stmt->close();
				unset($result);

				// uid => userId array for the one requesting an OPk
				$OPktargetIds = array();
				// match results
				foreach ($peersBundle as &$bundle) {
					$targetId = $bundle[0];
					if (array_key_exists($targetId, $fetchedUsers)) {
						lime_log(LogLevel::DEBUG, "Found user ".$targetId);
						if (empty($fetchedUsers[$targetId]['SPk'])) {
							lime_log(LogLevel::DEBUG, "User ".$targetId." found without SPk -> no bundle returned");
						} else {
							array_push($bundle, $fetchedUsers[$targetId]['Ik'], $fetchedUsers[$targetId]['SPk'], $fetchedUsers[$targetId]['SPk_id'], $fetchedUsers[$targetId]['SPk_sig']);
							if ($peersBundleRegulation[$targetId] === true) {
								$OPktargetIds[$fetchedUsers[$targetId]['Uid']] = $targetId;
							}
						}
					} else { // user not found
						lime_log(LogLevel::DEBUG, "User ".$targetId." not found");
					}
				}
				unset($bundle);
				unset($targetId);

				// Do we have OPks to fetch?
				if (!empty($OPktargetIds)) {
					//locking transaction on OPk table as we must ensure an OPk cannot be served twice
					$opkQuery = "SELECT o.OPk, o.OPk_id, o.id, o.Uid FROM OPk as o JOIN (".
							"SELECT MIN(id) as min_id FROM OPk WHERE Uid IN (".implode(',', array_fill(0, count($OPktargetIds), '?')).
						") GROUP BY Uid) AS sub on o.id=sub.min_id FOR UPDATE;";
					if (($opk_stmt = $db->prepare($opkQuery)) === FALSE) {
						lime_log(LogLevel::ERROR, "Database appears to be not what we expect ".$db->error);
						returnError($curveId, ErrorCodes::db_error, "Server database not ready");
					}

					// binding params on the opk stmt
					$opk_stmt->bind_param(str_repeat('s', count($OPktargetIds)), ...array_keys($OPktargetIds));

					lime_db_begin_transaction($db);
					// execute and fetch results
					$opk_stmt->execute();
					$result = $opk_stmt->get_result();
					$fetchedOPks = array();
					$fetchedOPkIds = array();
					while ($opk_row = $result->fetch_assoc()) {
						$fetchedOPks[$OPktargetIds[$opk_row['Uid']]] = $opk_row; // store the result indexed by userId
						array_push($fetchedOPkIds, $opk_row['id']); // store fetched OPk ids so we can delete them
					}
					$opk_stmt->close();
					unset($result);

					// delete the OPk we just fetched
					if (!empty($fetchedOPkIds)) {
						$deleteOPkQuery = "DELETE FROM OPk WHERE id IN (".implode(',', array_fill(0, count($fetchedOPkIds), '?')).")";
						if (($del_stmt = $db->prepare($deleteOPkQuery)) === FALSE) {
							$db->rollback();
							lime_log(LogLevel::ERROR, "Database appears to be not what we expect ".$db->error);
							returnError($curveId, ErrorCodes::db_error, "Server database not ready");
						}
						$del_stmt->bind_param(str_repeat('s', count($fetchedOPkIds)), ...$fetchedOPkIds);
						if (!$del_stmt->execute()) {
							$db->rollback();
							lime_log(LogLevel::ERROR, "Database appears to be not what we expect ".$db->error);
							returnError($curveId, ErrorCodes::db_error, "Server database not ready");
						}
						$del_stmt->close();
					}
					$db->commit();


					// Match the fetched OPks with the requested bundles
					foreach ($peersBundle as &$bundle) {
						$targetId = $bundle[0];
						if (array_key_exists($targetId, $fetchedOPks)) {
							array_push($bundle, $fetchedOPks[$targetId]['OPk'], $fetchedOPks[$targetId]['OPk_id']);
						}
					}
					unset($bundle);
					unset($targetId);
				}
			}

			// if we had some foreign domain peer bundle, just insert them back into the peersBundle
			if (count($foreignPeersBundle)>0) {
				foreach($foreignPeersBundle as $domain => $deviceList) {
					$peersBundle = array_merge($peersBundle, $deviceList);
				}
			}

			if ($bundle_request_regulation === true) {
				// Insert in the request table all the successful requests
				if (($stmt = $db->prepare("INSERT INTO Requests(source, target) VALUES(?,?)")) === FALSE) {
					lime_log(LogLevel::ERROR, "Database appears to be not what we expect ".$db->error);
					returnError($curveId, ErrorCodes::db_error, "Server database not ready");
				}
				foreach ($peersBundle as $bundle) {
					if (count($bundle)>1) { // we found a key bundle for this device
						$stmt->bind_param("ss", $userId, $bundle[0]);
						if (!$stmt->execute()) {
							$stmt->close();
							$db->rollback();
							returnError($curveId, ErrorCodes::db_error, "Error while trying to register bundle request in Request table. Backend says :".$db->error);
						}
					}
				}
				$stmt->close();
			}

			// No errors: commit transition, release lock and build the message out of the key bundles extracted
			if($keyBundleErrors === '') {
				$peersBundleMessage = pack("C3n",X3DH_protocolVersion, MessageTypes::peerBundle, $curveId, $peersCount); // build the response header : we must answer to all bundle request even without key
				foreach ($peersBundle as $bundle) {
					// elements in bundle array are : deviceId, [Ik, SPk, SPk_id, SPk_sig, [OPk, OPk_id]]
					$peersBundleMessage .= pack("n", strlen($bundle[0])); // size of peer Device Id, 2 bytes in big endian
					$peersBundleMessage .= $bundle[0]; // peer Device Id
					if (count($bundle)==1) { // we have no keys for this device
						$peersBundleMessage .= pack("C", KeyBundleFlag::noBundle); // 1 byte : the key bundle flag
					} else {
						$flagOPk = (count($bundle)>5)?(KeyBundleFlag::OPk):(KeyBundleFlag::noOPk); // does the bundle hold an OPk?
						$peersBundleMessage .= pack("C", $flagOPk); // 1 byte : the key bundle flag
						$peersBundleMessage .= $bundle[1]; // Ik
						$peersBundleMessage .= $bundle[2]; // SPk
						$peersBundleMessage .= pack("N", $bundle[3]); // SPk Id : 4 bytes in big endian
						$peersBundleMessage .= $bundle[4]; // SPk Signature
						if ($flagOPk == KeyBundleFlag::OPk) {
							$peersBundleMessage .= $bundle[5]; // OPk
							$peersBundleMessage .= pack("N", $bundle[6]); // OPk Id : 4 bytes in big endian
						}
					}
				}
			} else { // something went wrong
				returnError($curveId, ErrorCodes::db_error, "Error while trying to get peers bundles :".$keyBundleErrors);
			}

			returnOk($peersBundleMessage);
			break;

		/* selfOPks :	OPKs Id Count < 2 bytes unsigned Big Endian> |
		 *	    (OPk id <4 bytes>){ OPks Id Count}
		 */
		case MessageTypes::getSelfOPks:
			lime_log(LogLevel::MESSAGE, "Process a getSelfOPks Message from ".$userId);
			// check we have a matching user in DB
			if (($stmt = $db->prepare("SELECT Uid FROM Users WHERE UserId = ? LIMIT 1")) === FALSE) {
				lime_log(LogLevel::ERROR, "Database appears to be not what we expect ".$db->error);
				returnError($curveId, ErrorCodes::db_error, "Server database not ready");
			}
			$stmt->bind_param('s', $userId);
			$stmt->execute();
			$result = $stmt->get_result();
			if ($result->num_rows === 0) {
				$stmt->close();
				returnError($curveId, ErrorCodes::user_not_found, "Get Self OPk but ".$userId." not found in db"); // that will exit the script execution
			}

			// Process the request
			if (($stmt = $db->prepare("SELECT o.OPk_id  as OPk_id FROM Users as u INNER JOIN OPk as o ON u.Uid=o.Uid WHERE UserId = ?")) === FALSE) {
				lime_log(LogLevel::ERROR, "Database appears to be not what we expect ".$db->error);
				returnError($curveId, ErrorCodes::db_error, "Server database not ready");
			}
			$stmt->bind_param('s', $userId);
			if (!$stmt->execute()) {
				$stmt->close();
				returnError($curveId, ErrorCodes::db_error, " Database error in getSelfOPks by ".$userId." : ".$db->error);
			}
			$result = $stmt->get_result();
			$stmt->close();

			// build the response header, include OPks number (unsigned int on 2 bytes in big endian)
			$selfOPksMessage = pack("C3n",X3DH_protocolVersion, MessageTypes::selfOPks, $curveId, $result->num_rows);

			while ($row = $result->fetch_assoc()) {
				$selfOPksMessage .= pack("N", $row['OPk_id']); // OPk Id : 4 bytes in big endian
			}

			returnOk($selfOPksMessage);
			break;

		default:
			returnError($curveId, ErrorCodes::bad_message_type, "Unknown message type ".$lime_header['messageType']);
			break;
	}

	$db->close();
}

// be sure we do not display any error or it may mess the returned message
ini_set('display_errors', 'Off');

// enable mysqli error reporting
mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);

// Turn all errors into exceptions
set_error_handler(function ($level, $message, $file = '', $line = 0) {
	throw new ErrorException($message, 0, $level, $file, $line);
});

// Catch uncaught exceptions
set_exception_handler(function ($e) {
	lime_log(LogLevel::ERROR, $e);
	http_response_code(500); // internal error
	exit();
});
?>
