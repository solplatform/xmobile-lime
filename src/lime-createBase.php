<?php
/*
    lime-createBase.php
    @copyright 	Copyright (C) 2018-2026  Belledonne Communications SARL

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

// This one must be included first as it defines classes
// used in the configuration file
include "lime.php";

// Get the option passed by command line, this is mostly to ensure this script can be run only from CLI
$longopts = array (
	"curve:",
	"config_path:",
);
$options = getopt("",$longopts);

// Get configuration file path, default is /etc/lime-server/lime-server.conf
$config_file= "/etc/lime-server/lime-server.conf";
if (isset($options["config_path"])) {
        $config_file=$options["config_path"];
}

print("Configuration file path: ".$config_file."\n");
include $config_file;

// Convert the command line curve argument
if(!isset($options["curve"])) {
	exit("Bad input parameter: mandatory --curve expects C25519, C448, C25519K512, C25519MLK512 or C448MLK1024\n");
} else if ($options["curve"] == "C25519") {
	$commandCurveId = CurveId::CURVE25519;
} else if ($options["curve"] == "C448") {
	$commandCurveId = CurveId::CURVE448;
} else if ($options["curve"] == "C25519K512") {
	$commandCurveId = CurveId::CURVE25519K512;
} else if ($options["curve"] == "C25519MLK512") {
	$commandCurveId = CurveId::CURVE25519MLK512;
} else if ($options["curve"] == "C448MLK1024") {
	$commandCurveId = CurveId::CURVE448MLK1024;
} else {
	exit("Bad input parameter: unknown curve ".$options["curve"]."\n");
}

// Check server setting:
if (defined('curveId')) {
	if (defined('curveIds')) {
		exit("Lime server is not correctly configured: curveId and curveIds both defined\n");
	}
	if (!lime_checkCurveId(curveId)) {
		exit("Lime server is not correctly configured: unknown curve Id ".curveId."\n");
	}

	// Check anyway that the option and config file match
	if ($commandCurveId != curveId) {
		exit("Command line and configuration file mismatch on curveId\n");
	}
	$lime_db_name = LIME_DB_NAME;
} else if (defined('curveIds')) {
	foreach (curveIds as $curve => $dbname) {
		if (!lime_checkCurveId($curve)) {
			exit("Lime server is not correctly configured: unknown curve Id ".$curve."\n");
		}
	}
	if (!array_key_exists($commandCurveId, curveIds)) {
		exit("Command line and configuration file mismatch on curveIds\n");
	}
	$lime_db_name = curveIds[$commandCurveId];
} else {
	exit("Lime server is not correctly configured: neither curveId nor curveIds defined\n");
}

try {
	$db = mysqli_connect(LIME_DB_HOST, LIME_DB_USER, LIME_DB_PASSWORD);
	if (!$db) {
		error_log ("Error: Unable to connect to MySQL.\nDebugging errno: " . mysqli_connect_errno() . "\nDebugging error: " . mysqli_connect_error() . "\n");
		exit("Bad Database access configuration\n");
	}

	// Start a transaction : before version 5.6.5, begin_transaction doesn't support READ_WRITE flag
	if ($db->server_version < 50605) {
		$db->begin_transaction();
	} else {
		$db->begin_transaction(MYSQLI_TRANS_START_READ_WRITE);
	}

	// create the base(we shall get an error if the base already existed)
	if (!$db->query("CREATE DATABASE IF NOT EXISTS ".$lime_db_name." CHARACTER SET utf8 COLLATE utf8_bin")) {
		exit("Cannot create the database ".$lime_db_name.": ".$db->error."\n");
	}

	// select DB
	$db->select_db($lime_db_name);
	
	/* Users table:
	 *  - id as primary key (internal use)
	 *  - a userId(shall be the GRUU) - this one is indexed as it is used in WHERE clause in many queries
	 *  - Ik (Identity key - EDDSA public key)
	 *  - SPk(the current signed pre-key - ECDH public key)
	 *  - SPk_sig(current SPk public key signed with Identity key)
	 *  - SPk_id (id for SPk provided and internally used by client) - 4 bytes unsigned integer
	 */

	/* One Time PreKey table:
	 *  - an id as primary key (internal use)
	 *  - the Uid of user owning that key
	 *  - the public key (ECDH public key)
	 *  - OPk_id (id for OPk provided and internally used by client) - 4 bytes unsigned integer
	 */

	/* Bundle Requests regulation table:
	 *  - source: the source UserId of the bundle request
	 *  - target: the target UserId of the bundle request
	 *  - at: timestamp set when the request is served
	 */

	/* Config table: holds version parameter:
	 *  - Name: the parameter name (version)
	 *  - Value: the parameter value (db version scheme)
	 */

	if (!$db->query("CREATE TABLE IF NOT EXISTS Users (
			Uid INTEGER NOT NULL AUTO_INCREMENT,
			UserId TEXT NOT NULL,
			Ik BLOB NOT NULL,
			SPk BLOB DEFAULT NULL,
			SPk_sig BLOB DEFAULT NULL,
			SPk_id INTEGER UNSIGNED DEFAULT NULL,
			PRIMARY KEY(Uid),
			INDEX(UserId(100)));")

	|| !$db->query("CREATE TABLE IF NOT EXISTS OPk (
			id INTEGER NOT NULL AUTO_INCREMENT,
			Uid INTEGER NOT NULL,
			OPk BLOB NOT NULL,
			OPk_id INTEGER UNSIGNED NOT NULL,
			PRIMARY KEY(id),
			FOREIGN KEY(Uid) REFERENCES Users(Uid) ON UPDATE CASCADE ON DELETE CASCADE);")

	|| !$db->query("CREATE TABLE IF NOT EXISTS Requests (
			source TEXT NOT NULL,
			target TEXT NOT NULL,
			at TIMESTAMP DEFAULT CURRENT_TIMESTAMP);")

	|| !$db->query("CREATE TABLE IF NOT EXISTS Config(
			Name VARCHAR(20),
			Value INTEGER NOT NULL);")

	) {
		$db->rollback();
		exit("Cannot create tables in database ".$lime_db_name.": ".$db->error."\n");
	};

	if (!$db->query("INSERT INTO Config(Name, Value) VALUES('version', 0x000001)")) { // version of DB scheme MMmmpp
		$db->rollback();
		exit("Cannot insert configuration in database ".$lime_db_name.": ".$db->error."\n");
	}

	// Cleaning the Requests table: Default is to delete any logged requested more than 2 weeks old and to it once a week
	if (!$db->query("CREATE EVENT clean_requests ON SCHEDULE EVERY 1 WEEK DO DELETE FROM Requests WHERE at < DATE_SUB(NOW(), INTERVAL 2 WEEK);")) {
		$db->rollback();
		exit("Cannot insert configuration in database ".$lime_db_name.": ".$db->error."\n");
	}

	$db->commit();
	$db->close();
	print("Database ".$lime_db_name." created successfully\n");
} catch (Exception $e){
	exit("Something went wrong during table creation: ".$e->getMessage()."\n");
}

?>