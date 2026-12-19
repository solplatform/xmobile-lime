<?php
/*
    lime-server.php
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

// avoid date() warnings
// time zone shall be set in php.ini or in lime-server.conf if needed
date_default_timezone_set(@date_default_timezone_get());

// This one must be included first as it defines classes
// used in the configuration file
include "authenticated_lime.php";

// get configuration file path, default is /etc/lime-server/lime-server.conf
$config_file= "/etc/lime-server/lime-server.conf";
if (isset($_SERVER["lime_config_path"])) {
        $config_file=$_SERVER["lime_config_path"];
}
include $config_file;

lime_log(LogLevel::DEBUG, "Configuration file path: ".$config_file);

lime_auth_and_process_request();

?>
