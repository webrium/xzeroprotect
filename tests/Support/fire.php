<?php

declare(strict_types=1);

/**
 * Plays ONE request through the firewall in its own process.
 *
 * The firewall ends a blocked request with exit, which cannot be caught
 * in-process, so scenario tests drive it the way a web server does: one
 * process per request, sharing nothing but the storage directory.
 *
 * Usage: php fire.php <storage> <ip> <uri> [<config-json> [<post-json>]]
 * Prints "PASS" when the request was let through; a blocked request prints
 * the block response instead, so the absence of "PASS" means blocked.
 */

require dirname(__DIR__, 2) . '/vendor/autoload.php';

use Webrium\XZeroProtect\XZeroProtect;

[, $storage, $ip, $uri] = $argv;
$config = isset($argv[4]) ? (array) json_decode($argv[4], true) : [];
$post   = isset($argv[5]) ? (array) json_decode($argv[5], true) : [];

$_SERVER = [
    'REMOTE_ADDR'     => $ip,
    'REQUEST_URI'     => $uri,
    'REQUEST_METHOD'  => $post === [] ? 'GET' : 'POST',
    'HTTP_USER_AGENT' => 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 '
        . '(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
];
$_COOKIE = [];
$_POST   = $post;
parse_str((string) parse_url($uri, PHP_URL_QUERY), $_GET);

XZeroProtect::init(['storage_path' => $storage] + $config)->run();

echo 'PASS';
