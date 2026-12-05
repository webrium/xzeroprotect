<?php

declare(strict_types=1);

namespace Webrium\XZeroProtect\Tests\Support;

use Webrium\XZeroProtect\IPManager;
use Webrium\XZeroProtect\Storage;

/**
 * Plays whole request sequences through a real firewall, one process per
 * request (see fire.php), and reads back what it decided.
 *
 * Addresses used by the scenarios come from the documentation ranges
 * (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) — never a real client.
 */
trait ScenarioHarness
{
    private string $scenarioDir;

    protected function setUpScenario(): void
    {
        $this->scenarioDir = sys_get_temp_dir() . '/xzp_scenario_' . uniqid();
        mkdir($this->scenarioDir, 0755, true);
    }

    protected function tearDownScenario(): void
    {
        $this->removeScenarioDir($this->scenarioDir);
    }

    /**
     * @param array<string,mixed> $config
     * @return bool true when the firewall blocked the request
     */
    protected function blocked(string $ip, string $uri, array $config = []): bool
    {
        $cmd = [PHP_BINARY, __DIR__ . '/fire.php', $this->scenarioDir, $ip, $uri, json_encode($config)];
        $out = shell_exec(implode(' ', array_map('escapeshellarg', $cmd)));

        return $out === null || !str_contains($out, 'PASS');
    }

    protected function isBanned(string $ip): bool
    {
        return (new IPManager(new Storage($this->scenarioDir)))->isBanned($ip);
    }

    protected function violations(string $ip): int
    {
        return (new Storage($this->scenarioDir))->getViolationCount($ip);
    }

    /**
     * Sends $uris in order and returns how many requests it took for the
     * address to become banned, or null if it never was.
     *
     * @param array<int,string>   $uris
     * @param array<string,mixed> $config
     */
    protected function requestsUntilBanned(string $ip, array $uris, array $config = []): ?int
    {
        foreach ($uris as $i => $uri) {
            $this->blocked($ip, $uri, $config);

            if ($this->isBanned($ip)) {
                return $i + 1;
            }
        }

        return null;
    }

    private function removeScenarioDir(string $dir): void
    {
        if (!is_dir($dir)) {
            return;
        }

        foreach (scandir($dir) ?: [] as $entry) {
            if ($entry === '.' || $entry === '..') {
                continue;
            }

            $path = $dir . '/' . $entry;
            is_dir($path) ? $this->removeScenarioDir($path) : @unlink($path);
        }

        @rmdir($dir);
    }
}
