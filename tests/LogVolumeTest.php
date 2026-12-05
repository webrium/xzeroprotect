<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;
use Webrium\XZeroProtect\Logger;
use Webrium\XZeroProtect\Request;
use Webrium\XZeroProtect\Storage;
use Webrium\XZeroProtect\XZeroProtect;

/**
 * A log that keeps up with every request of an attack is itself the attack's
 * second payload: these firewalls run on small hosts, where the disk fills
 * long before anyone reads the log. Volume is bounded three ways — per
 * address, per minute overall, and by how many rotated files are kept — and
 * the per-address counter files that nothing used to remove are swept.
 *
 * In every case the surplus or the oldest is given up, never the server's room
 * to run. Blocking is not touched: only what is written down.
 *
 * Addresses come from the documentation ranges only.
 */
class LogVolumeTest extends TestCase
{
    private string  $dir;
    private Storage $storage;
    private array   $server;

    protected function setUp(): void
    {
        $this->server  = $_SERVER;
        $this->dir     = sys_get_temp_dir() . '/xzp_logvol_' . uniqid();
        mkdir($this->dir, 0755, true);
        $this->storage = new Storage($this->dir);
    }

    protected function tearDown(): void
    {
        $_SERVER = $this->server;
        $this->removeDir($this->dir);
    }

    private function removeDir(string $dir): void
    {
        if (!is_dir($dir)) {
            return;
        }

        foreach (scandir($dir) ?: [] as $entry) {
            if ($entry === '.' || $entry === '..') {
                continue;
            }

            $path = $dir . '/' . $entry;
            is_dir($path) ? $this->removeDir($path) : @unlink($path);
        }

        @rmdir($dir);
    }

    private function request(string $ip, string $uri = '/'): Request
    {
        $_SERVER['REMOTE_ADDR']     = $ip;
        $_SERVER['REQUEST_URI']     = $uri;
        $_SERVER['REQUEST_METHOD']  = 'GET';
        $_SERVER['HTTP_USER_AGENT'] = 'Mozilla/5.0 Chrome/131.0';

        return new Request();
    }

    private function lines(): array
    {
        $file = $this->dir . '/logs/attacks.log';

        return is_file($file) ? array_values(array_filter(explode("\n", (string) file_get_contents($file)))) : [];
    }

    private function backups(): array
    {
        return glob($this->dir . '/logs/*.bak') ?: [];
    }

    // =========================================================================
    // One address cannot fill the log
    // =========================================================================

    public function test_one_address_writes_a_handful_of_lines_not_one_per_request(): void
    {
        $logger = new Logger($this->storage);
        $request = $this->request('203.0.113.7');

        for ($i = 0; $i < 500; $i++) {
            $logger->log('rate_limit', $request, 'Rate limit exceeded');
        }

        $this->assertCount(10, $this->lines(), 'the default is 10 lines per address and type per minute');
    }

    public function test_another_address_or_type_is_not_held_back_by_a_noisy_one(): void
    {
        $logger = new Logger($this->storage);
        $noisy  = $this->request('203.0.113.7');

        for ($i = 0; $i < 100; $i++) {
            $logger->log('rate_limit', $noisy, 'x');
        }

        $before = count($this->lines());
        $logger->log('rate_limit', $this->request('198.51.100.9'), 'x');
        $logger->log('blocked_path', $noisy, 'x');

        $this->assertSame($before + 2, count($this->lines()));
    }

    public function test_the_next_line_after_a_window_says_what_was_left_out(): void
    {
        $this->assertSame(0, $this->storage->throttleLog('k', 3, 60, 1000));
        $this->assertSame(0, $this->storage->throttleLog('k', 3, 60, 1000));
        $this->assertSame(0, $this->storage->throttleLog('k', 3, 60, 1000));

        $this->assertNull($this->storage->throttleLog('k', 3, 60, 1001), 'fourth in the window is left out');
        $this->assertNull($this->storage->throttleLog('k', 3, 60, 1002), 'and so is the fifth');
        $this->assertSame(2, $this->storage->throttleLog('k', 3, 60, 1061), 'the next window reports both');
        $this->assertSame(0, $this->storage->throttleLog('k', 3, 60, 1062), 'and only once');
    }

    public function test_the_log_line_carries_the_count(): void
    {
        $logger  = new Logger($this->storage, perIpLimit: 2, perIpWindow: 60);
        $request = $this->request('203.0.113.7');

        for ($i = 0; $i < 6; $i++) {
            $logger->log('rate_limit', $request, 'Rate limit exceeded');
        }

        // Move the window on, as a minute would.
        foreach (glob($this->dir . '/logs/.throttle/*.json') as $file) {
            $data = json_decode((string) file_get_contents($file), true);
            foreach ($data as $k => $entry) {
                $data[$k][0] -= 120;
            }
            file_put_contents($file, json_encode($data));
        }

        $logger->log('rate_limit', $request, 'Rate limit exceeded');

        $lines = $this->lines();

        $this->assertStringContainsString('[+4 similar lines left out]', end($lines));
    }

    public function test_a_limit_of_zero_turns_it_off(): void
    {
        $logger  = new Logger($this->storage, perIpLimit: 0, maxPerMinute: 0);
        $request = $this->request('203.0.113.7');

        for ($i = 0; $i < 200; $i++) {
            $logger->log('rate_limit', $request, 'x');
        }

        $this->assertCount(200, $this->lines());
    }

    public function test_counters_use_a_fixed_number_of_files_however_many_addresses_call(): void
    {
        $logger = new Logger($this->storage, maxPerMinute: 0);

        for ($i = 0; $i < 1500; $i++) {
            $logger->log('rate_limit', $this->request('10.' . intdiv($i, 250) . '.' . ($i % 250) . '.1'), 'x');
        }

        $this->assertLessThanOrEqual(64, count(glob($this->dir . '/logs/.throttle/*.json')));
    }

    // =========================================================================
    // All addresses together
    // =========================================================================

    public function test_a_thousand_addresses_cannot_write_more_than_the_budget(): void
    {
        $logger = new Logger($this->storage, perIpLimit: 0, maxPerMinute: 50);

        for ($i = 0; $i < 1000; $i++) {
            $logger->log('rate_limit', $this->request('10.0.' . intdiv($i, 250) . '.' . ($i % 250)), 'x');
        }

        $this->assertCount(50, $this->lines());
    }

    public function test_the_budget_reports_what_it_dropped_once_the_minute_is_over(): void
    {
        $this->assertSame(0, $this->storage->budgetLog(2, 6000));
        $this->assertSame(0, $this->storage->budgetLog(2, 6001));
        $this->assertNull($this->storage->budgetLog(2, 6002));
        $this->assertNull($this->storage->budgetLog(2, 6003));
        $this->assertSame(2, $this->storage->budgetLog(2, 6060), 'the next minute reports both');
        $this->assertSame(0, $this->storage->budgetLog(2, 6061));
    }

    public function test_lines_a_noisy_address_may_not_write_do_not_use_up_the_budget(): void
    {
        $logger = new Logger($this->storage, perIpLimit: 2, maxPerMinute: 5);
        $noisy  = $this->request('203.0.113.7');

        for ($i = 0; $i < 100; $i++) {
            $logger->log('rate_limit', $noisy, 'x');
        }

        foreach (['198.51.100.1', '198.51.100.2', '198.51.100.3'] as $ip) {
            $logger->log('rate_limit', $this->request($ip), 'x');
        }

        $this->assertCount(5, $this->lines(), '2 from the noisy address + 3 from the others, all within 5');
    }

    // =========================================================================
    // Rotated files
    // =========================================================================

    /** Fills the active log past 1 MB, stamps it, then appends so it rotates. */
    private function rotate(int $stamp, int $maxFiles): void
    {
        $log = $this->dir . '/logs/attacks.log';
        file_put_contents($log, str_repeat('x', 1048577));
        touch($log, $stamp);

        $this->storage->appendLog(['ip' => '203.0.113.7', 'type' => 't'], 1, $maxFiles);
    }

    public function test_only_the_newest_rotated_files_are_kept(): void
    {
        $base = time() - 10000;

        for ($i = 1; $i <= 8; $i++) {
            $this->rotate($base + $i * 100, 3);
        }

        $kept = array_map('filemtime', $this->backups());
        sort($kept);

        $this->assertSame([$base + 600, $base + 700, $base + 800], $kept, 'the three newest survive');
    }

    public function test_a_limit_of_zero_keeps_every_rotated_file(): void
    {
        for ($i = 1; $i <= 5; $i++) {
            $this->rotate(time() - 1000 + $i, 0);
        }

        $this->assertCount(5, $this->backups());
    }

    public function test_two_rotations_in_the_same_second_do_not_overwrite_each_other(): void
    {
        $this->rotate(time() - 100, 0);
        $this->rotate(time() - 90, 0);
        $this->rotate(time() - 80, 0);

        $this->assertCount(3, $this->backups(), 'a lost backup is a lost log file');
    }

    public function test_worst_case_size_on_disk_is_bounded_by_the_defaults(): void
    {
        $config = require dirname(__DIR__) . '/config/config.php';
        $log    = $config['log'];

        $this->assertSame(60, ($log['max_files'] + 1) * $log['max_file_size'], 'MB, whatever the attack');
    }

    // =========================================================================
    // Counter housekeeping
    // =========================================================================

    private function counter(string $sub, string $name, int $age): string
    {
        $file = $this->dir . '/' . $sub . '/' . $name . '.json';
        file_put_contents($file, '[]');
        touch($file, time() - $age);

        return $file;
    }

    public function test_expired_counters_are_removed_and_live_ones_stay(): void
    {
        $oldRate  = $this->counter('rate', '203.0.113.1', 600);
        $newRate  = $this->counter('rate', '203.0.113.2', 5);
        $oldViol  = $this->counter('violations', '203.0.113.3', 7200);
        $newViol  = $this->counter('violations', '203.0.113.4', 600);

        $this->assertTrue($this->storage->cleanupCounters(60, 3600));

        $this->assertFileDoesNotExist($oldRate);
        $this->assertFileExists($newRate);
        $this->assertFileDoesNotExist($oldViol);
        $this->assertFileExists($newViol);
    }

    public function test_removing_an_expired_counter_changes_nothing_a_request_can_see(): void
    {
        // Every timestamp in it is outside the window, so it counts as empty
        // whether the file is there or not.
        for ($i = 0; $i < 5; $i++) {
            $this->storage->trackRequest('203.0.113.5', 60);
        }
        touch($this->dir . '/rate/203.0.113.5.json', time() - 600);

        $this->storage->cleanupCounters(60, 3600);

        $this->assertSame(1, $this->storage->trackRequest('203.0.113.5', 60));
    }

    public function test_a_sweep_stops_at_its_limit_and_says_it_is_unfinished(): void
    {
        for ($i = 1; $i <= 10; $i++) {
            $this->counter('rate', '203.0.113.' . $i, 600);
        }

        $this->assertFalse($this->storage->cleanupCounters(60, 3600, 4));
        $this->assertCount(6, glob($this->dir . '/rate/*.json'));

        $this->assertFalse($this->storage->cleanupCounters(60, 3600, 4));
        $this->assertTrue($this->storage->cleanupCounters(60, 3600, 4));
        $this->assertCount(0, glob($this->dir . '/rate/*.json'));
    }

    public function test_other_files_are_left_alone(): void
    {
        $other = $this->dir . '/rate/notes.txt';
        file_put_contents($other, 'keep');
        touch($other, time() - 99999);

        $this->storage->cleanupCounters(60, 3600);

        $this->assertFileExists($other);
    }

    public function test_a_sweep_is_due_once_per_interval(): void
    {
        $this->assertTrue($this->storage->dueForHousekeeping(3600));
        $this->assertFalse($this->storage->dueForHousekeeping(3600));

        $this->storage->housekeepingUnfinished();

        $this->assertTrue($this->storage->dueForHousekeeping(3600), 'an unfinished sweep resumes on the next request');
    }

    public function test_the_firewall_sweeps_on_real_traffic(): void
    {
        $stale = $this->counter('rate', '203.0.113.99', 7200);
        $this->request('203.0.113.5');

        XZeroProtect::init(['storage_path' => $this->dir])->run();

        $this->assertFileDoesNotExist($stale);
        $this->assertFileExists($this->dir . '/rate/203.0.113.5.json', 'the live visitor keeps theirs');
    }

    public function test_the_firewall_sweeps_once_per_interval_not_per_request(): void
    {
        $this->request('203.0.113.5');
        XZeroProtect::init(['storage_path' => $this->dir])->run();

        $stale = $this->counter('rate', '203.0.113.99', 7200);
        XZeroProtect::init(['storage_path' => $this->dir])->run();

        $this->assertFileExists($stale, 'the hour has not passed');
    }

    public function test_housekeeping_can_be_turned_off(): void
    {
        $stale = $this->counter('rate', '203.0.113.99', 7200);
        $this->request('203.0.113.5');

        XZeroProtect::init(['storage_path' => $this->dir, 'housekeeping' => ['enabled' => false]])->run();

        $this->assertFileExists($stale);
    }

    // =========================================================================
    // Defaults
    // =========================================================================

    public function test_the_defaults_are_conservative_enough_for_a_small_host(): void
    {
        $config = require dirname(__DIR__) . '/config/config.php';

        $this->assertSame(10, $config['log']['per_ip_limit']);
        $this->assertSame(60, $config['log']['per_ip_window']);
        $this->assertSame(600, $config['log']['max_per_minute']);
        $this->assertSame(5, $config['log']['max_files']);
        $this->assertTrue($config['housekeeping']['enabled']);
        $this->assertSame(3600, $config['housekeeping']['interval']);
    }
}
