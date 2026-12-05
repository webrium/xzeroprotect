<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;
use Webrium\XZeroProtect\Storage;
use Webrium\XZeroProtect\Tests\Support\ScenarioHarness;

/**
 * Auto-ban counts DISTINCT suspicious paths, not repeats of one.
 *
 * Asking for ten different sensitive files is a sweep. Asking for the same
 * one ten times is a misconfigured client, a monitor or a stale bookmark —
 * and with every repeat counted, it banned the address for 24h and, on a
 * carrier NAT, everyone behind it. The repeat is still blocked every time;
 * it just stops adding up to a ban.
 *
 * Addresses come from the documentation ranges only.
 */
class UniqueProbeTest extends TestCase
{
    use ScenarioHarness;

    private string $dir;

    protected function setUp(): void
    {
        $this->setUpScenario();
        $this->dir = $this->scenarioDir;
    }

    protected function tearDown(): void
    {
        $this->tearDownScenario();
    }

    private function sweep(int $count, string $prefix = 'sweep'): array
    {
        return array_map(fn(int $i) => "/{$prefix}-{$i}.sql", range(1, $count));
    }

    // =========================================================================
    // Scenarios
    // =========================================================================

    public function test_a_real_sweep_of_distinct_files_is_banned_at_the_threshold(): void
    {
        $this->assertSame(
            10,
            $this->requestsUntilBanned('198.51.100.30', $this->sweep(30)),
            'ten distinct sensitive files reach the default threshold of 10'
        );
    }

    public function test_the_same_probe_repeated_never_adds_up_to_a_ban(): void
    {
        $ip = '203.0.113.30';

        for ($i = 0; $i < 25; $i++) {
            $this->assertTrue($this->blocked($ip, '/.env'), 'every repeat is still blocked');
        }

        $this->assertFalse($this->isBanned($ip));
        $this->assertSame(1, $this->violations($ip), 'but it is a single violation');
    }

    public function test_repeats_of_known_probes_do_not_help_a_near_threshold_client(): void
    {
        $ip = '203.0.113.31';

        foreach ($this->sweep(9) as $uri) {
            $this->blocked($ip, $uri);
        }
        for ($i = 0; $i < 30; $i++) {
            $this->blocked($ip, '/sweep-3.sql');
        }

        $this->assertFalse($this->isBanned($ip), '9 distinct files, however often repeated, stay under 10');

        $this->blocked($ip, '/sweep-10.sql');
        $this->assertTrue($this->isBanned($ip), 'the tenth distinct file tips it over');
    }

    public function test_case_and_query_variants_of_one_path_count_once(): void
    {
        $ip = '203.0.113.32';

        foreach (['/Backup.SQL', '/backup.sql?a=1', '/backup.sql?a=2', '/%62ackup.sql', '/backup.sql'] as $uri) {
            $this->assertTrue($this->blocked($ip, $uri));
        }

        $this->assertSame(1, $this->violations($ip), 'one file asked for five ways is one violation');
    }

    public function test_clients_are_counted_independently(): void
    {
        for ($i = 0; $i < 6; $i++) {
            $this->blocked('203.0.113.33', '/.env');
            $this->blocked('203.0.113.34', '/.env');
        }

        $this->assertSame(1, $this->violations('203.0.113.33'));
        $this->assertSame(1, $this->violations('203.0.113.34'));
    }

    public function test_a_payload_attack_is_still_counted_every_time(): void
    {
        // Only paths are de-duplicated. An injection attempt is hostile each
        // time it is sent, whatever it targets.
        $uris = array_fill(0, 15, '/search?q=1%20UNION%20SELECT%20password%20FROM%20users');

        $this->assertSame(10, $this->requestsUntilBanned('198.51.100.31', $uris));
    }

    public function test_a_distinct_sweep_is_still_banned_under_the_rate_limit(): void
    {
        $uris   = $this->sweep(40);
        $config = ['rate_limit' => ['enabled' => true, 'max_requests' => 5, 'per_seconds' => 60]];

        $this->assertSame(10, $this->requestsUntilBanned('198.51.100.32', $uris, $config));
    }

    // =========================================================================
    // Storage: keyed violations
    // =========================================================================

    private function storage(): Storage
    {
        return new Storage($this->dir);
    }

    public function test_a_repeated_key_is_not_counted_again(): void
    {
        $storage = $this->storage();

        $storage->incrementViolation('192.0.2.1', 3600, 0, '/a');
        $storage->incrementViolation('192.0.2.1', 3600, 0, '/a');

        $this->assertSame(2, $storage->incrementViolation('192.0.2.1', 3600, 0, '/b'));
        $this->assertSame(2, $storage->getViolationCount('192.0.2.1'));
    }

    public function test_no_key_still_counts_every_call(): void
    {
        $storage = $this->storage();

        $storage->incrementViolation('192.0.2.2');
        $storage->incrementViolation('192.0.2.2');

        $this->assertSame(3, $storage->incrementViolation('192.0.2.2'));
    }

    public function test_keyed_and_unkeyed_violations_add_up_together(): void
    {
        $storage = $this->storage();

        $storage->incrementViolation('192.0.2.3', 3600, 0, '/a');
        $storage->incrementViolation('192.0.2.3'); // e.g. a payload match

        $this->assertSame(2, $storage->getViolationCount('192.0.2.3'));
    }

    public function test_a_key_counts_again_once_its_violation_has_decayed(): void
    {
        $storage = $this->storage();
        $storage->incrementViolation('192.0.2.4', 3600, 0, '/a');

        $file = glob($this->dir . '/violations/*.json')[0];
        $data = json_decode((string) file_get_contents($file), true);
        $this->assertMatchesRegularExpression('/^\d+:[0-9a-f]{12}$/', $data[0]);

        [$timestamp, $digest] = explode(':', $data[0]);
        file_put_contents($file, json_encode([($timestamp - 7200) . ':' . $digest]));

        $this->assertSame(1, $storage->incrementViolation('192.0.2.4', 3600, 0, '/a'), 'aged out, so it counts afresh');
    }

    public function test_the_stored_key_is_a_short_digest_not_the_raw_path(): void
    {
        $storage = $this->storage();
        $storage->incrementViolation('192.0.2.5', 3600, 0, '/' . str_repeat('x', 5000) . '.sql');

        $file = glob($this->dir . '/violations/*.json')[0];

        $this->assertLessThan(64, strlen((string) file_get_contents($file)), 'a hostile URI cannot bloat the file');
    }

    public function test_a_file_written_before_keys_existed_still_reads(): void
    {
        $storage = $this->storage();
        $storage->incrementViolation('192.0.2.6'); // creates the file

        $file = glob($this->dir . '/violations/*.json')[0];
        file_put_contents($file, json_encode([time() - 10, time() - 5]));

        $this->assertSame(2, $storage->getViolationCount('192.0.2.6'));
        $this->assertSame(3, $storage->incrementViolation('192.0.2.6', 3600, 0, '/a'));
    }

    public function test_a_pre_decay_window_object_file_still_self_heals(): void
    {
        $storage = $this->storage();
        $storage->incrementViolation('192.0.2.7');

        $file = glob($this->dir . '/violations/*.json')[0];
        file_put_contents($file, json_encode(['count' => 4, 'first' => time() - 60, 'last' => time() - 30]));

        $this->assertSame(2, $storage->getViolationCount('192.0.2.7'));
    }
}
