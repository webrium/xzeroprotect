<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;
use Webrium\XZeroProtect\Tests\Support\ScenarioHarness;

/**
 * The checks run from the most specific signal to the least, and from the
 * cheapest to the most expensive: path, User-Agent, rate limit, payload,
 * custom rules.
 *
 * Every check ends in block() and exits, so the first one to fire is the only
 * violation a request records. With the rate limit first, a scanner that
 * flooded past the limit had every probe counted as a plain rate_limit
 * violation — at most one per window — and its far stronger signal
 * (/backup.sql) never reached auto_ban. It took ten minutes of sustained
 * flooding to be banned instead of ten probes.
 *
 * Payload scanning and custom rules cost in proportion to the request body,
 * so they run after the rate limit: an address already past it is throttled
 * for the price of a counter instead of a full scan of everything it sends.
 * A payload attacker is still caught — the requests inside the limit are
 * scanned, and each is a violation.
 *
 * These scenarios replay that traffic against the real firewall. The other
 * half of each is just as important: ordinary traffic that merely looks busy
 * must not be punished.
 */
class CheckPriorityTest extends TestCase
{
    use ScenarioHarness;

    /** @var array<int,string> */
    private const PROBES = [
        '/backup.sql', '/db.sql', '/dump.sql', '/.env', '/phpmyadmin/',
        '/dbadmin.sql', '/mysql.sql', '/.git/config', '/adminer.php', '/site.sql.bak',
    ];

    /** A small limit keeps the scenarios short without changing their shape. */
    private function limit(int $max): array
    {
        return ['rate_limit' => ['enabled' => true, 'max_requests' => $max, 'per_seconds' => 60]];
    }

    protected function setUp(): void
    {
        $this->setUpScenario();
    }

    protected function tearDown(): void
    {
        $this->tearDownScenario();
    }

    // =========================================================================
    // Hostile traffic is caught by its strongest signal
    // =========================================================================

    public function test_flooding_scanner_is_banned_for_its_probes_not_its_volume(): void
    {
        // Mixed sweep: ~40% sensitive-file probes, the rest archive guesses
        // the firewall has no opinion on. Past the limit from the start.
        // A real sweep tries many different names, not a handful on repeat.
        $uris = [];
        for ($i = 0; $i < 60; $i++) {
            $uris[] = $i % 5 < 2 ? "/site-backup-{$i}.sql" : "/archive{$i}.zip";
        }

        $banned = $this->requestsUntilBanned('198.51.100.10', $uris, $this->limit(10));

        $this->assertNotNull($banned, 'a scanner probing sensitive files at flood rate must be banned');
        $this->assertLessThanOrEqual(40, $banned, 'ten probes are enough — it must not take minutes of flooding');
    }

    public function test_sql_injection_flood_is_banned_inside_the_rate_limit(): void
    {
        // The default limit is 60 a minute and the default threshold is 10, so
        // a payload attacker is banned on its tenth request — well before the
        // limit would throttle it.
        $uris = array_fill(0, 15, '/search?id=1%20UNION%20SELECT%20password%20FROM%20users');

        $this->assertSame(10, $this->requestsUntilBanned('198.51.100.11', $uris, $this->limit(30)));
    }

    public function test_requests_past_the_limit_are_throttled_without_a_payload_scan(): void
    {
        $ip = '198.51.100.13';

        for ($i = 0; $i < 3; $i++) {
            $this->blocked($ip, '/page' . $i, $this->limit(3)); // use up the limit
        }

        for ($i = 0; $i < 5; $i++) {
            $this->assertTrue(
                $this->blocked($ip, '/search?id=1%20UNION%20SELECT%20password%20FROM%20users', $this->limit(3)),
                'still blocked'
            );
        }

        // Throttled, not scanned: one rate-limit violation for the window, and
        // no payload violation per request.
        $this->assertSame(1, $this->violations($ip));
    }

    public function test_probes_past_the_limit_are_recorded_as_probes(): void
    {
        $ip = '198.51.100.12';

        for ($i = 0; $i < 6; $i++) {
            $this->blocked($ip, '/page' . $i, $this->limit(3)); // exhaust the limit
        }

        $before = $this->violations($ip);
        $this->blocked($ip, '/backup.sql', $this->limit(3));
        $this->blocked($ip, '/.env', $this->limit(3));

        $this->assertSame($before + 2, $this->violations($ip), 'each probe is its own violation, limit or not');
    }

    // =========================================================================
    // Merely busy or unusual traffic is not punished
    // =========================================================================

    public function test_a_bursty_page_load_is_throttled_but_not_banned(): void
    {
        $ip      = '203.0.113.20';
        $blocked = 0;

        for ($i = 0; $i < 25; $i++) {
            $blocked += (int) $this->blocked($ip, '/app/widget-' . $i, $this->limit(10));
        }

        $this->assertSame(15, $blocked, 'everything past the limit is still blocked');
        $this->assertFalse($this->isBanned($ip));
        $this->assertSame(1, $this->violations($ip), 'a whole burst is one rate-limit violation');
    }

    public function test_a_shared_archive_link_is_never_a_violation(): void
    {
        $ip = '203.0.113.21';

        for ($i = 0; $i < 8; $i++) {
            $this->assertFalse(
                $this->blocked($ip, '/downloads/release-2.4.zip', $this->limit(100)),
                'serving your own .zip is legitimate'
            );
        }

        $this->assertSame(0, $this->violations($ip));
    }

    public function test_one_mistyped_probe_does_not_ban_a_normal_visitor(): void
    {
        $ip = '203.0.113.22';

        $this->assertTrue($this->blocked($ip, '/backup.sql'), 'the probe itself is blocked');

        foreach (['/', '/pricing', '/blog/hello', '/contact'] as $page) {
            $this->assertFalse($this->blocked($ip, $page), "$page must still load afterwards");
        }

        $this->assertFalse($this->isBanned($ip));
        $this->assertSame(1, $this->violations($ip));
    }

    public function test_a_plain_flood_of_clean_pages_is_still_throttled(): void
    {
        $ip = '203.0.113.23';

        $this->assertFalse($this->blocked($ip, '/a', $this->limit(2)));
        $this->assertFalse($this->blocked($ip, '/b', $this->limit(2)));
        $this->assertTrue($this->blocked($ip, '/c', $this->limit(2)), 'the rate limit itself still works');
    }
}
