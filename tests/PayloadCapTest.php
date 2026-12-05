<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;
use Webrium\XZeroProtect\PatternDetector;
use Webrium\XZeroProtect\Tests\Support\ScenarioHarness;
use Webrium\XZeroProtect\XZeroProtect;

/**
 * Payload scanning reads a bounded amount of each request.
 *
 * The patterns cost about as much as the input is long, roughly 30 ms per
 * megabyte, so without a bound one large request costs far more than a small
 * one. The first max_bytes and the last 64 KB of an oversized input are read;
 * only the middle goes unread. The tail matters: padding the start of a body
 * is the obvious way past a capped scan.
 *
 * The scenarios use a few-KB cap so the requests fit on a command line; the
 * real default is 1 MB.
 */
class PayloadCapTest extends TestCase
{
    use ScenarioHarness;

    private const SQLI = "1' UNION SELECT password FROM users";

    private function detector(): PatternDetector
    {
        return new PatternDetector(dirname(__DIR__) . '/rules');
    }

    protected function setUp(): void
    {
        $this->setUpScenario();
    }

    protected function tearDown(): void
    {
        $this->tearDownScenario();
    }

    /** @return array<string,mixed> */
    private function cap(int $bytes): array
    {
        return ['payload_scan' => ['max_bytes' => $bytes]];
    }

    private function pad(int $length): string
    {
        return str_repeat('lorem ipsum ', intdiv($length, 12) + 1);
    }

    // =========================================================================
    // limitInput()
    // =========================================================================

    public function test_input_within_the_cap_is_untouched(): void
    {
        $this->assertSame('hello', PatternDetector::limitInput('hello', 100));
        $this->assertSame('', PatternDetector::limitInput('', 100));
    }

    public function test_a_cap_of_zero_means_no_limit(): void
    {
        $big = str_repeat('x', 200000);

        $this->assertSame($big, PatternDetector::limitInput($big, 0));
        $this->assertSame($big, PatternDetector::limitInput($big, -1));
    }

    public function test_an_oversized_input_keeps_its_start_and_its_end(): void
    {
        $input = 'HEAD' . str_repeat('m', 10000) . 'TAIL';
        $out   = PatternDetector::limitInput($input, 100);

        $this->assertStringStartsWith('HEAD', $out);
        $this->assertStringEndsWith('TAIL', $out);
        $this->assertLessThanOrEqual(100 + 1 + 100, strlen($out), 'start + newline + tail, nothing more');
    }

    public function test_the_tail_is_at_most_64_kb_whatever_the_cap(): void
    {
        $out = PatternDetector::limitInput(str_repeat('x', 3000000), 1048576);

        $this->assertSame(1048576 + 1 + PatternDetector::PAYLOAD_TAIL_BYTES, strlen($out));
    }

    public function test_an_input_barely_over_the_cap_is_read_whole(): void
    {
        // Skipping a middle shorter than the tail would save nothing.
        $input = str_repeat('x', 150);

        $this->assertSame($input, PatternDetector::limitInput($input, 100));
    }

    public function test_the_seam_cannot_make_a_pattern_match(): void
    {
        // "SELECT x" ends the kept start and "FROM y" opens the kept end.
        // Joined without care they would read as one SQL statement.
        $input = str_repeat('a', 92) . 'SELECT x' . str_repeat('m', 500) . 'FROM y' . str_repeat('b', 94);

        $this->assertNull($this->detector()->detectPayload(PatternDetector::limitInput($input, 100)));
    }

    // =========================================================================
    // Real requests
    // =========================================================================

    public function test_a_payload_at_the_start_of_a_large_body_is_caught(): void
    {
        $this->assertTrue($this->blocked('203.0.113.40', '/submit', $this->cap(2000), ['q' => self::SQLI . $this->pad(15000)]));
    }

    public function test_a_payload_hidden_behind_padding_is_still_caught(): void
    {
        // The padding trick: fill the start, put the payload last.
        $this->assertTrue($this->blocked('203.0.113.41', '/submit', $this->cap(2000), ['q' => $this->pad(15000) . self::SQLI]));
    }

    public function test_only_the_unread_middle_of_an_oversized_body_goes_unscanned(): void
    {
        $body = ['q' => $this->pad(7000) . self::SQLI . $this->pad(7000)];

        $this->assertFalse(
            $this->blocked('203.0.113.42', '/submit', $this->cap(2000), $body),
            'documented limit of a capped scan: the middle of an oversized input is not read'
        );
        $this->assertTrue(
            $this->blocked('203.0.113.43', '/submit', $this->cap(0), $body),
            'with the cap off the same body is scanned whole'
        );
    }

    public function test_a_payload_in_a_small_body_is_caught_as_before(): void
    {
        $this->assertTrue($this->blocked('203.0.113.44', '/submit', $this->cap(2000), ['q' => self::SQLI]));
    }

    public function test_a_large_clean_body_is_neither_blocked_nor_a_violation(): void
    {
        $ip = '203.0.113.45';

        $this->assertFalse($this->blocked($ip, '/submit', $this->cap(2000), ['q' => $this->pad(15000)]));
        $this->assertSame(0, $this->violations($ip));
    }

    public function test_a_partial_scan_is_logged(): void
    {
        $this->blocked('203.0.113.46', '/submit', $this->cap(2000), ['q' => $this->pad(15000)]);
        $this->blocked('203.0.113.46', '/submit', $this->cap(2000), ['q' => 'short']);

        $log = (string) file_get_contents($this->scenarioDir . '/logs/attacks.log');

        $this->assertSame(1, substr_count($log, 'type=payload_truncated'), 'only the oversized request is logged');
    }

    // =========================================================================
    // Configuration
    // =========================================================================

    public function test_the_default_cap_is_one_megabyte(): void
    {
        $config = require dirname(__DIR__) . '/config/config.php';

        $this->assertSame(1048576, $config['payload_scan']['max_bytes']);
    }

    public function test_overriding_other_payload_options_keeps_the_default_cap(): void
    {
        $firewall = XZeroProtect::init([
            'storage_path' => sys_get_temp_dir() . '/xzp_cap_' . uniqid(),
            'payload_scan' => ['sources' => ['get']],
        ]);

        $property = new ReflectionProperty($firewall, 'config');
        $config   = $property->getValue($firewall);

        $this->assertSame(1048576, $config['payload_scan']['max_bytes']);
    }
}
