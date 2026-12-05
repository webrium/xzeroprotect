<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;
use Webrium\XZeroProtect\IPManager;
use Webrium\XZeroProtect\NginxBlocker;
use Webrium\XZeroProtect\Storage;
use Webrium\XZeroProtect\XZeroProtect;

/**
 * nginx has no .htaccess, so permanent bans go into a file of `deny`
 * directives that nginx includes. Each entry becomes a line of nginx
 * configuration, which is why what may be written into it is checked, and why
 * the file is replaced atomically: nginx may reload at any moment.
 *
 * Addresses come from the documentation ranges only.
 */
class NginxBlockerTest extends TestCase
{
    private string $dir;
    private string $file;

    protected function setUp(): void
    {
        $this->dir  = sys_get_temp_dir() . '/xzp_nginx_' . uniqid();
        $this->file = $this->dir . '/deny.conf';
        mkdir($this->dir, 0755, true);
    }

    protected function tearDown(): void
    {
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

    private function contents(): string
    {
        return (string) file_get_contents($this->file);
    }

    /** @return array<int,string> the deny lines */
    private function denies(): array
    {
        preg_match_all('/^deny .+;$/m', $this->contents(), $m);

        return $m[0];
    }

    // =========================================================================
    // The file
    // =========================================================================

    public function test_writes_one_deny_line_per_address(): void
    {
        (new NginxBlocker($this->file))->sync(['203.0.113.7', '198.51.100.9']);

        $this->assertSame(['deny 198.51.100.9;', 'deny 203.0.113.7;'], $this->denies());
    }

    public function test_accepts_ipv6_and_ranges(): void
    {
        (new NginxBlocker($this->file))->sync(['2001:db8::1', '203.0.113.0/24', '2001:db8::/32']);

        $this->assertSame(
            ['deny 2001:db8::/32;', 'deny 2001:db8::1;', 'deny 203.0.113.0/24;'],
            $this->denies()
        );
    }

    public function test_the_same_bans_always_render_the_same_file(): void
    {
        (new NginxBlocker($this->file))->sync(['203.0.113.7', '198.51.100.9', '203.0.113.7']);
        $first = $this->contents();

        (new NginxBlocker($this->file))->sync(['198.51.100.9', '203.0.113.7']);

        $this->assertSame($first, $this->contents(), 'order and duplicates must not matter');
        $this->assertCount(2, $this->denies());
    }

    public function test_an_empty_list_still_leaves_a_file_nginx_can_include(): void
    {
        // nginx will not start or reload when an include is missing.
        (new NginxBlocker($this->file))->sync([]);

        $this->assertFileExists($this->file);
        $this->assertSame([], $this->denies());
    }

    public function test_the_file_is_readable_by_the_nginx_user(): void
    {
        (new NginxBlocker($this->file))->sync(['203.0.113.7']);

        $this->assertSame('0644', substr(sprintf('%o', fileperms($this->file)), -4));
    }

    public function test_no_temporary_file_is_left_behind(): void
    {
        $blocker = new NginxBlocker($this->file);
        $blocker->sync(['203.0.113.7']);
        $blocker->sync(['203.0.113.7', '198.51.100.9']);

        $this->assertSame(['deny.conf'], array_values(array_diff(scandir($this->dir), ['.', '..'])));
    }

    public function test_creates_the_directory_when_it_is_missing(): void
    {
        $file = $this->dir . '/nested/deeper/deny.conf';

        $this->assertTrue((new NginxBlocker($file))->sync(['203.0.113.7']));
        $this->assertFileExists($file);
    }

    // =========================================================================
    // What may be written
    // =========================================================================

    public function test_anything_that_is_not_an_address_is_dropped(): void
    {
        (new NginxBlocker($this->file))->sync([
            '203.0.113.7',
            '203.0.113.8; include /etc/passwd',      // a second directive
            "203.0.113.9\ndeny all",                 // a line break
            '203.0.113.10 # x',
            '999.1.1.1',
            'not-an-ip',
            '203.0.113.0/33',
            '2001:db8::/129',
            '203.0.113.0/abc',
            '',
        ]);

        $this->assertSame(['deny 203.0.113.7;'], $this->denies());
        $this->assertStringNotContainsString('passwd', $this->contents());
        $this->assertStringNotContainsString('deny all', $this->contents());
    }

    // =========================================================================
    // Knowing when something changed
    // =========================================================================

    public function test_sync_reports_whether_it_changed_the_file(): void
    {
        $blocker = new NginxBlocker($this->file);

        $this->assertTrue($blocker->sync(['203.0.113.7']));
        $this->assertFalse($blocker->sync(['203.0.113.7']), 'same bans, nothing to do');
        $this->assertTrue($blocker->sync(['203.0.113.7', '198.51.100.9']));
    }

    public function test_the_hook_runs_only_when_the_file_changed(): void
    {
        $calls   = [];
        $blocker = new NginxBlocker($this->file, function (array $ips) use (&$calls) {
            $calls[] = $ips;
        });

        $blocker->sync(['203.0.113.7']);
        $blocker->sync(['203.0.113.7']);
        $blocker->sync(['203.0.113.7', '198.51.100.9']);

        $this->assertSame([['203.0.113.7'], ['198.51.100.9', '203.0.113.7']], $calls, 'a reload per real change, not per sync');
    }

    public function test_a_failing_hook_does_not_break_the_caller(): void
    {
        $blocker = new NginxBlocker($this->file, function () {
            throw new RuntimeException('reload failed');
        });

        $this->assertTrue($blocker->sync(['203.0.113.7']));
        $this->assertSame(['deny 203.0.113.7;'], $this->denies(), 'the file is written regardless');
    }

    public function test_an_unwritable_location_fails_quietly(): void
    {
        $calls   = 0;
        $blocker = new NginxBlocker('/proc/xzp-cannot-write-here/deny.conf', function () use (&$calls) {
            $calls++;
        });

        $this->assertFalse($blocker->sync(['203.0.113.7']));
        $this->assertSame(0, $calls, 'nothing changed, so nobody is told to reload');
    }

    // =========================================================================
    // One address at a time
    // =========================================================================

    public function test_block_and_unblock_a_single_address(): void
    {
        $blocker = new NginxBlocker($this->file);

        $blocker->block('203.0.113.7');
        $blocker->block('198.51.100.9');
        $this->assertSame(['deny 198.51.100.9;', 'deny 203.0.113.7;'], $this->denies());

        $blocker->unblock('203.0.113.7');
        $this->assertSame(['deny 198.51.100.9;'], $this->denies());
        $this->assertSame(['198.51.100.9' => true], $blocker->currentIps());
    }

    public function test_clear_empties_the_file_but_keeps_it(): void
    {
        $blocker = new NginxBlocker($this->file);
        $blocker->sync(['203.0.113.7']);

        $blocker->clear();

        $this->assertFileExists($this->file);
        $this->assertSame([], $blocker->currentIps());
    }

    public function test_block_ignores_an_invalid_address(): void
    {
        $blocker = new NginxBlocker($this->file);

        $blocker->block('203.0.113.7; return 200');

        $this->assertSame([], $this->denies());
    }

    // =========================================================================
    // Wired into the firewall
    // =========================================================================

    private function firewall(array $extra = []): XZeroProtect
    {
        return XZeroProtect::init(['storage_path' => $this->dir . '/storage'] + $extra);
    }

    public function test_it_is_off_unless_asked_for(): void
    {
        $firewall = $this->firewall();

        $this->assertNull($firewall->nginx);
    }

    public function test_it_defaults_to_a_file_inside_the_storage_path(): void
    {
        $firewall = $this->firewall(['nginx_blocking' => true]);

        $this->assertInstanceOf(NginxBlocker::class, $firewall->nginx);
        $this->assertSame($this->dir . '/storage/nginx-deny.conf', $firewall->nginx->getPath());
    }

    public function test_the_file_exists_from_the_first_request(): void
    {
        // nginx will not start when an include is missing, so waiting for the
        // first ban to create it would leave a window where it cannot.
        $this->firewall(['nginx_blocking' => true, 'nginx_deny_path' => $this->file]);

        $this->assertFileExists($this->file);
        $this->assertSame([], $this->denies());
    }

    public function test_the_path_and_the_hook_come_from_config(): void
    {
        $calls    = 0;
        $firewall = $this->firewall([
            'nginx_blocking'  => true,
            'nginx_deny_path' => $this->file,
            'nginx_on_change' => function () use (&$calls) {
                $calls++;
            },
        ]);

        $calls = 0; // creating the empty file on first use already ran the hook once
        $firewall->ip->banPermanent('203.0.113.7');

        $this->assertSame($this->file, $firewall->nginx->getPath());
        $this->assertSame(1, $calls, 'a manual permanent ban reaches nginx by itself');
    }

    public function test_only_permanent_bans_reach_the_file(): void
    {
        $firewall = $this->firewall(['nginx_blocking' => true, 'nginx_deny_path' => $this->file]);

        $firewall->ip->ban('198.51.100.9', 'temporary', 3600);
        $firewall->ip->banPermanent('203.0.113.7', 'confirmed');

        $this->assertSame(['deny 203.0.113.7;'], $this->denies(), 'a temporary ban would outlive its expiry in a static file');
    }

    public function test_lifting_a_ban_removes_it(): void
    {
        $firewall = $this->firewall(['nginx_blocking' => true, 'nginx_deny_path' => $this->file]);

        $firewall->ip->banPermanent('203.0.113.7');
        $this->assertSame(['deny 203.0.113.7;'], $this->denies());

        $firewall->ip->unban('203.0.113.7');

        $this->assertSame([], $this->denies());
    }

    /**
     * One request for a sensitive file from $ip, in its own process because a
     * blocked request ends in exit. One violation bans, so the request bans.
     */
    private function probeAsBannable(string $ip, int $permanentAfter): void
    {
        $code = sprintf(
            'require %s;'
            . '$_SERVER = ["REMOTE_ADDR" => %s, "REQUEST_URI" => "/backup.sql", "REQUEST_METHOD" => "GET", "HTTP_USER_AGENT" => "Mozilla/5.0 Chrome/131.0"];'
            . 'Webrium\XZeroProtect\XZeroProtect::init(%s)->run();',
            var_export(dirname(__DIR__) . '/vendor/autoload.php', true),
            var_export($ip, true),
            var_export([
                'storage_path'    => $this->dir . '/storage',
                'nginx_blocking'  => true,
                'nginx_deny_path' => $this->file,
                'auto_ban'        => [
                    'enabled'              => true,
                    'violations_threshold' => 1,
                    'permanent_after_bans' => $permanentAfter,
                ],
            ], true)
        );

        $process = proc_open([PHP_BINARY, '-r', $code], [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
        stream_get_contents($pipes[1]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        proc_close($process);
    }

    public function test_an_auto_ban_that_turns_permanent_writes_the_file(): void
    {
        $this->probeAsBannable('203.0.113.50', 1); // the first ban is permanent

        $this->assertSame(['deny 203.0.113.50;'], $this->denies());
    }

    public function test_a_temporary_auto_ban_does_not_touch_the_file(): void
    {
        $this->probeAsBannable('203.0.113.51', 3); // permanent only from the third ban

        $banned = (new IPManager(new Storage($this->dir . '/storage')))->isBanned('203.0.113.51');

        $this->assertTrue($banned, 'the request did ban the address');
        $this->assertSame([], $this->denies(), 'but a temporary ban never reaches the file');
    }
}
