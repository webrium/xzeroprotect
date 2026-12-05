<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;
use Webrium\XZeroProtect\ApacheBlocker;
use Webrium\XZeroProtect\BlockerInterface;
use Webrium\XZeroProtect\IPManager;
use Webrium\XZeroProtect\NginxBlocker;
use Webrium\XZeroProtect\Storage;
use Webrium\XZeroProtect\XZeroProtect;

/**
 * IPManager is the one place bans are made and lifted, and it keeps every
 * registered blocker (.htaccess, the nginx deny file, …) in step with them.
 *
 * Before, only auto-ban did this, with each blocker given a different set of
 * bans, and a ban made or lifted from your own code reached none of them.
 * Blockers now only know how to write; which bans they hold is decided here:
 * the permanent ones, because a temporary ban expires on its own and a file
 * written only when a ban changes cannot take its entry back out then.
 *
 * Addresses come from the documentation ranges only.
 */
class BanManagerTest extends TestCase
{
    private string    $dir;
    private IPManager $ip;

    protected function setUp(): void
    {
        $this->dir = sys_get_temp_dir() . '/xzp_bans_' . uniqid();
        mkdir($this->dir, 0755, true);
        $this->ip = new IPManager(new Storage($this->dir));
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

    /** A blocker that records what it was handed. */
    private function recorder(): BlockerInterface
    {
        return new class implements BlockerInterface {
            /** @var array<int,array<int,string>> */
            public array $calls = [];

            public function sync(array $ips): bool
            {
                sort($ips);
                $this->calls[] = $ips;

                return true;
            }
        };
    }

    // =========================================================================
    // What reaches a blocker, and when
    // =========================================================================

    public function test_a_permanent_ban_reaches_the_blocker(): void
    {
        $blocker = $this->recorder();
        $this->ip->addBlocker($blocker);

        $this->ip->banPermanent('203.0.113.7');

        $this->assertSame([['203.0.113.7']], $blocker->calls);
    }

    public function test_a_ban_with_a_duration_of_zero_is_permanent(): void
    {
        $blocker = $this->recorder();
        $this->ip->addBlocker($blocker);

        $this->ip->ban('203.0.113.7', 'manual', 0);

        $this->assertSame([['203.0.113.7']], $blocker->calls);
    }

    public function test_a_temporary_ban_does_not_reach_the_blocker(): void
    {
        $blocker = $this->recorder();
        $this->ip->addBlocker($blocker);

        $this->ip->ban('203.0.113.7', 'temporary', 3600);

        $this->assertSame([], $blocker->calls);
        $this->assertTrue($this->ip->isBanned('203.0.113.7'), 'PHP still enforces it');
    }

    public function test_a_temporary_ban_never_appears_next_to_permanent_ones(): void
    {
        $blocker = $this->recorder();
        $this->ip->addBlocker($blocker);

        $this->ip->ban('198.51.100.9', 'temporary', 3600);
        $this->ip->banPermanent('203.0.113.7');

        $this->assertSame([['203.0.113.7']], $blocker->calls);
    }

    public function test_lifting_a_permanent_ban_reaches_the_blocker(): void
    {
        $blocker = $this->recorder();
        $this->ip->banPermanent('203.0.113.7');
        $this->ip->banPermanent('198.51.100.9');
        $this->ip->addBlocker($blocker);

        $this->ip->unban('203.0.113.7');

        $this->assertSame([['198.51.100.9']], $blocker->calls);
    }

    public function test_lifting_a_temporary_ban_leaves_the_blocker_alone(): void
    {
        $blocker = $this->recorder();
        $this->ip->ban('203.0.113.7', 'temporary', 3600);
        $this->ip->addBlocker($blocker);

        $this->ip->unban('203.0.113.7');

        $this->assertSame([], $blocker->calls);
    }

    public function test_replacing_a_permanent_ban_with_a_temporary_one_takes_it_out(): void
    {
        $blocker = $this->recorder();
        $this->ip->banPermanent('203.0.113.7');
        $this->ip->addBlocker($blocker);

        $this->ip->ban('203.0.113.7', 'downgraded', 3600);

        $this->assertSame([[]], $blocker->calls);
    }

    public function test_every_blocker_is_handed_the_same_list(): void
    {
        $first  = $this->recorder();
        $second = $this->recorder();
        $this->ip->addBlocker($first);
        $this->ip->addBlocker($second);

        $this->ip->banPermanent('203.0.113.7');

        $this->assertSame($first->calls, $second->calls);
        $this->assertCount(2, $this->ip->getBlockers());
    }

    public function test_a_blocker_is_handed_the_whole_set_not_a_change(): void
    {
        $blocker = $this->recorder();
        $this->ip->addBlocker($blocker);

        $this->ip->banPermanent('203.0.113.7');
        $this->ip->banPermanent('198.51.100.9');

        $this->assertSame([['203.0.113.7'], ['198.51.100.9', '203.0.113.7']], $blocker->calls);
    }

    public function test_registering_a_blocker_writes_nothing_by_itself(): void
    {
        // It happens on every request.
        $blocker = $this->recorder();
        $this->ip->banPermanent('203.0.113.7');

        $this->ip->addBlocker($blocker);

        $this->assertSame([], $blocker->calls);
    }

    public function test_sync_blockers_brings_a_blocker_up_to_date_on_demand(): void
    {
        $blocker = $this->recorder();
        $this->ip->banPermanent('203.0.113.7');
        $this->ip->addBlocker($blocker);

        $this->ip->syncBlockers();

        $this->assertSame([['203.0.113.7']], $blocker->calls);
    }

    public function test_a_whitelisted_address_is_never_handed_to_a_blocker(): void
    {
        // A blocker acts before PHP does, so it would lock out an address the
        // whitelist exists to protect.
        $blocker = $this->recorder();
        $this->ip->whitelist('203.0.113.0/24');
        $this->ip->addBlocker($blocker);

        $this->ip->banPermanent('203.0.113.7');
        $this->ip->banPermanent('198.51.100.9');

        $this->assertSame([[], ['198.51.100.9']], $blocker->calls, 'the whitelisted ban leaves the list empty');
    }

    public function test_a_failing_blocker_stops_neither_the_ban_nor_the_others(): void
    {
        $broken = new class implements BlockerInterface {
            public function sync(array $ips): bool
            {
                throw new RuntimeException('disk full');
            }
        };
        $healthy = $this->recorder();
        $this->ip->addBlocker($broken);
        $this->ip->addBlocker($healthy);

        $this->ip->banPermanent('203.0.113.7');

        $this->assertTrue($this->ip->isBanned('203.0.113.7'));
        $this->assertSame([['203.0.113.7']], $healthy->calls);
    }

    // =========================================================================
    // IPv6: one record per address
    // =========================================================================

    public function test_every_spelling_of_an_ipv6_address_is_one_ban(): void
    {
        $this->ip->banPermanent('2001:0DB8:0:0:0:0:0:0001');

        $this->assertTrue($this->ip->isBanned('2001:db8::1'));
        $this->assertTrue($this->ip->isBanned('2001:0db8:0000:0000:0000:0000:0000:0001'));
        $this->assertCount(1, $this->ip->getAllBans());
    }

    public function test_lifting_a_ban_works_in_any_spelling(): void
    {
        $this->ip->banPermanent('2001:db8::1');

        $this->ip->unban('2001:0db8:0:0:0:0:0:1');

        $this->assertFalse($this->ip->isBanned('2001:db8::1'));
    }

    public function test_the_whitelist_matches_any_spelling_of_an_address(): void
    {
        $this->ip->whitelist('2001:0DB8::0001');

        $this->assertTrue($this->ip->isWhitelisted('2001:db8::1'));
        $this->assertFalse($this->ip->isWhitelisted('2001:db8::2'));
    }

    public function test_a_request_carries_the_normalised_address(): void
    {
        $before                 = $_SERVER['REMOTE_ADDR'] ?? null;
        $_SERVER['REMOTE_ADDR'] = '2001:0DB8:0:0:0:0:0:0001';

        try {
            $this->assertSame('2001:db8::1', (new \Webrium\XZeroProtect\Request())->ip);
        } finally {
            $before === null ? $_SERVER = array_diff_key($_SERVER, ['REMOTE_ADDR' => 1]) : $_SERVER['REMOTE_ADDR'] = $before;
        }
    }

    public function test_normalize_leaves_everything_else_alone(): void
    {
        $this->assertSame('203.0.113.7', IPManager::normalize(' 203.0.113.7 '));
        $this->assertSame('not-an-ip', IPManager::normalize('not-an-ip'));
        $this->assertSame('2001:db8::/32', IPManager::normalize('2001:db8::/32'));
        $this->assertSame('2001:db8::1', IPManager::normalize('2001:DB8:0:0:0:0:0:1'));
    }

    // =========================================================================
    // The real blockers, through the firewall
    // =========================================================================

    private function firewall(string $htaccess, string $nginx): XZeroProtect
    {
        return XZeroProtect::init([
            'storage_path'    => $this->dir . '/storage',
            'apache_blocking' => true,
            'htaccess_path'   => $htaccess,
            'nginx_blocking'  => true,
            'nginx_deny_path' => $nginx,
        ]);
    }

    public function test_apache_and_nginx_hold_the_same_bans(): void
    {
        $htaccess = $this->dir . '/.htaccess';
        $nginx    = $this->dir . '/deny.conf';
        $firewall = $this->firewall($htaccess, $nginx);

        $firewall->ip->ban('198.51.100.9', 'temporary', 3600);
        $firewall->ip->banPermanent('203.0.113.7');
        $firewall->ip->banPermanent('2001:db8::1');

        $this->assertInstanceOf(ApacheBlocker::class, $firewall->apache);
        $this->assertInstanceOf(NginxBlocker::class, $firewall->nginx);

        preg_match_all('/Require not ip (\S+)/', (string) file_get_contents($htaccess), $apache);
        preg_match_all('/^deny (\S+);$/m', (string) file_get_contents($nginx), $deny);

        $this->assertEqualsCanonicalizing(['203.0.113.7', '2001:db8::1'], $apache[1]);
        $this->assertEqualsCanonicalizing($apache[1], $deny[1]);
    }

    public function test_apache_no_longer_keeps_a_temporary_ban_past_its_expiry(): void
    {
        // It used to be handed every active ban, so a 24-hour ban sat in
        // .htaccess until some later permanent ban happened to rewrite it.
        $htaccess = $this->dir . '/.htaccess';
        $firewall = $this->firewall($htaccess, $this->dir . '/deny.conf');

        $firewall->ip->ban('198.51.100.9', 'temporary', 3600);
        $firewall->ip->banPermanent('203.0.113.7');

        $this->assertStringNotContainsString('198.51.100.9', (string) file_get_contents($htaccess));
    }

    public function test_lifting_a_ban_clears_it_from_both(): void
    {
        $htaccess = $this->dir . '/.htaccess';
        $nginx    = $this->dir . '/deny.conf';
        $firewall = $this->firewall($htaccess, $nginx);

        $firewall->ip->banPermanent('203.0.113.7');
        $firewall->ip->unban('203.0.113.7');

        $this->assertStringNotContainsString('203.0.113.7', (string) file_get_contents($htaccess));
        $this->assertStringNotContainsString('203.0.113.7', (string) file_get_contents($nginx));
    }

    public function test_a_firewall_without_blockers_registers_none(): void
    {
        $firewall = XZeroProtect::init(['storage_path' => $this->dir . '/storage']);

        $this->assertSame([], $firewall->ip->getBlockers());
    }
}
