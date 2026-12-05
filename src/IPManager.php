<?php

declare(strict_types=1);

namespace Webrium\XZeroProtect;

/**
 * Manages IP banning, whitelisting, and CIDR matching.
 *
 * The one place bans are made and lifted. Whatever changes the set of
 * permanent bans — auto-ban or a call from your own code — also brings every
 * registered blocker (.htaccess, the nginx deny file, …) up to date, so no
 * caller has to remember to.
 */
class IPManager
{
    private Storage $storage;
    private array   $whitelist = [];

    /** @var array<int,BlockerInterface> */
    private array $blockers = [];

    public function __construct(Storage $storage)
    {
        $this->storage = $storage;
    }

    // -------------------------------------------------------------------------
    // Whitelist
    // -------------------------------------------------------------------------

    public function whitelist(string $cidrOrIp): void
    {
        $this->whitelist[] = str_contains($cidrOrIp, '/') ? $cidrOrIp : self::normalize($cidrOrIp);
    }

    public function isWhitelisted(string $ip): bool
    {
        $ip = self::normalize($ip);

        foreach ($this->whitelist as $entry) {
            if ($this->matches($ip, $entry)) {
                return true;
            }
        }
        return false;
    }

    // -------------------------------------------------------------------------
    // Banning
    // -------------------------------------------------------------------------

    public function ban(string $ip, string $reason = '', int $duration = 86400): void
    {
        $ip           = self::normalize($ip);
        $wasPermanent = $this->isPermanentlyBanned($ip);

        $this->storage->ban($ip, $reason, $duration);

        // Banning someone already banned permanently for a limited time ends
        // the permanent ban, so that counts as a change too.
        if ($duration === 0 || $wasPermanent) {
            $this->syncBlockers();
        }
    }

    public function banPermanent(string $ip, string $reason = ''): void
    {
        $this->ban($ip, $reason, 0);
    }

    public function unban(string $ip): void
    {
        $ip           = self::normalize($ip);
        $wasPermanent = $this->isPermanentlyBanned($ip);

        $this->storage->unban($ip);
        $this->storage->resetViolations($ip);

        if ($wasPermanent) {
            $this->syncBlockers();
        }
    }

    public function isBanned(string $ip): bool
    {
        return $this->storage->isBanned(self::normalize($ip));
    }

    public function getBanInfo(string $ip): ?array
    {
        return $this->storage->getBanInfo(self::normalize($ip));
    }

    public function getAllBans(): array
    {
        return $this->storage->getAllBans();
    }

    private function isPermanentlyBanned(string $ip): bool
    {
        return ($this->storage->getBanInfo($ip)['expires'] ?? null) === 0;
    }

    // -------------------------------------------------------------------------
    // Blockers — enforcing bans outside PHP
    // -------------------------------------------------------------------------

    /**
     * Registers a blocker. It is brought up to date the next time the set of
     * permanent bans changes; call syncBlockers() to do it now. Registering
     * does not write anything itself, because it happens on every request.
     */
    public function addBlocker(BlockerInterface $blocker): void
    {
        $this->blockers[] = $blocker;
    }

    /**
     * @return array<int,BlockerInterface>
     */
    public function getBlockers(): array
    {
        return $this->blockers;
    }

    /**
     * Hands every registered blocker the current permanent bans.
     *
     * Runs by itself whenever they change. Call it directly after something
     * outside this class touched them — restoring the storage directory from a
     * backup, say, or registering a blocker whose file is out of date.
     *
     * Permanent bans only: see BlockerInterface. Whitelisted addresses are left
     * out, because a blocker acts before PHP does and would lock out an address
     * the whitelist exists to protect.
     */
    public function syncBlockers(): void
    {
        if ($this->blockers === []) {
            return;
        }

        $ips = [];

        foreach ($this->storage->getAllBans() as $ip => $ban) {
            if (($ban['expires'] ?? null) === 0 && !$this->isWhitelisted((string) $ip)) {
                $ips[] = (string) $ip;
            }
        }

        foreach ($this->blockers as $blocker) {
            // One broken blocker must not stop the ban, or the others.
            try {
                $blocker->sync($ips);
            } catch (\Throwable) {
            }
        }
    }

    /**
     * One spelling per address. "2001:db8::1" and "2001:0db8:0:0:0:0:0:1" are
     * the same host, and would otherwise be two ban records. Anything that is
     * not an IPv6 address is returned as it came, trimmed.
     */
    public static function normalize(string $ip): string
    {
        $ip = trim($ip);

        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
            $packed = inet_pton($ip);

            if ($packed !== false) {
                return inet_ntop($packed);
            }
        }

        return $ip;
    }

    // -------------------------------------------------------------------------
    // CIDR / range matching
    // -------------------------------------------------------------------------

    /**
     * Returns true if $ip matches $cidrOrIp (exact match or CIDR notation).
     */
    public function matches(string $ip, string $cidrOrIp): bool
    {
        if (strpos($cidrOrIp, '/') === false) {
            return $ip === $cidrOrIp;
        }

        return $this->ipInCidr($ip, $cidrOrIp);
    }

    private function ipInCidr(string $ip, string $cidr): bool
    {
        [$subnet, $bits] = explode('/', $cidr, 2);
        $bits = (int) $bits;

        // IPv4
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)
            && filter_var($subnet, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            $ip_long     = ip2long($ip);
            $subnet_long = ip2long($subnet);
            $mask        = $bits === 0 ? 0 : (~0 << (32 - $bits));
            return ($ip_long & $mask) === ($subnet_long & $mask);
        }

        // IPv6
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)
            && filter_var($subnet, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
            $ip_bin     = inet_pton($ip);
            $subnet_bin = inet_pton($subnet);
            if ($ip_bin === false || $subnet_bin === false) {
                return false;
            }
            // Build mask
            $mask = str_repeat("\xff", (int)($bits / 8));
            $remainder = $bits % 8;
            if ($remainder > 0) {
                $mask .= chr(0xff << (8 - $remainder));
            }
            $mask = str_pad($mask, 16, "\x00");

            return ($ip_bin & $mask) === ($subnet_bin & $mask);
        }

        return false;
    }
}
