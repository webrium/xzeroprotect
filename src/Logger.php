<?php

declare(strict_types=1);

namespace Webrium\XZeroProtect;

/**
 * Attack logger.
 *
 * A log that keeps up with every request of an attack is itself the attack's
 * second payload: on a small host the disk fills long before anyone reads it.
 * Three limits keep its volume bounded, and in each case the older or surplus
 * lines are the ones given up, never the server's room to run:
 *
 *  - one address writes at most $perIpLimit lines per type per window, and the
 *    next line it is allowed says how many were left out;
 *  - all addresses together write at most $maxPerMinute lines a minute;
 *  - at most $maxFiles rotated files are kept, newest first.
 *
 * Blocking is unaffected: every request is still blocked and counted toward a
 * ban. Only what is written down is limited. A limit of 0 turns it off.
 */
class Logger
{
    private Storage $storage;
    private bool    $enabled;
    private int     $maxSizeMb;
    private int     $keepDays;
    private bool    $autoCleanup;
    private int     $maxFiles;
    private int     $perIpLimit;
    private int     $perIpWindow;
    private int     $maxPerMinute;

    public function __construct(
        Storage $storage,
        bool $enabled = true,
        int $maxSizeMb = 10,
        int $keepDays = 30,
        bool $autoCleanup = true,
        int $maxFiles = 5,
        int $perIpLimit = 10,
        int $perIpWindow = 60,
        int $maxPerMinute = 600
    ) {
        $this->storage      = $storage;
        $this->enabled      = $enabled;
        $this->maxSizeMb    = $maxSizeMb;
        $this->keepDays     = $keepDays;
        $this->autoCleanup  = $autoCleanup;
        $this->maxFiles     = $maxFiles;
        $this->perIpLimit   = $perIpLimit;
        $this->perIpWindow  = max(1, $perIpWindow);
        $this->maxPerMinute = $maxPerMinute;
    }

    public function log(string $type, Request $request, string $reason = ''): void
    {
        if (!$this->enabled) {
            return;
        }

        // Per address first, so lines that one noisy address is not allowed
        // to write do not use up the budget everyone shares.
        if ($this->perIpLimit > 0) {
            $left = $this->storage->throttleLog($request->ip . '|' . $type, $this->perIpLimit, $this->perIpWindow);

            if ($left === null) {
                return;
            }

            if ($left > 0) {
                $reason .= ' [+' . $left . ' similar lines left out]';
            }
        }

        if ($this->maxPerMinute > 0) {
            $dropped = $this->storage->budgetLog($this->maxPerMinute);

            if ($dropped === null) {
                return;
            }

            if ($dropped > 0) {
                $reason .= ' [' . $dropped . ' lines dropped last minute: log limit]';
            }
        }

        $this->storage->appendLog([
            'ip'     => $request->ip,
            'type'   => $type,
            'uri'    => $request->uri,
            'reason' => $reason,
            'ua'     => $request->userAgent,
            'method' => $request->method,
        ], $this->maxSizeMb, $this->maxFiles);

        // Driven by real log-write traffic instead of a system cron —
        // dueForLogCleanup() is a cheap check, gated to run at most once a
        // day, so this adds no meaningful cost to the (already rare)
        // attack-logging path.
        if ($this->autoCleanup && $this->storage->dueForLogCleanup()) {
            $this->cleanup();
        }
    }

    public function recent(int $limit = 100, int $offset = 0): array
    {
        return $this->storage->readLogs($limit, $offset);
    }

    /**
     * Total number of lines currently in the active log file (excludes
     * rotated .bak history) — for building pagination without reading
     * every line.
     */
    public function total(): int
    {
        return $this->storage->countLogLines();
    }

    public function cleanup(): void
    {
        $this->storage->cleanupLogs($this->keepDays);
    }

    public function setEnabled(bool $enabled): void
    {
        $this->enabled = $enabled;
    }
}
