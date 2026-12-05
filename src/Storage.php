<?php

declare(strict_types=1);

namespace Webrium\XZeroProtect;

/**
 * Handles all file-based persistence: banned IPs, rate-limit counters, violation counts.
 */
class Storage
{
    private string $basePath;

    // Sub-directory names
    private const DIR_BANS        = 'bans';
    private const DIR_RATE        = 'rate';
    private const DIR_VIOLATIONS  = 'violations';
    private const DIR_LOGS        = 'logs';
    private const DIR_DNS         = 'dns';

    /** Hex characters kept of a violation key's digest. */
    private const KEY_LENGTH = 12;

    // Minimum time between automatic log-cleanup runs (see dueForLogCleanup()).
    private const LOG_CLEANUP_INTERVAL = 86400;

    // Files the per-key log counters are spread over.
    private const THROTTLE_BUCKETS = 64;

    public function __construct(string $basePath)
    {
        $this->basePath = rtrim($basePath, '/\\');
        $this->ensureDirectories();
    }

    // -------------------------------------------------------------------------
    // Ban management
    // -------------------------------------------------------------------------

    public function isBanned(string $ip): bool
    {
        $data = $this->readBan($ip);
        if ($data === null) {
            return false;
        }

        // Permanent ban
        if ($data['expires'] === 0) {
            return true;
        }

        // Expired?
        if (time() > $data['expires']) {
            $this->deleteBan($ip);
            return false;
        }

        return true;
    }

    public function ban(string $ip, string $reason = '', int $duration = 86400): void
    {
        $expires = ($duration === 0) ? 0 : time() + $duration;

        $data = [
            'ip'        => $ip,
            'reason'    => $reason,
            'banned_at' => time(),
            'expires'   => $expires,
            'bans_count'=> ($this->readBan($ip)['bans_count'] ?? 0) + 1,
        ];

        $this->writeBan($ip, $data);
    }

    public function unban(string $ip): void
    {
        $this->deleteBan($ip);
    }

    public function getBanInfo(string $ip): ?array
    {
        return $this->readBan($ip);
    }

    /**
     * Returns all currently active bans as [ip => data].
     */
    public function getAllBans(): array
    {
        $dir   = $this->dir(self::DIR_BANS);
        $bans  = [];

        foreach (glob($dir . '/*.json') as $file) {
            $data = $this->readJson($file);
            if ($data === null) {
                continue;
            }

            // Skip expired
            if ($data['expires'] !== 0 && time() > $data['expires']) {
                @unlink($file);
                continue;
            }

            $bans[$data['ip']] = $data;
        }

        return $bans;
    }

    public function getBanCount(string $ip): int
    {
        return $this->readBan($ip)['bans_count'] ?? 0;
    }

    // -------------------------------------------------------------------------
    // Violation tracking
    // -------------------------------------------------------------------------

    /**
     * Records a violation and returns the count within the rolling
     * $decayWindow. Stored as a timestamp list, exactly like the rate
     * limiter, so an old, unrelated blip ages out instead of counting
     * against a client forever.
     *
     * $cooldown debounces repeat calls: a burst of many over-limit requests
     * inside one legitimate page load must not, by itself, add up to an
     * auto-ban. Pass 0 (the default) to record every call — appropriate for
     * violation types that are each independently suspicious, such as a
     * payload match. A caller that can fire many times for a single real
     * event (rate-limit overflow during one burst) should pass a cooldown so
     * only the first call in that span is recorded.
     *
     * $key counts DISTINCT things instead of repeats. A violation whose key
     * is already on the record, inside the window, is not added again. Asking
     * for ten different sensitive files is a sweep; asking for the same one
     * ten times is a misconfigured client or a monitor, and must not add up
     * to a ban by repetition alone. Pass null (the default) to count every
     * call. The key is stored as a short digest, never the raw value, so a
     * hostile URI cannot bloat the file.
     *
     * Read, decay, and write happen under one exclusive lock — the same
     * lost-update risk that applied to the rate counter applies here.
     */
    public function incrementViolation(
        string $ip,
        int $decayWindow = 3600,
        int $cooldown = 0,
        ?string $key = null
    ): int {
        $handle = @fopen($this->violationFile($ip), 'c+');

        if ($handle === false) {
            return 0; // unwritable storage must not break the request
        }

        try {
            flock($handle, LOCK_EX);

            $entries = $this->decayedViolations($handle, $decayWindow);
            $now     = time();
            $last    = $entries === [] ? null : $entries[count($entries) - 1][0];
            $digest  = $key === null ? null : substr(sha1($key), 0, self::KEY_LENGTH);
            $seen    = $digest !== null && in_array($digest, array_column($entries, 1), true);

            if (!$seen && ($cooldown <= 0 || $last === null || ($now - $last) >= $cooldown)) {
                $entries[] = [$now, $digest];
            }

            $this->writeViolations($handle, $entries);

            return count($entries);
        } finally {
            flock($handle, LOCK_UN);
            fclose($handle);
        }
    }

    /**
     * Current violation count within the rolling $decayWindow. Read-only —
     * does not prune the stored list, matching getRateCount()'s behavior.
     */
    public function getViolationCount(string $ip, int $decayWindow = 3600): int
    {
        $file = $this->violationFile($ip);
        $now  = time();
        $data = $this->readJson($file);

        $count = 0;

        foreach (is_array($data) ? $data : [] as $entry) {
            $parsed = $this->parseViolation($entry);

            if ($parsed !== null && ($now - $parsed[0]) < $decayWindow) {
                $count++;
            }
        }

        return $count;
    }

    public function resetViolations(string $ip): void
    {
        @unlink($this->violationFile($ip));
    }

    // -------------------------------------------------------------------------
    // Rate limiting
    // -------------------------------------------------------------------------

    /**
     * Increments the request counter for $ip within a sliding window and
     * returns the count within that window.
     *
     * Read and write happen under one exclusive lock. Locking only the write,
     * as this used to, loses hits whenever two requests from the same IP
     * overlap — which is exactly when the counter matters.
     */
    public function trackRequest(string $ip, int $windowSeconds): int
    {
        $handle = @fopen($this->rateFile($ip), 'c+');

        if ($handle === false) {
            return 0; // unwritable storage must not break the request
        }

        try {
            flock($handle, LOCK_EX);

            $contents = stream_get_contents($handle);
            $data     = is_string($contents) ? json_decode($contents, true) : null;
            $now      = time();

            $data = is_array($data)
                ? array_filter($data, fn($t) => is_int($t) && ($now - $t) < $windowSeconds)
                : [];

            $data[] = $now;
            $data   = array_values($data);

            rewind($handle);
            ftruncate($handle, 0);
            fwrite($handle, json_encode($data));
            fflush($handle);

            return count($data);
        } finally {
            flock($handle, LOCK_UN);
            fclose($handle);
        }
    }

    public function getRateCount(string $ip, int $windowSeconds): int
    {
        $file = $this->rateFile($ip);
        $now  = time();
        $data = $this->readJson($file) ?? [];
        return count(array_filter($data, fn($t) => ($now - $t) < $windowSeconds));
    }

    // -------------------------------------------------------------------------
    // Crawler DNS verification cache
    // -------------------------------------------------------------------------

    /**
     * Returns a cached crawler-verification verdict, or null when there is no
     * usable entry — missing, corrupt, or expired.
     *
     * A corrupt entry is treated as a miss rather than an error: the cost of
     * re-running the lookup is far smaller than failing the request.
     */
    public function readDnsCache(string $key): ?bool
    {
        $file = $this->dnsFile($key);
        $data = $this->readJson($file);

        if ($data === null
            || !isset($data['trusted'], $data['expires'])
            || !is_bool($data['trusted'])
            || !is_int($data['expires'])
        ) {
            return null;
        }

        if (time() > $data['expires']) {
            @unlink($file);
            return null;
        }

        return $data['trusted'];
    }

    /**
     * Stores a verification verdict. A $ttl of 0 or less disables caching for
     * this entry.
     *
     * Write failures are ignored on purpose — a cache that cannot be written
     * must degrade into extra DNS lookups, never into a broken request.
     */
    public function writeDnsCache(string $key, bool $trusted, int $ttl): void
    {
        if ($ttl <= 0) {
            return;
        }

        @file_put_contents($this->dnsFile($key), json_encode([
            'trusted'   => $trusted,
            'cached_at' => time(),
            'expires'   => time() + $ttl,
        ]), LOCK_EX);
    }

    public function deleteDnsCache(string $key): void
    {
        @unlink($this->dnsFile($key));
    }

    /**
     * Removes expired and unreadable cache entries. Safe to call from cron.
     */
    public function cleanupDnsCache(): void
    {
        foreach (glob($this->dir(self::DIR_DNS) . '/*.json') ?: [] as $file) {
            $data = $this->readJson($file);

            if ($data === null
                || !isset($data['expires'])
                || !is_int($data['expires'])
                || time() > $data['expires']
            ) {
                @unlink($file);
            }
        }
    }

    public function clearDnsCache(): void
    {
        foreach (glob($this->dir(self::DIR_DNS) . '/*.json') ?: [] as $file) {
            @unlink($file);
        }
    }

    // -------------------------------------------------------------------------
    // Logging
    // -------------------------------------------------------------------------

    /**
     * @param int $maxFiles Rotated .bak files to keep, oldest removed first.
     *                      0 keeps them all (until cleanupLogs() ages them out).
     */
    public function appendLog(array $entry, int $maxSizeMb = 10, int $maxFiles = 0): void
    {
        $file = $this->dir(self::DIR_LOGS) . '/attacks.log';

        // Rotate if oversized
        if (file_exists($file) && filesize($file) > $maxSizeMb * 1024 * 1024) {
            if (@rename($file, $this->uniqueBackupName($file))) {
                $this->pruneBackups($maxFiles);
            }
        }

        $line = date('Y-m-d H:i:s') . ' | ' . implode(' | ', [
            'ip='     . ($entry['ip']      ?? ''),
            'type='   . ($entry['type']    ?? ''),
            'uri='    . ($entry['uri']      ?? ''),
            'reason=' . ($entry['reason']  ?? ''),
            'ua='     . substr($entry['ua'] ?? '', 0, 500),
        ]) . PHP_EOL;

        file_put_contents($file, $line, FILE_APPEND | LOCK_EX);
    }

    /**
     * A name no earlier backup has, so two rotations inside one second cannot
     * overwrite each other and silently lose a whole log file.
     */
    private function uniqueBackupName(string $file): string
    {
        $base = $file . '.' . date('Ymd_His');
        $name = $base . '.bak';

        for ($i = 1; file_exists($name); $i++) {
            $name = $base . '_' . $i . '.bak';
        }

        return $name;
    }

    /**
     * Keeps the newest $maxFiles rotated logs and deletes the rest. Losing the
     * oldest history is the right trade: a log that is allowed to fill the disk
     * stops being a record of an attack and becomes part of it.
     */
    private function pruneBackups(int $maxFiles): void
    {
        if ($maxFiles <= 0) {
            return;
        }

        $backups = glob($this->dir(self::DIR_LOGS) . '/*.bak') ?: [];

        if (count($backups) <= $maxFiles) {
            return;
        }

        usort($backups, fn(string $a, string $b): int => (@filemtime($b) <=> @filemtime($a)) ?: strcmp($b, $a));

        foreach (array_slice($backups, $maxFiles) as $old) {
            @unlink($old);
        }
    }

    // -------------------------------------------------------------------------
    // Log volume control
    // -------------------------------------------------------------------------

    /**
     * Allows at most $limit lines per $window seconds for one $key — an IP and
     * a violation type. One address hammering the site writes a handful of
     * lines, not one per request, and cannot push everyone else's history out.
     *
     * Counters live in a small fixed set of bucket files rather than one file
     * per key, so a flood from many addresses cannot create files of its own.
     *
     * @return int|null null = suppress this line; otherwise the number of lines
     *                  that were suppressed in the previous window, so the next
     *                  line written can say so
     */
    public function throttleLog(string $key, int $limit, int $window, ?int $now = null): ?int
    {
        $now    = $now ?? time();
        $digest = substr(sha1($key), 0, 12);
        $dir    = $this->dir(self::DIR_LOGS) . '/.throttle';

        if (!is_dir($dir) && !@mkdir($dir, 0755, true) && !is_dir($dir)) {
            return 0; // never lose a line because the counters cannot be kept
        }

        $handle = @fopen($dir . '/' . (hexdec(substr($digest, 0, 2)) % self::THROTTLE_BUCKETS) . '.json', 'c+');

        if ($handle === false) {
            return 0;
        }

        try {
            flock($handle, LOCK_EX);

            $contents = stream_get_contents($handle);
            $data     = is_string($contents) ? json_decode($contents, true) : null;
            $data     = is_array($data) ? $data : [];

            // Drop the windows that have ended, except this key's: its count
            // is what tells us how many lines were suppressed.
            foreach ($data as $k => $entry) {
                if ($k !== $digest && (!is_array($entry) || ($now - (int) ($entry[0] ?? 0)) >= $window)) {
                    unset($data[$k]);
                }
            }

            $entry   = $data[$digest] ?? null;
            $carried = 0;

            if (!is_array($entry) || ($now - (int) $entry[0]) >= $window) {
                $carried        = is_array($entry) ? max(0, (int) $entry[1] - $limit) : 0;
                $data[$digest]  = [$now, 1];
                $allowed        = true;
            } else {
                $data[$digest][1] = (int) $entry[1] + 1;
                $allowed          = $data[$digest][1] <= $limit;
            }

            rewind($handle);
            ftruncate($handle, 0);
            fwrite($handle, json_encode($data));
            fflush($handle);

            return $allowed ? $carried : null;
        } finally {
            flock($handle, LOCK_UN);
            fclose($handle);
        }
    }

    /**
     * A ceiling on log lines per minute across every address — what is left
     * when the per-key limit is not enough, as when thousands of addresses
     * each write a few lines.
     *
     * @return int|null null = drop this line; otherwise the number dropped in
     *                  the previous minute
     */
    public function budgetLog(int $perMinute, ?int $now = null): ?int
    {
        $minute = intdiv($now ?? time(), 60);
        $handle = @fopen($this->dir(self::DIR_LOGS) . '/.budget', 'c+');

        if ($handle === false) {
            return 0;
        }

        try {
            flock($handle, LOCK_EX);

            $contents = stream_get_contents($handle);
            $data     = is_string($contents) ? json_decode($contents, true) : null;
            $stored   = is_array($data) && count($data) === 2 ? array_map('intval', array_values($data)) : [0, 0];

            $carried = 0;

            if ($stored[0] !== $minute) {
                $carried = max(0, $stored[1] - $perMinute);
                $stored  = [$minute, 1];
            } else {
                $stored[1]++;
            }

            rewind($handle);
            ftruncate($handle, 0);
            fwrite($handle, json_encode($stored));
            fflush($handle);

            return $stored[1] <= $perMinute ? $carried : null;
        } finally {
            flock($handle, LOCK_UN);
            fclose($handle);
        }
    }

    // -------------------------------------------------------------------------
    // Counter housekeeping
    // -------------------------------------------------------------------------

    /**
     * Deletes rate-limit and violation files that no longer count for anything.
     *
     * Both hold only timestamps, and a timestamp older than its window is
     * ignored, so a file untouched for longer than the window is the same as
     * no file. They are created one per address and were never removed: a site
     * that is scanned for a year keeps a file for every address that ever
     * asked, each taking a disk block and an inode.
     *
     * @param int $maxDeletes Stops after this many, so one request never pays
     *                        for a backlog of millions
     * @return bool true when nothing expired is left
     */
    public function cleanupCounters(int $rateWindow, int $violationWindow, int $maxDeletes = 5000): bool
    {
        $now     = time();
        $deleted = 0;

        foreach ([[self::DIR_RATE, $rateWindow], [self::DIR_VIOLATIONS, $violationWindow]] as [$sub, $window]) {
            $dir = $this->dir($sub);

            if (!is_dir($dir)) {
                continue;
            }

            foreach (new \DirectoryIterator($dir) as $file) {
                if (!$file->isFile() || $file->getExtension() !== 'json') {
                    continue;
                }

                if (($now - $file->getMTime()) <= $window) {
                    continue;
                }

                if ($deleted >= $maxDeletes) {
                    return false;
                }

                if (@unlink($file->getPathname())) {
                    $deleted++;
                }
            }
        }

        return true;
    }

    /**
     * True at most once per $interval seconds; the marker is touched before
     * the caller does the work, so a burst of requests does not all run it.
     */
    public function dueForHousekeeping(int $interval): bool
    {
        $marker = $this->basePath . '/.housekeeping_at';
        $last   = @filemtime($marker);

        if ($last !== false && (time() - $last) < $interval) {
            return false;
        }

        @touch($marker);

        return true;
    }

    /**
     * Makes the next dueForHousekeeping() true, for a pass that stopped early.
     */
    public function housekeepingUnfinished(): void
    {
        @unlink($this->basePath . '/.housekeeping_at');
    }

    public function readLogs(int $limit = 100, int $offset = 0): array
    {
        $file = $this->dir(self::DIR_LOGS) . '/attacks.log';
        if (!file_exists($file)) {
            return [];
        }

        return $this->tailLines($file, $limit, $offset);
    }

    /**
     * Number of log lines currently on disk (attacks.log only — rotated
     * .bak files are history, not part of the "current log" count).
     * A raw byte scan, not a per-line parse — cheap even near max_file_size.
     */
    public function countLogLines(): int
    {
        $file = $this->dir(self::DIR_LOGS) . '/attacks.log';
        if (!file_exists($file)) {
            return 0;
        }

        $content = file_get_contents($file);
        if ($content === false || $content === '') {
            return 0;
        }

        return substr_count($content, "\n");
    }

    /**
     * Reads the last $limit lines (newest first) starting $offset lines
     * back from the end, without loading the whole file. Reads backward in
     * chunks — the same approach as `tail -n` — so cost scales with how far
     * back the request reaches, not with total file size.
     */
    private function tailLines(string $file, int $limit, int $offset): array
    {
        if ($limit <= 0) {
            return [];
        }

        $needed    = $offset + $limit;
        $chunkSize = 65536;
        $handle    = fopen($file, 'rb');
        if ($handle === false) {
            return [];
        }

        fseek($handle, 0, SEEK_END);
        $pos          = ftell($handle);
        $chunks       = [];
        $newlineCount = 0;

        // Chunks are collected (newest-read-first, i.e. file-order-last)
        // and joined once at the end with implode(), not repeatedly
        // prepended with string concatenation in the loop — PHP strings
        // are copy-on-write, so "$chunk . $buffer" copies the whole
        // (growing) buffer on every iteration, which is O(n^2) over a deep
        // read just like rescanning the buffer for newlines would be.
        while ($pos > 0 && $newlineCount <= $needed) {
            $read = min($chunkSize, $pos);
            $pos -= $read;
            fseek($handle, $pos);
            $chunk          = fread($handle, $read);
            $newlineCount  += substr_count($chunk, "\n");
            $chunks[]       = $chunk;
        }

        fclose($handle);

        $buffer = implode('', array_reverse($chunks));
        $lines  = array_values(array_filter(
            explode("\n", rtrim($buffer, "\n")),
            static fn (string $line): bool => $line !== ''
        ));
        if ($lines === []) {
            return [];
        }

        return array_slice(array_reverse($lines), $offset, $limit);
    }

    public function cleanupLogs(int $keepDays = 30): void
    {
        $dir     = $this->dir(self::DIR_LOGS);
        $cutoff  = time() - ($keepDays * 86400);

        foreach (glob($dir . '/*.bak') as $file) {
            if (filemtime($file) < $cutoff) {
                @unlink($file);
            }
        }
    }

    /**
     * Lazily gates automatic log cleanup to at most once per
     * self::LOG_CLEANUP_INTERVAL, driven by real log-write traffic instead
     * of a system cron. The marker is touched immediately (before the
     * caller runs cleanup) so a burst of concurrent requests doesn't all
     * see "due" at once — cleanup itself is idempotent, so the rare race
     * where two requests both run it is harmless.
     */
    public function dueForLogCleanup(): bool
    {
        $marker = $this->dir(self::DIR_LOGS) . '/.cleanup_at';
        $last   = @filemtime($marker);

        if ($last !== false && (time() - $last) < self::LOG_CLEANUP_INTERVAL) {
            return false;
        }

        @touch($marker);
        return true;
    }

    // -------------------------------------------------------------------------
    // Path helpers
    // -------------------------------------------------------------------------

    public function basePath(): string
    {
        return $this->basePath;
    }

    public function logsPath(): string
    {
        return $this->dir(self::DIR_LOGS);
    }

    // -------------------------------------------------------------------------
    // Private helpers
    // -------------------------------------------------------------------------

    private function dir(string $sub): string
    {
        return $this->basePath . '/' . $sub;
    }

    private function banFile(string $ip): string
    {
        return $this->dir(self::DIR_BANS) . '/' . $this->safeFilename($ip) . '.json';
    }

    private function violationFile(string $ip): string
    {
        return $this->dir(self::DIR_VIOLATIONS) . '/' . $this->safeFilename($ip) . '.json';
    }

    private function rateFile(string $ip): string
    {
        return $this->dir(self::DIR_RATE) . '/' . $this->safeFilename($ip) . '.json';
    }

    /**
     * Cache keys are hashed rather than sanitized, so the filename is always
     * plain hex: no traversal, and no leading dot that would hide the entry
     * from the glob() used by cleanup.
     */
    private function dnsFile(string $key): string
    {
        return $this->dir(self::DIR_DNS) . '/' . sha1($key) . '.json';
    }

    private function safeFilename(string $ip): string
    {
        return preg_replace('/[^a-zA-Z0-9._\-]/', '_', $ip);
    }

    private function readBan(string $ip): ?array
    {
        return $this->readJson($this->banFile($ip));
    }

    private function writeBan(string $ip, array $data): void
    {
        $this->writeJson($this->banFile($ip), $data);
    }

    private function deleteBan(string $ip): void
    {
        @unlink($this->banFile($ip));
    }

    private function readJson(string $file): ?array
    {
        if (!file_exists($file)) {
            return null;
        }

        $content = file_get_contents($file);
        if ($content === false || $content === '') {
            return null;
        }

        $data = json_decode($content, true);
        return is_array($data) ? $data : null;
    }

    private function writeJson(string $file, array $data): void
    {
        file_put_contents($file, json_encode($data), LOCK_EX);
    }

    /**
     * Reads the violation list behind an already-locked handle and drops
     * entries older than $decayWindow.
     *
     * A file written before keys existed holds only bare timestamps and reads
     * back unchanged. A file written before the decay window existed (an
     * object with count/first/last keys) still self-heals: see parseViolation().
     *
     * @return array<int,array{0:int,1:?string}> [timestamp, key digest|null]
     */
    private function decayedViolations($handle, int $decayWindow): array
    {
        $contents = stream_get_contents($handle);
        $data     = is_string($contents) ? json_decode($contents, true) : null;
        $now      = time();

        if (!is_array($data)) {
            return [];
        }

        $entries = [];

        foreach ($data as $entry) {
            $parsed = $this->parseViolation($entry);

            if ($parsed !== null && ($now - $parsed[0]) < $decayWindow) {
                $entries[] = $parsed;
            }
        }

        return $entries;
    }

    /**
     * One stored violation: a bare timestamp, or "timestamp:key-digest".
     * Anything else — including the 'count' of a pre-decay-window file, which
     * is far smaller than any real timestamp and ages out on the next write —
     * is not a violation.
     *
     * @return array{0:int,1:?string}|null
     */
    private function parseViolation(mixed $entry): ?array
    {
        if (is_int($entry)) {
            return [$entry, null];
        }

        if (is_string($entry) && preg_match('/^(\d+):([0-9a-f]{' . self::KEY_LENGTH . '})$/', $entry, $m)) {
            return [(int) $m[1], $m[2]];
        }

        return null;
    }

    /**
     * @param array<int,array{0:int,1:?string}> $entries
     */
    private function writeViolations($handle, array $entries): void
    {
        $data = array_map(
            fn(array $e) => $e[1] === null ? $e[0] : $e[0] . ':' . $e[1],
            $entries
        );

        rewind($handle);
        ftruncate($handle, 0);
        fwrite($handle, json_encode($data));
        fflush($handle);
    }

    private function ensureDirectories(): void
    {
        foreach ([self::DIR_BANS, self::DIR_RATE, self::DIR_VIOLATIONS, self::DIR_LOGS, self::DIR_DNS] as $sub) {
            $path = $this->dir($sub);
            if (!is_dir($path)) {
                mkdir($path, 0755, true);
            }
        }
    }
}
