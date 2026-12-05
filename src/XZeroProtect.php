<?php

declare(strict_types=1);

namespace Webrium\XZeroProtect;

/**
 * xZeroProtect — Lightweight file-based PHP Firewall
 *
 * @package webrium/xzeroprotect
 * @requires PHP 8.0+
 */
class XZeroProtect
{
    // Modes
    public const MODE_PRODUCTION = 'production';
    public const MODE_LEARNING   = 'learning';   // log only, never block
    public const MODE_OFF        = 'off';

    private static ?self $instance = null;

    // Public sub-components (accessible as $firewall->patterns, etc.)
    public PatternDetector $patterns;
    public IPManager       $ip;
    public RateLimiter     $rateLimit;
    public RuleEngine      $rules;
    public Logger          $logger;
    public ?ApacheBlocker  $apache = null;
    public ?NginxBlocker   $nginx  = null;
    public CrawlerVerifier $crawlers;
    public VisitFilter     $visits;
    public BotDetector     $bots;

    private array   $config;
    private Storage $storage;
    private string  $mode;
    private array   $checks;
    private array   $autoBan;

    // Visitor tracking
    public const TRACK_IMMEDIATE = 'immediate';
    public const TRACK_SHUTDOWN  = 'shutdown';

    private bool      $trackingEnabled  = false;
    private ?\Closure $visitorCallback  = null;
    private string    $trackingWhen     = self::TRACK_IMMEDIATE;
    private array     $trackedStatuses  = [];
    private bool      $includeBots      = false;

    // -------------------------------------------------------------------------
    // Factory / constructor
    // -------------------------------------------------------------------------

    private function __construct(array $config)
    {
        $this->config = $config;
        $this->mode   = $config['mode'] ?? self::MODE_PRODUCTION;
        $this->checks = $config['checks'] ?? [];
        $this->autoBan = $config['auto_ban'] ?? [];

        // Storage
        $storagePath = $config['storage_path'] ?? $this->defaultStoragePath();
        $this->storage = new Storage($storagePath);

        // Sub-components
        $rulesDir          = $config['rules_path'] ?? dirname(__DIR__) . '/rules';
        $this->patterns    = new PatternDetector($rulesDir);
        $this->patterns->treatEmptyAgentAsSuspicious((bool) ($config['empty_user_agent_suspicious'] ?? false));
        if (!empty($config['payload_scan']['exempt_fields'])) {
            $this->patterns->exemptFields((array) $config['payload_scan']['exempt_fields']);
        }
        $this->crawlers    = new CrawlerVerifier($rulesDir, $this->storage, $config['crawler_cache'] ?? []);
        $this->visits      = new VisitFilter($rulesDir, $config['tracking'] ?? []);
        $this->bots        = new BotDetector($rulesDir, (array) ($config['tracking']['bot_agents'] ?? []));
        $this->ip          = new IPManager($this->storage);
        $this->rateLimit   = new RateLimiter(
            $this->storage,
            (int) ($config['rate_limit']['max_requests'] ?? 60),
            (int) ($config['rate_limit']['per_seconds']  ?? 60)
        );
        $this->rules       = new RuleEngine();
        $this->logger      = new Logger(
            $this->storage,
            (bool) ($config['log']['enabled']       ?? true),
            (int)  ($config['log']['max_file_size'] ?? 10),
            (int)  ($config['log']['keep_days']     ?? 30),
            (bool) ($config['log']['auto_cleanup']  ?? true),
            (int)  ($config['log']['max_files']      ?? 5),
            (int)  ($config['log']['per_ip_limit']   ?? 10),
            (int)  ($config['log']['per_ip_window']  ?? 60),
            (int)  ($config['log']['max_per_minute'] ?? 600)
        );

        // Visitor tracking
        $this->setTrackingWhen((string) ($config['tracking']['when'] ?? self::TRACK_IMMEDIATE));
        $this->setTrackedStatuses((array) ($config['tracking']['only_status'] ?? [200]));
        $this->includeBots((bool) ($config['tracking']['include_bots'] ?? false));

        // Whitelisted IPs
        foreach ($config['whitelist']['ips'] ?? [] as $cidr) {
            $this->ip->whitelist($cidr);
        }

        // Apache blocker
        if (!empty($config['apache_blocking'])) {
            $htPath       = $config['htaccess_path'] ?? $this->defaultHtaccessPath();
            $this->apache = new ApacheBlocker($htPath);
            $this->ip->addBlocker($this->apache);
        }

        // nginx blocker
        if (!empty($config['nginx_blocking'])) {
            $denyPath    = $config['nginx_deny_path'] ?? $storagePath . '/nginx-deny.conf';
            $onChange    = $config['nginx_on_change'] ?? null;
            $this->nginx = new NginxBlocker($denyPath, is_callable($onChange) ? $onChange : null);
            $this->ip->addBlocker($this->nginx);

            // nginx refuses to start or reload when an include points at a
            // file that is not there, so it has to exist before the first ban.
            if (!is_file($denyPath)) {
                $this->ip->syncBlockers();
            }
        }
    }

    /**
     * Create and return a new firewall instance.
     * The instance is also stored internally and retrievable via getInstance().
     *
     * @param array $config Override default config values
     */
    public static function init(array $config = []): static
    {
        $defaults = require dirname(__DIR__) . '/config/config.php';
        $merged   = self::mergeConfig($defaults, $config);
        self::$instance = new static($merged);
        return self::$instance;
    }

    /**
     * Retrieve the firewall instance created by init().
     * Use this to access logger, ip manager, etc. from anywhere in your app.
     *
     * @throws \RuntimeException if init() has not been called yet
     */
    public static function getInstance(): static
    {
        if (self::$instance === null) {
            throw new \RuntimeException(
                'xZeroProtect has not been initialized. Call XZeroProtect::init() first.'
            );
        }
        return self::$instance;
    }

    // -------------------------------------------------------------------------
    // Main entry point
    // -------------------------------------------------------------------------

    /**
     * Run all enabled firewall checks against the current request.
     * Call this at the very beginning of your bootstrap file.
     */
    public function run(): void
    {
        if ($this->mode === self::MODE_OFF) {
            return;
        }

        $this->housekeeping();

        $request = new Request($this->config['trusted_proxies'] ?? []);

        // Always pass whitelisted IPs
        if ($this->ip->isWhitelisted($request->ip)) {
            return;
        }

        // Check for whitelisted paths. Matched on segment boundaries, so
        // whitelisting '/health' does not also exempt '/healthcheck-evil'.
        $path = $request->path();

        foreach ($this->config['whitelist']['paths'] ?? [] as $allowedPath) {
            $allowed = rtrim((string) $allowedPath, '/');

            if ($allowed !== '' && ($path === $allowed || str_starts_with($path, $allowed . '/'))) {
                return;
            }
        }

        // 1. Trusted crawler check — bypass all firewall checks
        if ($this->checkEnabled('crawler_check')) {
            if ($this->crawlers->isTrustedCrawler($request->ip, $request->userAgent)) {
                // Verified crawler: exempt from every check below. It is not a
                // person, so the tracker hears about it only when asked to.
                if ($this->includeBots) {
                    $this->recordVisit($request, $this->crawlers->getCrawlerName($request->userAgent));
                }

                return;
            }
        }

        // 2. Banned IP check (always runs regardless of mode)
        if ($this->ip->isBanned($request->ip)) {
            $this->block($request, 'banned_ip', 'IP is banned');
        }

        // 3. Suspicious path
        //
        // Checks run from the most specific signal to the least, and from the
        // cheapest to the most expensive. A request for /backup.sql is hostile
        // on its own; being over the rate limit only means "a lot of requests",
        // which a legitimate page load can also do. Every check ends in
        // block() and exits, so the first one to fire is the only violation the
        // request records. With the rate limit first, a scanner that flooded
        // past it had every probe absorbed as one rate_limit violation per
        // window, and auto_ban never saw the far stronger signal.
        //
        // Path and User-Agent are string comparisons on a few hundred bytes, so
        // they run ahead of the rate limit. Payload scanning and custom rules
        // run after it: their cost grows with the request body, and an address
        // already past the limit is throttled for the price of a counter bump
        // instead of a full scan of everything it sends. A payload attacker is
        // not missed by this — the requests inside the limit are scanned and
        // each one is a violation, so auto_ban's threshold is reached long
        // before the limit is.
        if ($this->checkEnabled('blocked_path')) {
            if ($this->patterns->isSuspiciousPath($request->uri)) {
                $this->handleViolation(
                    $request,
                    'blocked_path',
                    'Suspicious URI: ' . $request->uri,
                    strtolower(PatternDetector::normalize($request->path()))
                );
            }
        }

        // 4. User-Agent
        if ($this->checkEnabled('user_agent')) {
            if ($this->patterns->isSuspiciousAgent($request->userAgent)) {
                $this->handleViolation($request, 'user_agent', 'Suspicious UA: ' . substr($request->userAgent, 0, 100));
            }
        }

        // 5. Rate limiting
        if ($this->checkEnabled('rate_limit')) {
            if ($this->rateLimit->isExceeded($request->ip)) {
                $this->handleViolation($request, 'rate_limit', 'Rate limit exceeded');
            }
        }

        // 6. Payload scanning
        if ($this->checkEnabled('payload')) {
            $exemptFields = $this->patterns->getExemptFields();
            $sources      = (array) ($this->config['payload_scan']['sources'] ?? ['get', 'post', 'cookies', 'raw']);
            $input        = $request->rawInput($exemptFields, $sources);
            $maxBytes     = (int) ($this->config['payload_scan']['max_bytes'] ?? 0);
            $scanned      = PatternDetector::limitInput($input, $maxBytes);

            if ($scanned !== $input) {
                $this->logger->log(
                    'payload_truncated',
                    $request,
                    'Input of ' . strlen($input) . ' bytes scanned partially (max_bytes ' . $maxBytes . ')'
                );
            }

            $label        = $this->patterns->detectPayload($scanned);
            if ($label !== null) {
                $this->handleViolation($request, 'payload', 'Payload match: ' . $label);
            }
        }

        // 7. Custom rules
        if ($this->checkEnabled('custom_rules')) {
            $result = $this->rules->evaluate($request);
            if ($result->isBlock()) {
                $this->handleViolation($request, 'custom_rule', $result->reason);
            } elseif ($result->isLog()) {
                $this->logger->log('custom_rule_log', $request, $result->reason);
            }
        }

        // All checks passed — this is a real visit
        $this->recordVisit($request);
    }

    /**
     * Removes rate-limit and violation files that have expired. They are
     * created one per address and have no other way to go away.
     *
     * Runs on real traffic at most once per interval, so it needs no cron and
     * costs one stat() on every other request. Each pass stops after
     * max_deletes files; if that left some behind, the next request carries on.
     */
    private function housekeeping(): void
    {
        $settings = $this->config['housekeeping'] ?? [];

        if (empty($settings['enabled']) || !$this->storage->dueForHousekeeping((int) ($settings['interval'] ?? 3600))) {
            return;
        }

        $complete = $this->storage->cleanupCounters(
            max($this->rateLimit->getWindow(), 60),
            max((int) ($this->autoBan['violation_window'] ?? 3600), 60),
            (int) ($settings['max_deletes'] ?? 5000)
        );

        if (!$complete) {
            $this->storage->housekeepingUnfinished();
        }
    }

    // -------------------------------------------------------------------------
    // Manual controls
    // -------------------------------------------------------------------------

    /**
     * Enable or disable a specific check.
     * Keys: crawler_check | rate_limit | blocked_path | user_agent | payload | custom_rules
     */
    public function enableCheck(string $check): void
    {
        $this->checks[$check] = true;
    }

    public function disableCheck(string $check): void
    {
        $this->checks[$check] = false;
    }

    public function setMode(string $mode): void
    {
        $this->mode = $mode;
    }

    public function getMode(): string
    {
        return $this->mode;
    }

    public function exemptField(string $fieldName): void
    {
        $this->patterns->exemptField($fieldName);
    }

    public function exemptFields(array $fieldNames): void
    {
        $this->patterns->exemptFields($fieldNames);
    }

    public function getStorage(): Storage
    {
        return $this->storage;
    }

    // -------------------------------------------------------------------------
    // Visitor tracking
    // -------------------------------------------------------------------------

    /**
     * Enable real-visitor tracking.
     *
     * The callback receives a VisitInfo object for every request that passes
     * all firewall checks. Use it to persist visits however you like.
     *
     * Example:
     *   $firewall->enableTracking(function(VisitInfo $visit) {
     *       DB::table('visits')->insert($visit->toArray());
     *   });
     *
     * @param \Closure(VisitInfo): void $callback
     */
    public function enableTracking(\Closure $callback): void
    {
        $this->trackingEnabled = true;
        $this->visitorCallback = $callback;
    }

    public function disableTracking(): void
    {
        $this->trackingEnabled = false;
    }

    public function isTrackingEnabled(): bool
    {
        return $this->trackingEnabled;
    }

    /**
     * When the tracking callback fires.
     *
     * 'immediate' — during run(), before the app has routed anything.
     * 'shutdown'  — once the response is complete, so the HTTP status is known
     *               and setTrackedStatuses() can drop 404s, redirects, and
     *               errors that would otherwise be counted as page visits.
     *
     * Any value other than 'shutdown' means immediate.
     */
    public function setTrackingWhen(string $when): void
    {
        $this->trackingWhen = strtolower(trim($when)) === self::TRACK_SHUTDOWN
            ? self::TRACK_SHUTDOWN
            : self::TRACK_IMMEDIATE;
    }

    public function getTrackingWhen(): string
    {
        return $this->trackingWhen;
    }

    /**
     * Response codes that count as a visit. Only consulted in 'shutdown' mode —
     * during run() nothing has been routed yet, so no status exists.
     *
     * An empty list records the visit whatever the response was.
     *
     * @param array<int,int> $codes
     */
    public function setTrackedStatuses(array $codes): void
    {
        $this->trackedStatuses = array_values(array_unique(array_map('intval', $codes)));
    }

    /** @return array<int,int> */
    public function getTrackedStatuses(): array
    {
        return $this->trackedStatuses;
    }

    /**
     * Whether bots that are not attackers reach the tracking callback.
     *
     * Off (default): only people are tracked. Uptime monitors, HTTP clients and
     * the like are dropped, and verified crawlers never reach the tracker.
     * On: every one of them is passed on, with VisitInfo::$isBot set and the
     * bot's name in VisitInfo::$botName so the callback can tell them apart.
     *
     * Attackers are never tracked either way — they are blocked and logged.
     */
    public function includeBots(bool $include = true): void
    {
        $this->includeBots = $include;
    }

    public function isIncludingBots(): bool
    {
        return $this->includeBots;
    }

    // -------------------------------------------------------------------------
    // Private helpers
    // -------------------------------------------------------------------------

    private function checkEnabled(string $key): bool
    {
        return (bool) ($this->checks[$key] ?? true);
    }

    /**
     * @param string|null $key Counts distinct things instead of repeats: a
     *        violation with a key already on the client's record is blocked
     *        but not counted again. See Storage::incrementViolation().
     */
    private function handleViolation(Request $request, string $type, string $reason, ?string $key = null): void
    {
        $this->logger->log($type, $request, $reason);

        if ($this->mode === self::MODE_LEARNING) {
            return; // log only — never block in learning mode
        }

        // Auto-ban logic
        if (!empty($this->autoBan['enabled'])) {
            $decayWindow = (int) ($this->autoBan['violation_window'] ?? 3600);

            // A single page load can fire far more requests than the rate
            // limit allows — a dashboard's async widgets, a flaky connection
            // retrying, a few browser tabs. Every one of those over-limit
            // requests is still blocked, but only the first per rate-limit
            // window is recorded as a violation, so one legitimate burst
            // cannot by itself accumulate an auto-ban. A scanner that keeps
            // exceeding the limit continuously still racks up one violation
            // every window, same as before.
            $cooldown = $type === 'rate_limit' ? $this->rateLimit->getWindow() : 0;

            $violations = $this->storage->incrementViolation($request->ip, $decayWindow, $cooldown, $key);
            $threshold  = (int) ($this->autoBan['violations_threshold'] ?? 5);

            if ($violations >= $threshold) {
                $duration   = (int) ($this->autoBan['ban_duration'] ?? 86400);
                $permAfter  = (int) ($this->autoBan['permanent_after_bans'] ?? 3);
                $banCount   = $this->storage->getBanCount($request->ip);

                $finalDuration = ($banCount >= $permAfter - 1) ? 0 : $duration;

                // IPManager also brings the .htaccess and nginx files up to
                // date when this makes a ban permanent.
                $this->ip->ban($request->ip, $type . ': ' . $reason, $finalDuration);
                $this->storage->resetViolations($request->ip);

                $this->block($request, $type, 'Auto-banned after ' . $violations . ' violations');
            }
        }

        $this->block($request, $type, $reason);
    }

    /**
     * Terminate the request with the configured block response.
     */
    private function block(Request $request, string $type, string $reason): never
    {
        $code    = (int)    ($this->config['block_response']['code']    ?? 403);
        $message = (string) ($this->config['block_response']['message'] ?? 'Access Denied');

        http_response_code($code);
        header('Content-Type: text/plain; charset=UTF-8');
        echo $message;
        exit;
    }

    /**
     * Fire the visitor-tracking callback (if enabled) for a verified real visit.
     * Errors inside the callback are caught so they never break the main request.
     *
     * @param string|null $crawler Name of the verified crawler, when the caller
     *        already knows the visitor is one. Otherwise the User-Agent is
     *        inspected.
     */
    private function recordVisit(Request $request, ?string $crawler = null): void
    {
        if (!$this->trackingEnabled || $this->visitorCallback === null) {
            return;
        }

        // Passing the firewall makes a request legitimate, not a page view.
        if (!$this->visits->shouldTrack($request)) {
            return;
        }

        $bot = $crawler ?? $this->bots->detect($request->userAgent);

        // A bot that is not an attacker is still not a visitor. It is kept out
        // unless include_bots asks for it — or the filter is off, which means
        // "record everything".
        if ($bot !== null && !$this->includeBots && $this->visits->isEnabled()) {
            return;
        }

        // Built now, dispatched possibly later, so the recorded timestamp is
        // when the visitor arrived rather than when the response finished.
        $visit = new VisitInfo($request, $bot);

        if ($this->trackingWhen === self::TRACK_SHUTDOWN) {
            $this->deferToShutdown(function () use ($visit) {
                $this->dispatchVisit($visit);
            });

            return;
        }

        $this->dispatchVisit($visit);
    }

    /**
     * Hand the visit to the callback, unless the response turned out not to be
     * a page the visitor actually saw.
     */
    private function dispatchVisit(VisitInfo $visit): void
    {
        if ($this->trackingWhen === self::TRACK_SHUTDOWN
            && $this->trackedStatuses !== []
            && !in_array($this->responseStatus(), $this->trackedStatuses, true)
        ) {
            return;
        }

        try {
            ($this->visitorCallback)($visit);
        } catch (\Throwable) {
            // Tracking must never crash the application
        }
    }

    /**
     * Runs $callback after the response is complete. Overridable so the
     * deferred path can be tested without ending the process.
     */
    protected function deferToShutdown(\Closure $callback): void
    {
        register_shutdown_function($callback);
    }

    /**
     * Final HTTP status of the response. Overridable for the same reason;
     * falls back to 200 on SAPIs that do not track one.
     */
    protected function responseStatus(): int
    {
        $code = http_response_code();

        return is_int($code) ? $code : 200;
    }

    private function defaultStoragePath(): string
    {
        return dirname(__DIR__) . '/storage';
    }

    private function defaultHtaccessPath(): string
    {
        return ($_SERVER['DOCUMENT_ROOT'] ?? getcwd()) . '/.htaccess';
    }

    /**
     * Sections are merged key by key so overriding one check leaves the rest
     * alone. Value lists are replaced wholesale, because merging them by index
     * would leave the tail of the default behind — and would make it
     * impossible to clear a list, e.g. 'methods' => [] to accept any method.
     */
    private static function mergeConfig(array $defaults, array $overrides): array
    {
        foreach ($overrides as $key => $value) {
            if (is_array($value)
                && isset($defaults[$key])
                && is_array($defaults[$key])
                && !self::isList($value)
                && !self::isList($defaults[$key])
            ) {
                $defaults[$key] = self::mergeConfig($defaults[$key], $value);
            } else {
                $defaults[$key] = $value;
            }
        }
        return $defaults;
    }

    /**
     * array_is_list() equivalent; this package still supports PHP 8.0.
     */
    private static function isList(array $array): bool
    {
        return $array === [] || array_keys($array) === range(0, count($array) - 1);
    }
}