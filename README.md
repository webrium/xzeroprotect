<div align="center">

<br/>

```
██╗  ██╗███████╗███████╗██████╗  ██████╗ ██████╗ ██████╗  ██████╗ ████████╗███████╗ ██████╗████████╗
╚██╗██╔╝╚══███╔╝██╔════╝██╔══██╗██╔═══██╗██╔══██╗██╔══██╗██╔═══██╗╚══██╔══╝██╔════╝██╔════╝╚══██╔══╝
 ╚███╔╝   ███╔╝ █████╗  ██████╔╝██║   ██║██████╔╝██████╔╝██║   ██║   ██║   █████╗  ██║        ██║   
 ██╔██╗  ███╔╝  ██╔══╝  ██╔══██╗██║   ██║██╔═══╝ ██╔══██╗██║   ██║   ██║   ██╔══╝  ██║        ██║   
██╔╝ ██╗███████╗███████╗██║  ██║╚██████╔╝██║      ██║  ██║╚██████╔╝   ██║   ███████╗╚██████╗   ██║   
╚═╝  ╚═╝╚══════╝╚══════╝╚═╝  ╚═╝ ╚═════╝ ╚═╝     ╚═╝  ╚═╝ ╚═════╝    ╚═╝   ╚══════╝ ╚═════╝   ╚═╝   
```

**A lightweight, file-based PHP firewall for the modern web.**  
No database. No external services. No compromises.

<br/>

[![PHP](https://img.shields.io/badge/PHP-%3E%3D%208.0-8892BF?style=flat-square&logo=php&logoColor=white)](https://php.net)
[![Composer](https://img.shields.io/badge/Composer-webrium%2Fxzeroprotect-885630?style=flat-square&logo=composer&logoColor=white)](https://packagist.org/packages/webrium/xzeroprotect)
[![License](https://img.shields.io/badge/License-MIT-22c55e?style=flat-square)](LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Zero-f59e0b?style=flat-square)]()

<br/>

</div>

---

## Why xZeroProtect?

Every day, bots crawl your application looking for exposed `.env` files, WordPress admin panels, SQL injection vectors, and known CVEs — even if you're not running WordPress. xZeroProtect stops them at the PHP layer with zero external dependencies, no database connection, and a clean API you can tune in minutes.

- **File-based** — everything stored on disk; no MySQL, Redis, or memcached required
- **Zero dependencies** — pure PHP 8.0+, nothing else
- **Composable** — enable, disable, or extend every detection module independently
- **Learning mode** — log threats without blocking, perfect for tuning before going live
- **Apache-aware** — optionally write permanent bans into `.htaccess` so Apache rejects them before PHP even starts

---

## Installation

```bash
composer require webrium/xzeroprotect
```

---

## Quick Start

Add these two lines at the very top of your `index.php` or bootstrap file:

```php
<?php
require 'vendor/autoload.php';

use Webrium\XZeroProtect\XZeroProtect;

XZeroProtect::init()->run();
```

That's it. Default rules are active immediately.

> **Note:** `init()` stores the instance internally. You can retrieve it from anywhere in your application using `XZeroProtect::getInstance()` — no need to pass `$firewall` around.

---

## Configuration

Every option has a sensible default. Override only what you need:

```php
$firewall = XZeroProtect::init([

    // 'production' → block & log  |  'learning' → log only  |  'off' → disabled
    'mode'         => 'production',

    // Where ban files, rate data, and logs are stored
    'storage_path' => __DIR__ . '/storage/firewall',

    // --- Rate limiting ---
    'rate_limit' => [
        'enabled'      => true,
        'max_requests' => 60,   // requests per window
        'per_seconds'  => 60,   // window size in seconds
    ],

    // --- Payload scanning ---
    'payload_scan' => [
        'max_bytes' => 1048576,  // most input read per request (0 = no cap)
    ],

    // --- Automatic banning ---
    'auto_ban' => [
        'enabled'              => true,
        'violations_threshold' => 10,     // violations within violation_window before a ban
        'violation_window'     => 3600,   // rolling window (seconds) violations are counted in
        'ban_duration'         => 86400,  // ban length in seconds (24 h)
        'permanent_after_bans' => 3,      // escalate to permanent after N bans
    ],

    // --- Apache integration ---
    'apache_blocking' => false,
    'htaccess_path'   => __DIR__ . '/.htaccess',

    // --- nginx integration (see "nginx Integration") ---
    'nginx_blocking'  => false,
    'nginx_deny_path' => null,   // null = nginx-deny.conf inside storage_path
    'nginx_on_change' => null,   // function (array $ips): void — trigger a reload

    // --- Reverse proxies / CDNs (e.g. Cloudflare, Nginx, load balancers) ---
    // Leave empty to always use REMOTE_ADDR (safest if the server is
    // reachable directly). Add proxy IPs/CIDRs to read the real client IP
    // from CF-Connecting-IP / True-Client-IP / X-Real-IP / X-Forwarded-For
    // when the request comes from one of these proxies. Use ['*'] to trust
    // these headers regardless of REMOTE_ADDR (only if the server is NOT
    // directly reachable).
    'trusted_proxies' => [],

    // --- Always-allow list ---
    'whitelist' => [
        'ips'   => ['127.0.0.1', '10.0.0.0/8'],
        'paths' => ['/health', '/ping'],
    ],

    // --- Response sent to blocked clients ---
    'block_response' => [
        'code'    => 403,
        'message' => 'Access Denied',
    ],

    // --- Toggle individual detection modules ---
    'checks' => [
        'crawler_check' => true,   // exempt verified crawlers from all checks
        'rate_limit'    => true,
        'blocked_path'  => true,
        'user_agent'    => true,
        'payload'       => true,
        'custom_rules'  => true,
    ],

    // --- Log settings ---
    'log' => [
        'enabled'        => true,
        'max_file_size'  => 10,   // MB — auto-rotated when exceeded
        'max_files'      => 5,    // rotated files kept, oldest deleted first (0 = keep all)
        'keep_days'      => 30,
        'auto_cleanup'   => true, // sweep expired .bak files on real traffic, no cron needed
        'per_ip_limit'   => 10,   // lines per IP and violation type per per_ip_window (0 = no limit)
        'per_ip_window'  => 60,   // seconds
        'max_per_minute' => 600,  // lines per minute across all addresses (0 = no limit)
    ],

    // --- Housekeeping: sweep expired per-address counter files ---
    'housekeeping' => [
        'enabled'     => true,
        'interval'    => 3600,   // seconds between sweeps
        'max_deletes' => 5000,   // files removed per sweep
    ],

]);

$firewall->run();
```

---

## Detection Modules

> ### Accuracy comes first
>
> A false positive costs more than a false negative. A missed probe gets a `404` from your router; a wrongly blocked visitor gets a `403`, and with `auto_ban` on, loses access for a day — on a carrier NAT, so do thousands of other people.
>
> Two rules follow from that, and they are enforced by `tests/DetectionAccuracyTest.php`:
>
> - **Paths are matched per segment, and the query string is never examined.** `wp-admin` matches `/wp-admin/setup-config.php`, not `/posts/how-i-left-wp-admin-behind`. `/search?q=wordpress` is a site search, not an attack.
> - **Payload patterns must require syntax that prose does not contain.** These run against comment boxes and support tickets. `SELECT … FROM` is also "Select a plan from the list", `#` is also a markdown heading and the C# language, and a link ending in `.html` is a link.
>
> Ordinary English words are not safe pattern entries even as whole segments, so `administrator`, `wordpress`, `drupal` and bare `changelog` are **not** in the defaults. Add them if they cannot be pages on your site.

### Path Detection

Blocks requests targeting sensitive or non-existent paths. Because a modern routed PHP app has no `.php` files in the URL, you can add that pattern to immediately reject the flood of `index.php?id=` scanner probes.

Patterns are matched against path segments:

| Pattern form | Matches | Does not match |
|---|---|---|
| `wp-admin` | `/wp-admin/`, `/wp-admin/x.php`, `/blog/wp-admin` | `/posts/leaving-wp-admin` |
| `phpinfo` | `/phpinfo.php` | `/posts/reading-phpinfo-output` |
| `.env` | `/.env`, `/config/.env`, `/.env.bak` | `/posts/dotenv-guide` |
| `../`, `%2e%2e` | anywhere in the URI — always hostile | — |

Percent-encoding is decoded until stable first, so `/wp-admin%2Fsetup.php` and `..%252f..%252f` are matched in their decoded form.

```php
// Add individual patterns
$firewall->patterns->addPath('.php');
$firewall->patterns->addPath('/control-panel');

// Add many at once
$firewall->patterns->addPaths(['.asp', '.jsp', '/backup', '/staging']);

// Remove a default pattern you want to allow
$firewall->patterns->removePath('xmlrpc');
```

<details>
<summary>View all default blocked paths</summary>

| Category | Patterns |
|----------|----------|
| CMS panels | `wp-admin`, `wp-login`, `wp-config`, `xmlrpc`, `administrator`, `typo3` |
| Config exposure | `.env`, `.git`, `.svn`, `.htaccess`, `.htpasswd`, `web.config` |
| DB tools | `phpmyadmin`, `pma`, `adminer`, `dbadmin` |
| Dangerous files | `.sql`, `.bak`, `.backup`, `.old`, `dump.sql` |
| Path traversal | `../`, `..%2f`, `%2e%2e` |
| Web shells | `shell.php`, `c99.php`, `r57.php`, `webshell` |
| Script extensions | `.asp`, `.aspx`, `.jsp`, `.cfm`, `.cgi` |
| Info disclosure | `phpinfo`, `server-status`, `server-info` |
| Install artifacts | `setup.php`, `install.php`, `readme.html` |

> **Note:** `.php` is **not** blocked by default to avoid false positives on applications that serve raw PHP files. Add it explicitly if your app uses modern routing: `$firewall->patterns->addPath('.php')`

</details>

---

### User-Agent Detection

Identifies and blocks known scanner, brute-force, and exploit tool signatures.

An **empty User-Agent is allowed by default**. Feed readers, uptime probes, and some proxies send none; an absent UA is unusual, not hostile, and counting it as a violation fed `auto_ban` with legitimate clients. Enable it only if every client of your app is known to send one:

```php
XZeroProtect::init(['empty_user_agent_suspicious' => true]);
```

```php
$firewall->patterns->addAgent('custom-bad-bot');
$firewall->patterns->removeAgent('curl'); // allow curl if your API clients use it
```

<details>
<summary>View default blocked agents</summary>

`sqlmap` · `nikto` · `nessus` · `acunetix` · `netsparker` · `masscan` · `nmap` · `zgrab` · `dirbuster` · `gobuster` · `feroxbuster` · `wfuzz` · `ffuf` · `hydra` · `metasploit` · `libwww-perl` · and more

> **Note:** Semrush and Ahrefs are legitimate SEO audit tools, not attack tools, so they are not hard-blocked by default. They are not on the trusted-crawler list either, so their traffic still passes through normal rate limiting. Block them yourself if you don't want that traffic: `$firewall->patterns->addAgent('semrushbot');`

> **Note:** `curl`, `wget`, `python-requests`, and `go-http-client` are **not** blocked by default because they are also used by legitimate API clients. Add them explicitly if needed:
> ```php
> $firewall->patterns->addAgent('curl/');
> $firewall->patterns->addAgent('wget/');
> $firewall->patterns->addAgent('python-requests');
> $firewall->patterns->addAgent('go-http-client');
> ```

</details>

---

### Payload Detection

Scans GET parameters, POST body, raw input, and cookies for attack signatures using compiled regular expressions. Input is percent-decoded until stable before matching, so double-encoded payloads are seen in their decoded form.

**Scan size cap.** Scanning costs about as much as the input is long — roughly 30 ms per megabyte — so one very large request would otherwise cost far more than a small one. Input longer than `payload_scan.max_bytes` (default **1 MB**, matching nginx's default body limit) is read at its start and its last 64 KB; only the middle goes unread. The end is kept on purpose: padding the start of a body is the obvious way past a capped scan. A request that was read partially is written to the log as `payload_truncated`, so you can see how often it happens. The cap never blocks anything by itself — a large, clean body passes.

```php
'payload_scan' => [
    'max_bytes' => 2 * 1024 * 1024,  // read more per request
    // 'max_bytes' => 0,             // no cap — scan everything
],
```

A payload placed in the unread middle of an input longer than the cap is not detected. Raise the cap, or set it to `0`, if your application accepts large bodies and you would rather pay for the scan.

**Known limitation:** HTML-entity obfuscation inside an attribute (`<body background="javascript&colon;">`) is not detected. Decoding entities before matching would flag any prose that merely quotes HTML, which costs more than this bypass does — output escaping, not the firewall, is the defence against stored XSS.

```php
// Add a custom pattern
$firewall->patterns->addPayload('/CUSTOM_EXPLOIT/i', 'my_label');

// Remove a built-in pattern
$firewall->patterns->removePayload('sqli_union');
```

<details>
<summary>View default payload rules</summary>

| Label | Detects |
|-------|---------|
| `sqli_union` | `UNION [ALL] SELECT` |
| `sqli_select` | `SELECT ... FROM` |
| `sqli_drop` | `DROP TABLE/DATABASE` |
| `sqli_sleep` | `SLEEP(n)` time-based blind |
| `sqli_benchmark` | `BENCHMARK(...)` |
| `sqli_comment` | `--`, `#`, `/* */` injection comments |
| `xss_script` | `<script` tags |
| `xss_onerror` | Inline event handlers (`onerror=`, `onclick=`, ...) |
| `xss_javascript` | `javascript:` protocol |
| `traversal` | `../` path traversal |
| `php_exec` | `system()`, `exec()`, `shell_exec()`, ... |
| `php_eval` | `eval(base64_decode(...))` |
| `lfi` | `/etc/passwd`, `/etc/shadow` |
| `rfi` | Remote file inclusion URLs |
| `cmd_injection` | Shell metacharacters + commands |

</details>

---

### Rate Limiting

Sliding-window counter stored per-IP on disk. No Redis required.

```php
$firewall = XZeroProtect::init([
    'rate_limit' => [
        'max_requests' => 30,
        'per_seconds'  => 10,
    ],
]);
```

Every request past the limit is still blocked — that part is unconditional. But a real page load can fire far more requests than the limit in one burst: a dashboard's async widgets, a flaky connection retrying, a few open tabs. A single such burst is not an attack, so it is recorded as **at most one** `auto_ban` violation per rate-limit window, no matter how many individual requests overflowed it. A client that keeps exceeding the limit across many separate windows — the thing `auto_ban` exists to catch — still racks up one violation per window and is banned once `violations_threshold` is reached.

**Suspicious paths are counted once each.** Asking for ten *different* sensitive files (`/backup.sql`, `/db.sql`, `/.env`, …) is a sweep and reaches the threshold; asking for the *same* one ten times is a misconfigured client, a monitor or a stale bookmark, and does not. The repeat is still blocked every time — it just stops adding up to a ban. Paths are compared decoded, lower-cased and without the query string, so `/Backup.SQL?a=1` and `/backup.sql` are one path. A scanner that sticks to a handful of paths is therefore throttled by the rate limit rather than banned for them. Payload, User-Agent and rate-limit violations are counted as before.

Violations also decay: only those within the rolling `violation_window` (default 1h) count toward the threshold, so an old, one-off blip does not sit on a client's record forever.

**Check order.** A request is checked against the most specific, cheapest signal first: suspicious path, then User-Agent, then the rate limit, then payload, then your custom rules. Each check ends the request, so the first one to fire is the only violation it records. A scanner flooding past the limit therefore still earns a `blocked_path` violation for every probe, instead of having them all absorbed into one `rate_limit` violation per window — asking for `/backup.sql` is hostile at any rate, while being over the limit only says "a lot of requests", which a legitimate page load can also do.

Payload scanning and custom rules cost in proportion to the request body, so they run after the rate limit: an address already past it is throttled for the price of a counter instead of a full scan of everything it sends. A payload attacker is not missed — the requests inside the limit are scanned, and each one is a violation, so the ban threshold is reached long before the limit is.

---

## Crawler Detection

Trusted web crawlers (Googlebot, Bingbot, and others) are identified and exempted from all firewall checks — including rate limiting and auto-ban. This prevents legitimate bots from being accidentally blocked.

For crawlers like Googlebot and Bingbot, identity is confirmed via **double-DNS verification** before granting trust:

1. Resolve the visitor IP to a hostname via reverse DNS
2. Confirm the hostname ends with the expected suffix (e.g. `.googlebot.com`)
3. Re-resolve that hostname back to an IP
4. Confirm the re-resolved IP matches the original visitor IP

This is the verification method recommended by Google and Bing in their official documentation. Anyone can fake a User-Agent — DNS cannot be faked.

Social crawlers (Twitterbot, LinkedInBot, Slackbot, etc.) are trusted by User-Agent only, as they do not publish verifiable IP ranges or rDNS suffixes.

AI/LLM crawlers and assistants (GPTBot, ChatGPT-User, OAI-SearchBot, ClaudeBot, Claude-User, Claude-SearchBot, PerplexityBot, Perplexity-User, CCBot, Amazonbot, anthropic-ai) are trusted the same way, by User-Agent only, since none of those vendors document a reverse-DNS suffix. The ones that fetch a page for a person asking a question (ChatGPT-User, Claude-User, Perplexity-User, Google's Gemini fetchers) are in the list on purpose: rate-limiting them costs your site a citation. Google-Extended and Applebot-Extended run on Google's and Apple's existing crawler infrastructure respectively, so they get the same double-DNS verification as Googlebot and Applebot.

### Verification caching

Double-DNS verification costs two blocking network round-trips — measured at **~770 ms** for a real Googlebot hit, during which a PHP worker does nothing but wait. Under a heavy crawl that adds up to hours of blocked workers, and a flood of spoofed `Googlebot` User-Agents becomes a cheap way to pin every worker you have.

Verdicts are therefore cached on disk, keyed by IP + expected rDNS suffix:

```
request 1:  770.74 ms   ← resolved
request 2:    0.06 ms   ← cached
request 3:    0.01 ms
```

Failed verifications get the shorter `negative_ttl`, so a transient resolver outage cannot lock a legitimate crawler out for a full day, while repeated spoofed User-Agents are still absorbed.

```php
$firewall = XZeroProtect::init([
    'crawler_cache' => [
        'enabled'      => true,
        'ttl'          => 86400,   // verified crawler (24h)
        'negative_ttl' => 3600,    // failed verification (1h)
    ],
]);

$firewall->crawlers->clearCache();        // after editing the crawler list
$firewall->crawlers->cleanupCache();      // drop expired entries — safe for cron
$firewall->crawlers->isCachePersistent(); // bool
```

A cache that cannot be written degrades into extra DNS lookups, never into a failed request.

```php
// Add a custom trusted crawler
$firewall->crawlers->addCrawler(
    name: 'MyCrawler',
    uaContains: 'mycrawlerbot',
    verifyRdns: false
);

// Remove a crawler from the trusted list
$firewall->crawlers->removeCrawler('Googlebot');

// Disable crawler detection entirely
$firewall->disableCheck('crawler_check');
```

<details>
<summary>View default trusted crawlers</summary>

| Crawler | UA contains | DNS verified |
|---------|-------------|:------------:|
| Googlebot | `googlebot` | ✅ `.googlebot.com` |
| Google Other | `google` | ✅ `.google.com` |
| Bingbot | `bingbot` | ✅ `.search.msn.com` |
| Yahoo Slurp | `yahoo! slurp` | ✅ `.crawl.yahoo.net` |
| DuckDuckBot | `duckduckbot` | — |
| Yandex | `yandexbot` | ✅ `.yandex.com` |
| Baidu | `baiduspider` | ✅ `.baidu.com` |
| Applebot | `applebot` | ✅ `.applebot.apple.com` |
| Applebot-Extended | `applebot-extended` | ✅ `.applebot.apple.com` |
| Google-Extended | `google-extended` | ✅ `.google.com` |
| Facebook | `facebookexternalhit` | ✅ `.facebook.com` |
| Twitterbot | `twitterbot` | — |
| LinkedInBot | `linkedinbot` | — |
| WhatsApp | `whatsapp` | — |
| Telegram | `telegrambot` | — |
| Slackbot | `slackbot` | — |
| Discordbot | `discordbot` | — |
| GPTBot (OpenAI) | `gptbot` | — |
| ChatGPT-User (OpenAI) | `chatgpt-user` | — |
| OAI-SearchBot (OpenAI) | `oai-searchbot` | — |
| OAI-AdsBot (OpenAI) | `oai-adsbot` | — |
| ClaudeBot (Anthropic) | `claudebot` | — |
| Claude-User (Anthropic) | `claude-user` | — |
| Claude-SearchBot (Anthropic) | `claude-searchbot` | — |
| Perplexity-User | `perplexity-user` | — |
| Google Gemini Notebook | `google-gemininotebook` | — |
| Google Notebook (old NotebookLM token) | `google-notebooklm` | — |
| Google-Agent | `google-agent` | — |
| anthropic-ai | `anthropic-ai` | — |
| PerplexityBot | `perplexitybot` | — |
| CCBot (Common Crawl) | `ccbot` | — |
| Amazonbot | `amazonbot` | — |
| Uptimerobot | `uptimerobot` | — |
| Pingdom | `pingdom` | — |

</details>

---

## IP Management

```php
// Temporary ban (24 h default)
$firewall->ip->ban('1.2.3.4');
$firewall->ip->ban('1.2.3.4', reason: 'manual review', duration: 3600);

// Permanent ban
$firewall->ip->banPermanent('1.2.3.4', reason: 'confirmed attacker');

// Remove a ban
$firewall->ip->unban('1.2.3.4');

// Inspect
$firewall->ip->isBanned('1.2.3.4');    // bool
$firewall->ip->getBanInfo('1.2.3.4');  // array|null  { ip, reason, banned_at, expires, bans_count }
$firewall->ip->getAllBans();            // array of all active bans

// Whitelist — supports exact IPs and CIDR notation (IPv4 & IPv6)
$firewall->ip->whitelist('10.0.0.0/8');
$firewall->ip->whitelist('2001:db8::/32');
```

Every way of banning goes through `$firewall->ip` — auto-ban included — and it is also what keeps the web server in step. Whenever the set of **permanent** bans changes, each registered blocker ([Apache](#apache-integration), [nginx](#nginx-integration), or your own) is handed the complete list and writes it to its own medium. You never sync by hand after `banPermanent()` or `unban()`.

- **Permanent bans only reach a blocker.** A temporary ban expires on its own, and a file that is rewritten only when a ban changes cannot take its entry back out at that moment. Temporary bans are enforced by PHP, which also keeps the count that turns repeat offenders into permanent bans.
- **Whitelisted addresses are never handed to a blocker.** A blocker acts before PHP does and would lock out an address the whitelist exists to protect.
- **IPv6 has one spelling.** `2001:db8::1` and `2001:0DB8:0:0:0:0:0:1` are the same host and are treated as one ban, one rate counter and one whitelist entry.
- **A failing blocker never breaks a ban** or the other blockers.

To bring the blockers up to date by hand — after restoring the storage directory from a backup, say:

```php
$firewall->ip->syncBlockers();
```

<details>
<summary>Writing your own blocker</summary>

A blocker is anything that can hold a list of addresses somewhere outside PHP — an `ipset`, a cloud firewall's API, a reverse proxy's deny list. It implements one method and is handed the complete list every time, never a delta, so a missed call repairs itself on the next one:

```php
use Webrium\XZeroProtect\BlockerInterface;

class IpsetBlocker implements BlockerInterface
{
    public function sync(array $ips): bool
    {
        // make the set hold exactly $ips; true if something was written
    }
}

$firewall->ip->addBlocker(new IpsetBlocker());
```

Registering writes nothing — it happens on every request — so call `$firewall->ip->syncBlockers()` once to fill a new blocker.

</details>

---

## Custom Rules

Register your own logic as first-class firewall rules with full access to the request object.

```php
use Webrium\XZeroProtect\RuleResult;

// Block requests with a .php extension (for fully-routed apps)
$firewall->rules->add('no-php-extension', function ($request) {
    if (str_ends_with($request->path(), '.php')) {
        return RuleResult::block('PHP extension not valid on this server');
    }
    return RuleResult::pass();
});

// Log suspicious POST requests without logging a violation
$firewall->rules->add('post-no-referer', function ($request) {
    if ($request->method === 'POST' && empty($request->referer)) {
        return RuleResult::log('POST without Referer header');
    }
    return RuleResult::pass();
}, priority: 10);  // lower = runs first

// Manage rules at runtime
$firewall->rules->disable('no-php-extension');
$firewall->rules->enable('no-php-extension');
$firewall->rules->remove('no-php-extension');
```

**`RuleResult` options:**

| Method | Effect |
|--------|--------|
| `RuleResult::pass()` | Allow the request, continue checking |
| `RuleResult::block(reason: '...')` | Block immediately and log |
| `RuleResult::log(reason: '...')` | Log without blocking |

---

## Apache Integration

When `apache_blocking` is enabled, permanently banned IPs are written to `.htaccess`, and kept in step with every permanent ban made or lifted (see [IP Management](#ip-management)). Apache drops those connections before PHP starts — zero PHP overhead for known bad actors. Temporary bans are not written: they expire on their own, which a static file cannot follow.

```php
$firewall = XZeroProtect::init([
    'apache_blocking' => true,
    'htaccess_path'   => __DIR__ . '/.htaccess',
]);

// Rewrite .htaccess from the current permanent bans (normally automatic)
$firewall->ip->syncBlockers();

// Block/unblock a single IP in .htaccess only
$firewall->apache->block('5.6.7.8');
$firewall->apache->unblock('5.6.7.8');
```

Generated `.htaccess` block:

```apache
# xZeroProtect:start
# Auto-generated by xZeroProtect — do not edit this block manually
<RequireAll>
    Require all granted
    Require not ip 1.2.3.4
    Require not ip 5.6.7.8
</RequireAll>
# xZeroProtect:end
```

---

## nginx Integration

nginx has no `.htaccess`, so there is nothing to write into per request. With `nginx_blocking` on, permanently banned IPs are written to a file of `deny` directives instead, and you include that file once from your nginx config. nginx then refuses those addresses before PHP starts.

```php
$firewall = XZeroProtect::init([
    'nginx_blocking'  => true,
    'nginx_deny_path' => '/etc/nginx/xzeroprotect/deny.conf',  // PHP must be able to write this directory
    'nginx_on_change' => function (array $ips): void {
        // Called after the file actually changed. Trigger a reload here.
    },
]);
```

```nginx
server {
    include /etc/nginx/xzeroprotect/*.conf;
    # ...
}
```

The generated file:

```nginx
# xZeroProtect:start
# Auto-generated by xZeroProtect — do not edit this file manually
# Include it from an http, server or location block, then reload nginx
deny 1.2.3.4;
deny 2001:db8::/32;
# xZeroProtect:end
```

Things that differ from Apache:

- **nginx reads the file only on start or reload.** A new ban is enforced by nginx after the next reload; until then the request reaches PHP, where the ban is enforced as before. `nginx_on_change` is the hook for the reload. The package never runs a command itself — PHP normally does not run as a user allowed to reload nginx — so how you trigger it (a root-owned watcher, a `sudoers` rule for `nginx -s reload`, …) is up to you. The hook runs only when the set of bans really changed, so it is once per new permanent ban, not once per request.
- **Only permanent bans are written.** The file is rewritten when a ban changes, not when one expires, so an entry for a temporary ban would outlive it. Temporary bans are enforced by PHP alone.
- **The file follows every permanent ban by itself** — auto-ban, `$firewall->ip->banPermanent()` and `unban()` alike.
- **Include it with a wildcard, as above.** nginx refuses to start when an exact `include` path does not exist — and while nginx is down, no request can reach PHP to create the file. A wildcard that matches nothing is not an error, so nginx starts before the first ban, and picks the file up on the next reload. Give the file a directory of its own so the wildcard matches nothing else; the temporary file used to replace it atomically ends in `.tmp`, so the wildcard never sees a half-written one. If you prefer an exact path, create the file once (`touch`) before adding the `include`.
- **PHP has to be able to write that directory.** The file is created on the first request even when no IP is banned.
- **Only valid IP addresses and CIDR ranges are written.** Each entry becomes a line of nginx configuration, so anything else is dropped rather than risk an injected directive. The file is replaced atomically, so a reload never reads half of it.

```php
$firewall->nginx->block('5.6.7.8');     // add one address to the file only
$firewall->nginx->unblock('5.6.7.8');   // remove one
$firewall->ip->syncBlockers();           // rewrite from the current permanent bans
```

---

## Logging

```php
// Read the most recent attack entries (newest first)
$logs = $firewall->logger->recent(limit: 100);

// Page further back without loading the whole file
$logs = $firewall->logger->recent(limit: 100, offset: 100);

// Total lines currently in the active log — for building pagination
// without reading (or parsing) every line
$total = $firewall->logger->total();

// Force a cleanup of rotated backups older than keep_days right now
$firewall->logger->cleanup();
```

`recent()` reads backward from the end of the log file in chunks (like
`tail -n`), so cost scales with how far back a page reaches, not with total
file size — reading the newest 100 lines out of a 10MB log doesn't load the
10MB.

Rotated `.bak` backups (see `max_file_size` above) are swept once they're
older than `keep_days`. This runs on its own — no system cron needed:
`log.auto_cleanup` (default `true`) checks on real log-write traffic,
gated to at most once a day, so it adds no meaningful cost to the
(already rare) attack-logging path. Set it to `false` only if you already
run your own cleanup (cron, logrotate, ...).

### Log volume

An attack can write a log line per request, and on a small host that fills the disk long before anyone reads the log — the log becomes part of the attack. So its volume is bounded, and when a limit bites it is the surplus or the oldest that is given up, never the server's room to run. **Blocking is not affected:** every request is still blocked and still counts toward a ban; only what is written down is limited.

| Limit | Default | What it does |
|-------|---------|--------------|
| `per_ip_limit` / `per_ip_window` | 10 lines / 60 s | One address writes at most this many lines **per violation type**. The next line it is allowed carries `[+N similar lines left out]`, so the count is not lost. |
| `max_per_minute` | 600 | Lines per minute across all addresses — what is left when thousands of addresses each write a few. A line from an address already over its own limit does not use any of it. |
| `max_files` | 5 | Rotated `.bak` files kept; the oldest are deleted first. |

With the defaults the log directory cannot exceed `(max_files + 1) × max_file_size` = **60 MB**, whatever the attack. Replaying a real 5,201-line attack log from 419 addresses wrote 773 lines (169 KB instead of 1 MB) with the per-address limit alone, and at most 600 with the default minute budget. A limit of `0` turns that limit off.

Rotated files are named so that two rotations inside one second cannot overwrite each other.

#### Counter files

The rate limiter and the violation counter keep one small file per address. Once their window has passed they count for nothing, but nothing used to remove them: a site scanned for long enough ended up with a file — a disk block and an inode — for every address that ever asked. Expired ones are now swept on real traffic, at most once per `housekeeping.interval`, `max_deletes` files at a time so no request pays for a backlog. A file past its window is indistinguishable from no file, so sweeping changes nothing a request can see. Set `housekeeping.enabled` to `false` if you clean the storage directory yourself.

### Accessing the firewall from outside bootstrap

Because `init()` stores the instance as a singleton, you can retrieve it from any controller, admin panel, or CLI script without passing `$firewall` as a variable:

```php
use Webrium\XZeroProtect\XZeroProtect;

// In bootstrap / index.php
XZeroProtect::init()->run();

// ---

// In any other file (e.g. admin panel, dashboard controller)
$firewall = XZeroProtect::getInstance();

$logs    = $firewall->logger->recent(limit: 100);
$bans    = $firewall->ip->getAllBans();
$isBanned = $firewall->ip->isBanned('1.2.3.4');
```

If `getInstance()` is called before `init()`, it throws a clear `RuntimeException`:

```
xZeroProtect has not been initialized. Call XZeroProtect::init() first.
```

Log entries are plain-text, one per line:

```
2024-11-15 14:32:01 | ip=185.220.101.5 | type=sqli_union | uri=/search?q=1+UNION+SELECT | reason=Payload match: sqli_union | ua=sqlmap/1.7
```

---

## Disabling Individual Checks

```php
// At init time
XZeroProtect::init([
    'checks' => [
        'user_agent' => false,  // disable UA checking for this app
    ],
]);

// Or at runtime
$firewall->disableCheck('user_agent');
$firewall->enableCheck('user_agent');
```

Available check keys: `crawler_check` · `rate_limit` · `blocked_path` · `user_agent` · `payload` · `custom_rules`

---

## Learning Mode

Deploy in learning mode first. All attacks are logged but nothing is blocked. Review the logs, tune your rules, then switch to production.

```php
// During tuning
XZeroProtect::init(['mode' => 'learning'])->run();

// Once satisfied
XZeroProtect::init(['mode' => 'production'])->run();
```

---

## Visitor Tracking

After all firewall checks pass, xZeroProtect can record verified real visits — scanners and suspicious requests are already blocked before this runs, and bots that are not attackers (uptime monitors, HTTP clients, crawlers) are kept out unless you ask for them. See [Bot Detection](#bot-detection).

Tracking is **opt-in** and **disabled by default**. Enable it by passing a closure to `enableTracking()` before calling `run()`. The closure receives a `VisitInfo` object; how you store the data is entirely up to you.

```php
use Webrium\XZeroProtect\XZeroProtect;
use Webrium\XZeroProtect\VisitInfo;

$firewall = XZeroProtect::init();

$firewall->enableTracking(function (VisitInfo $visit) {
    // Store in your database however you like
    $pdo->prepare("
        INSERT INTO visits
            (ip, path, method, referer, user_agent,
             browser, browser_version, os, os_version,
             device_type, fingerprint, visited_at)
        VALUES
            (:ip, :path, :method, :referer, :user_agent,
             :browser, :browser_ver, :os, :os_ver,
             :device_type, :fingerprint, :visited_at)
    ")->execute([
        ':ip'          => $visit->ip,
        ':path'        => $visit->path,
        ':method'      => $visit->method,
        ':referer'     => $visit->referer,
        ':user_agent'  => $visit->userAgent,
        ':browser'     => $visit->device->browser,
        ':browser_ver' => $visit->device->browserVersion,
        ':os'          => $visit->device->os,
        ':os_ver'      => $visit->device->osVersion,
        ':device_type' => $visit->device->type,
        ':fingerprint' => $visit->fingerprint,
        ':visited_at'  => $visit->date(),
    ]);
});

$firewall->run();
```

### VisitInfo properties

| Property | Type | Description |
|----------|------|-------------|
| `$visit->ip` | `string` | Visitor IP address |
| `$visit->uri` | `string` | Full URI including query string |
| `$visit->path` | `string` | URI path without query string |
| `$visit->method` | `string` | HTTP method (`GET`, `POST`, ...) |
| `$visit->userAgent` | `string` | Raw User-Agent header |
| `$visit->referer` | `string` | HTTP Referer header |
| `$visit->timestamp` | `int` | Unix timestamp |
| `$visit->fingerprint` | `string` | SHA-256 unique visitor identifier (see below) |
| `$visit->device` | `DeviceInfo` | Parsed browser, OS, and device type |
| `$visit->isBot` | `bool` | `true` for a bot that is not an attacker — see [Bot Detection](#bot-detection) |
| `$visit->botName` | `?string` | `'Pulsetic'`, `'OpenAI GPTBot'`, `'curl'`, … — `null` for a person |
| `$visit->date()` | `string` | Formatted timestamp — default `Y-m-d H:i:s` |
| `$visit->toArray()` | `array` | All fields as a flat array, ready for DB insert |

### DeviceInfo properties

Accessible via `$visit->device`:

| Property | Type | Example |
|----------|------|---------|
| `->browser` | `string` | `Chrome`, `Firefox`, `Safari`, `Edge`, `Opera` |
| `->browserVersion` | `string` | `124.0.0.0` |
| `->os` | `string` | `Windows`, `macOS`, `Android`, `iOS`, `Linux` |
| `->osVersion` | `string` | `10/11`, `17.0`, `13` |
| `->type` | `string` | `desktop`, `mobile`, `tablet` |
| `->isDesktop` | `bool` | `true` / `false` |
| `->isMobile` | `bool` | `true` / `false` |
| `->isTablet` | `bool` | `true` / `false` |

### Unique visitor fingerprinting

`$visit->fingerprint` is a **SHA-256 hash** of the visitor's IP, User-Agent, and the current date. This means:

- The same visitor on the same day always gets the **same fingerprint** — useful for deduplicating page hits into unique daily visits.
- The fingerprint **resets the next day** — no long-term tracking.
- The raw IP is **never stored in the fingerprint** — it cannot be reversed.

```php
// Count only unique visitors per day
$firewall->enableTracking(function (VisitInfo $visit) use ($pdo) {
    $exists = $pdo->prepare("SELECT 1 FROM visits WHERE fingerprint = ? AND DATE(visited_at) = CURDATE()")
                  ->execute([$visit->fingerprint]);
    if (!$exists->fetchColumn()) {
        // First visit of the day for this visitor
        $pdo->prepare("INSERT INTO visits ...")->execute($visit->toArray());
    }
});
```

### Manage tracking at runtime

```php
$firewall->disableTracking();
$firewall->isTrackingEnabled(); // bool
```

---

## Bot Detection

Passing the firewall means a request is not an attack — it does not mean a person sent it. Uptime monitors, HTTP clients, link-preview fetchers, and search and AI crawlers are harmless, but counting them as visitors fills your statistics with a service pinging you every minute.

xZeroProtect therefore sorts traffic into three groups:

| Group | What happens |
|-------|--------------|
| **Attackers** | Blocked and logged. Never tracked. |
| **Bots** — monitors, HTTP clients, crawlers, AI agents | Kept out of the tracker by default. Passed on with `isBot = true` when `include_bots` is on. |
| **People** | Passed to the tracker. |

```php
$firewall = XZeroProtect::init([
    'tracking' => [
        'include_bots' => true,   // default false
    ],
]);

$firewall->enableTracking(function (VisitInfo $visit) {
    if ($visit->isBot) {
        // $visit->botName: 'Pulsetic', 'OpenAI GPTBot', 'curl', ...
        return;
    }

    // count a real visitor
});
```

`$visit->toArray()` carries `is_bot` and `bot_name`, so an insert built from it picks them up.

**What `include_bots` changes.** Off (default), only people reach your callback. On, a verified crawler (Googlebot, GPTBot, …) that used to leave the firewall without a trace is passed on as well, named by the [trusted crawler](#crawler-detection) list. It stays exempt from every firewall check either way — `include_bots` only decides whether your tracker hears about it. The visit filter still applies: a crawler fetching `/style.css` is not a page view.

### How a bot is recognised

One pass over the `User-Agent`, cheapest check first, no DNS and no disk:

1. Verified crawlers are named from the [crawler list](#crawler-detection), which has already confirmed them.
2. An empty User-Agent.
3. A name in `rules/bots.php` — monitors (Pulsetic, UptimeRobot, Pingdom, …), HTTP clients (`curl`, `python-requests`, `Go-http-client`, …), headless browsers, AI agents, link-preview fetchers.
4. A name ending in `bot`, `spider`, `crawler`, or `slurp` — `AhrefsBot`, `MJ12bot`, `Bytespider` — which is used as the label.
5. A URL inside the User-Agent (`+https://example.com/bot`). Browsers never send one.
6. A User-Agent that does not start with `Mozilla/` or `Opera/`. Every mainstream browser does.

It costs a couple of microseconds per visit and runs only for requests that reach the tracker.

**Accuracy comes first, again.** A person mislabelled as a bot vanishes from your numbers; a bot mislabelled as a person only nudges them. So every rule matches something a real browser never sends — the `bot` pattern, for one, excludes the Cubot phone brand — and the detector says nothing when in doubt. An unrecognised bot with an ordinary browser User-Agent counts as a person: User-Agent alone cannot tell them apart, and trying harder would cost real visitors.

```php
$firewall->bots->addAgent('acme-monitor', 'Acme Monitor');   // label is optional
$firewall->bots->removeAgent('java/');
$firewall->bots->addPattern('/(\w+checker)/i');             // group 1 becomes the label
$firewall->bots->treatNonBrowserAsBot(false);                // rule 6 off

// Or in config — added to the defaults:
XZeroProtect::init(['tracking' => ['bot_agents' => ['acme-monitor' => 'Acme Monitor']]]);

$firewall->bots->detect($userAgent);   // 'Pulsetic' | null
```

`filter => false` keeps its meaning of "record everything": bots are then recorded and flagged regardless of `include_bots`, except verified crawlers, which have never reached the tracker unless `include_bots` is on.

---

## Visit Filtering

Passing the firewall makes a request *legitimate* — it does not make it a *page view*. A missing font still reaches PHP (your rewrite rules send anything not on disk to `index.php`), a favicon probe is a sub-resource, and a form `POST` is not a new visit. Recorded as-is, all three inflate your statistics.

`$firewall->visits` decides what counts. **It never blocks anything** — it only guards the tracking callback, so a missing asset still gets a normal `404` instead of a `403`.

Enabled by default, filtering `GET` requests only and skipping known asset extensions and sub-resource paths.

```php
$firewall = XZeroProtect::init([
    'tracking' => [
        'filter'             => true,        // false = record everything, as before
        'when'               => 'immediate', // or 'shutdown' — see below
        'only_status'        => [200],       // 'shutdown' only; [] = any response
        'methods'            => ['GET'],     // [] accepts any method
        'use_sec_fetch_dest' => true,
        'track_dest'         => ['document'],
        'ignore_ajax'        => true,
        'ignore_prefetch'    => true,
        'ignore_extensions'  => [],          // added to the defaults
        'ignore_paths'       => [],          // added to the defaults
        'include_bots'       => false,       // see Bot Detection
        'bot_agents'         => [],          // added to the defaults
    ],
]);
```

### What gets filtered

| Signal | Effect |
|--------|--------|
| `Sec-Fetch-Dest` | The browser states what it wants the response for. `document` is a page; `font`, `image`, `style`, `script`, `empty`, `manifest`, … are not. Catches sub-resources served from clean routes, where there is no extension to match on. |
| `X-Requested-With` | jQuery-style XHR is not a page view. |
| `Sec-Purpose` / `Purpose` / `X-Moz` / `X-Purpose` | Prefetched and prerendered pages nobody has looked at yet. |
| HTTP method | Only `GET` counts by default; a form `POST` is not a new visit. |
| Path & extension | Fallback for clients that send no `Sec-Fetch-Dest`. |

`Sec-Fetch-Dest` can only **reject** a request, never wave one through. Typing `/robots.txt` in the address bar is a `document` navigation, but an explicit ignore rule still wins — the header removes false visits, it does not override your configuration.

```php
// Extend at runtime — every method is chainable
$firewall->visits->addIgnoredExtension('woff3');   // '.woff3' and 'woff3' both work
$firewall->visits->addIgnoredPath('/api/');        // matched as a path prefix
$firewall->visits->allowMethod('POST');
$firewall->visits->addTrackedDest('iframe');       // count embedded navigations too
$firewall->visits->ignoreAjax(false);
$firewall->visits->ignorePrefetch(false);
$firewall->visits->useSecFetchDest(false);

// Drop a default you want counted
$firewall->visits->removeIgnoredExtension('.svg');
$firewall->visits->removeIgnoredPath('/robots.txt');

// Your own logic — return false to discard the visit
$firewall->visits->addFilter('no-preview', fn($request) => !str_starts_with($request->path(), '/preview'));
$firewall->visits->removeFilter('no-preview');

// Inspect / debug
$firewall->visits->shouldTrack($request);  // bool
$firewall->visits->lastReason();           // 'extension:.woff2' | 'path:/favicon.ico' | 'method:POST' | null
```

A filter that throws is skipped rather than counted as a rejection, so a bug in your closure can never silently drop traffic from your statistics.

### Not counting 404s, redirects, and errors

The firewall runs before your router, so at that moment nobody knows whether the URL resolves. A visitor following a broken link to `/blog/hlelo-wrold` gets your 404 page — and, by default, a recorded visit.

Set `'when' => 'shutdown'` and the callback fires once the response is complete, when the status code is known:

```php
XZeroProtect::init([
    'tracking' => [
        'when'        => 'shutdown',
        'only_status' => [200],   // [] to record regardless of the response
    ],
]);
```

No change to your application code — the callback is simply invoked later, from a shutdown handler. The recorded `timestamp` is still the moment the visitor arrived, not the moment the response finished. Requests the filter already rejected are never deferred at all.

`only_status` applies to `shutdown` mode only; in `immediate` mode nothing has been routed yet, so there is no status to check.

<details>
<summary>View default tracking-ignore rules</summary>

| Category | Entries |
|----------|---------|
| Stylesheets & scripts | `.css` `.js` `.mjs` `.map` |
| Images | `.jpg` `.jpeg` `.png` `.gif` `.webp` `.avif` `.svg` `.ico` `.bmp` |
| Fonts | `.woff` `.woff2` `.ttf` `.otf` `.eot` |
| Media | `.mp3` `.m4a` `.wav` `.ogg` `.mp4` `.webm` |
| Paths | `/favicon.ico` `/apple-touch-icon` `/robots.txt` `/sitemap` `/ads.txt` `/browserconfig.xml` `/service-worker.js` `/sw.js` `/manifest.json` `/site.webmanifest` `/.well-known/` |

> **Note:** `.json`, `.html`, `.xml`, `.txt`, and `.pdf` are **not** in the extension list, because applications legitimately route them. The specific sub-resources among them are listed as paths instead. Edit these defaults in `rules/ignore_tracking.php`.

</details>

### Also handle it in your web server

The filter keeps bad data out of your statistics, but a missing asset still boots PHP. For Apache, answer it before PHP starts — the two work together, and the rewrite is the cheaper half:

```apache
RewriteCond %{REQUEST_FILENAME} !-f
RewriteCond %{REQUEST_FILENAME} !-d
RewriteRule \.(?:css|js|map|jpe?g|png|gif|webp|avif|svg|ico|woff2?|ttf|otf|eot|mp3|mp4|webm)$ - [NC,R=404,L]
```

Keep `.php`, `.env`, and `.asp` out of that list — those probes should reach the firewall so auto-ban can act on them.

---

## Architecture

```
xzeroprotect/
├── src/
│   ├── XZeroProtect.php      Main class & orchestrator
│   ├── Request.php           HTTP request context
│   ├── Storage.php           File-based persistence (bans, rate, violations, logs)
│   ├── IPManager.php         Ban/whitelist management with CIDR support
│   ├── PatternDetector.php   Path, User-Agent, and payload matching
│   ├── RateLimiter.php       Sliding-window rate limiter
│   ├── RuleEngine.php        Custom rule registration & execution
│   ├── ApacheBlocker.php     .htaccess read/write
│   ├── NginxBlocker.php      nginx deny-file read/write
│   ├── BlockerInterface.php  What IPManager hands a blocker (.htaccess, nginx, your own)
│   ├── CrawlerVerifier.php   Trusted crawler detection with cached double-DNS
│   ├── BotDetector.php       Labels non-human visitors for the tracker
│   ├── Logger.php            Attack logging with rotation
│   ├── VisitInfo.php         Verified visit data object (tracking)
│   ├── VisitFilter.php       Decides which requests count as a page visit
│   └── DeviceInfo.php        Browser, OS, and device type parser
├── config/
│   └── config.php            Default configuration
├── rules/
│   ├── paths.php             Default blocked path patterns
│   ├── agents.php            Default blocked User-Agent signatures
│   ├── payloads.php          Default attack payload patterns (PCRE)
│   ├── crawlers.php          Trusted crawler definitions (UA + rDNS config)
│   ├── bots.php              Monitors, HTTP clients and other non-human User-Agents
│   └── ignore_tracking.php   Requests never counted as a page visit
└── tests/
    ├── XZeroProtectTest.php     PHPUnit test suite
    ├── VisitFilterTest.php      Visit-filtering test suite
    ├── CrawlerCacheTest.php     Crawler DNS-cache test suite
    ├── DeferredTrackingTest.php Response-status tracking test suite
    ├── BotDetectionTest.php     Bot detection and include_bots test suite
    └── AiCrawlerTest.php        AI assistant crawler recognition test suite
```

---

## Running Tests

```bash
composer install
composer test

# With detailed output
./vendor/bin/phpunit --testdox
```

---

## Requirements

- PHP **8.0** or higher
- Write permission on the storage directory

---

## License

Released under the [MIT License](LICENSE).  
Built by [Webrium](https://github.com/webrium).