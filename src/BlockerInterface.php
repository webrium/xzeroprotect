<?php

declare(strict_types=1);

namespace Webrium\XZeroProtect;

/**
 * A place bans are enforced outside PHP — an .htaccess file, an nginx deny
 * file, and so on.
 *
 * IPManager owns the list of bans and decides which of them a blocker should
 * hold; a blocker only knows how to write that list to its own medium. It is
 * handed the complete set every time, never a delta, so a missed call
 * repairs itself on the next one.
 *
 * What it is handed is the permanent bans. A temporary ban expires on its
 * own, and a file written only when a ban changes has no way to take its
 * entry back out at that moment, so temporary bans are enforced by PHP alone.
 */
interface BlockerInterface
{
    /**
     * Makes the blocker hold exactly $ips.
     *
     * @param array<int,string> $ips Every address that must be blocked
     * @return bool true when something was written; false when it already
     *              matched, or could not be written
     */
    public function sync(array $ips): bool;
}
