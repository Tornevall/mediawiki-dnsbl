<?php
declare(strict_types=1);

namespace MediaWiki\Extension\TornevallDNSBL;

/** A bounded A-record lookup against a trusted recursive resolver. */
final class Resolver {
    public static function systemServer(): string {
        $config = @file_get_contents('/etc/resolv.conf', false, null, 0, 16384);
        if (is_string($config) && preg_match('/^\s*nameserver\s+([^\s#]+)/m', $config, $match)) {
            return $match[1];
        }
        return '';
    }

    public static function query(string $name, string $server, int $timeoutMs): ?array {
        if (!filter_var($server, FILTER_VALIDATE_IP)) {
            return null;
        }
        $timeoutMs = max(100, min(2000, $timeoutMs));
        $address = str_contains($server, ':') ? '[' . $server . ']' : $server;
        $question = self::question($name);
        $id = random_int(0, 65535);
        $packet = pack('nnnnnn', $id, 0x0100, 1, 0, 0, 0) . $question;
        $socket = @stream_socket_client('udp://' . $address . ':53', $errno, $error, $timeoutMs / 1000);
        if ($socket === false) {
            return null;
        }
        try {
            stream_set_timeout($socket, intdiv($timeoutMs, 1000), ($timeoutMs % 1000) * 1000);
            if (@fwrite($socket, $packet) !== strlen($packet)) {
                return null;
            }
            $reply = @fread($socket, 4096);
            return is_string($reply) ? self::parse($reply, $id, $question) : null;
        } finally {
            fclose($socket);
        }
    }

    public static function question(string $name): string {
        $out = '';
        foreach (explode('.', strtolower(rtrim($name, '.'))) as $label) {
            $out .= chr(strlen($label)) . $label;
        }
        return $out . "\0" . pack('nn', 1, 1);
    }

    /** Decode a DNS name while limiting compression pointer traversal. */
    private static function readName(string $packet, int &$offset): ?string {
        $pos = $offset;
        $jumped = false;
        $labels = [];
        for ($i = 0; $i < 128; $i++) {
            if ($pos >= strlen($packet)) {
                return null;
            }
            $length = ord($packet[$pos++]);
            if (($length & 0xc0) === 0xc0) {
                if ($pos >= strlen($packet)) {
                    return null;
                }
                $target = (($length & 0x3f) << 8) | ord($packet[$pos++]);
                if ($target >= $pos - 2) {
                    return null;
                }
                if (!$jumped) {
                    $offset = $pos;
                }
                $jumped = true;
                $pos = $target;
            } elseif ($length === 0) {
                if (!$jumped) {
                    $offset = $pos;
                }
                return strtolower(implode('.', $labels));
            } elseif ($length > 63 || $pos + $length > strlen($packet)) {
                return null;
            } else {
                $labels[] = substr($packet, $pos, $length);
                $pos += $length;
            }
        }
        return null;
    }

    // Null means error/indeterminate; an empty array means no A listing.
    public static function parse(string $packet, int $id, string $question): ?array {
        if (strlen($packet) < 12 + strlen($question)) {
            return null;
        }
        $h = unpack('nid/nflags/nqd/nan/nns/nar', $packet);
        if ($h['id'] !== $id || ($h['flags'] & 0xfa00) !== 0x8000 || $h['qd'] !== 1 ||
            substr($packet, 12, strlen($question)) !== $question) {
            return null;
        }
        $rcode = $h['flags'] & 15;
        if ($rcode === 3 && $h['an'] === 0) {
            return [];
        }
        if ($rcode !== 0 || $h['an'] > 64) {
            return null;
        }
        $qpos = 12;
        $name = self::readName($packet, $qpos);
        $pos = 12 + strlen($question);
        $answers = [];
        for ($i = 0; $i < $h['an']; $i++) {
            $owner = self::readName($packet, $pos);
            if ($owner === null || $pos + 10 > strlen($packet)) {
                return null;
            }
            $rr = unpack('ntype/nclass/Nttl/nlength', substr($packet, $pos, 10));
            $pos += 10;
            if ($pos + $rr['length'] > strlen($packet)) {
                return null;
            }
            // Do not follow aliases or accept A records for unrelated owners.
            if ($owner === $name && $rr['class'] === 1) {
                if ($rr['type'] === 5) {
                    return null;
                }
                if ($rr['type'] === 1) {
                    if ($rr['length'] !== 4) {
                        return null;
                    }
                    $answers[] = inet_ntop(substr($packet, $pos, 4));
                }
            }
            $pos += $rr['length'];
        }
        return $answers;
    }
}
