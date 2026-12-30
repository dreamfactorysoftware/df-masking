<?php

declare(strict_types=1);

namespace DreamFactory\Core\Masking\Masking;

/**
 * The number shown instead of a numeric key ("member_id": 884213 -> -1730442196).
 *
 * The same value always gives the same number, whatever the table, the column, its type and the
 * way the answer is made, and two values never share one: records can still be joined on it. It is
 * a keyed permutation (a Feistel network over SipHash with a key made from this instance's token
 * key), so nothing but the key leads back to the value.
 *
 *  - It is negative. Keys are positive, so it is never taken for the key of another record, and one
 *    that is sent back is recognized.
 *  - It stays in the size range of the value (up to 2^15, 2^31, 2^53 and 2^63), so it fits a
 *    signed column wherever the value does, and JavaScript reads it exactly when it reads the value
 *    exactly.
 *  - Zero, negative numbers and fractions have none: they are masked as null.
 */
final class StandInNumber
{
    /** Upper ends of the ranges; a value and its number lie in the same one. */
    private const RANGES = [32767, 2147483647, 9007199254740991, PHP_INT_MAX];
    private const ROUNDS = 10;
    private const LABEL = 'df-masking:number:1';
    private const MEMO_MAX = 100000;

    private readonly string $key;
    /** @var array<int,int> value => number */
    private array $numbers = [];
    /** @var array<int,true> numbers given out: masking an answer twice changes nothing */
    private array $given = [];

    public function __construct(string $tokenKey)
    {
        $this->key = substr(hash_hmac('sha256', self::LABEL, $tokenKey, true), 0, 16);
    }

    public function of(int $value): ?int
    {
        if ($value <= 0) {
            return isset($this->given[$value]) ? $value : null;
        }
        if (isset($this->numbers[$value])) {
            return $this->numbers[$value];
        }
        if (count($this->numbers) >= self::MEMO_MAX) {
            $this->numbers = $this->given = [];
        }
        $number = -$this->permute($value);
        $this->given[$number] = true;

        return $this->numbers[$value] = $number;
    }

    private function permute(int $value): int
    {
        $low = 1;
        foreach (self::RANGES as $i => $high) {
            if ($value <= $high) {
                break;
            }
            $low = $high + 1;
        }
        $bits = [15, 31, 53, 63][$i];
        // Numbers of the lower ranges come out now and then: once more, until one of this range does.
        do {
            $value = $this->round($value, $bits);
        } while ($value < $low || $value > $high);

        return $value;
    }

    /** A permutation of the numbers with $bits bits. */
    private function round(int $value, int $bits): int
    {
        $right = intdiv($bits, 2);
        $rightMask = (1 << $right) - 1;
        $leftMask = (1 << ($bits - $right)) - 1;
        $l = $value >> $right;
        $r = $value & $rightMask;
        for ($i = 0; $i < self::ROUNDS; $i += 2) {
            $l ^= unpack('V', sodium_crypto_shorthash(pack('CCV', $i, $bits, $r), $this->key))[1] & $leftMask;
            $r ^= unpack('V', sodium_crypto_shorthash(pack('CCV', $i + 1, $bits, $l), $this->key))[1] & $rightMask;
        }

        return ($l << $right) | $r;
    }
}
