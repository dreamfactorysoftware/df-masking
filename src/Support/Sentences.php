<?php

namespace DreamFactory\Core\Masking\Support;

/**
 * What an action did, in one sentence: callers of whom the same is said stand together ("Dashboard and
 * Portal key now get claims.members.ssn masked"). Of many, the first ones are named and the others counted.
 */
final class Sentences
{
    /** Named one by one, at most; of more, the first two. */
    private const NAMED = 3;

    /** Whom CallersHandler names for single columns of keys made from now on. */
    public const NEW_KEYS = 'New keys and scripts';

    private function __construct()
    {
    }

    /** @param list<object> $entries of the activity log with text, target and meta, in the order to name them */
    public static function together(array $entries): string
    {
        $said = [];
        foreach ($entries as $entry) {
            [$name, $what] = self::caller($entry) ?? [null, self::said((string)$entry->text)];
            $one = &$said[($name === null ? 'text|' : 'caller|') . $what];
            $one ??= ['text' => self::said((string)$entry->text), 'what' => $what, 'callers' => [], 'targets' => []];
            if ($name !== null) {
                $one['callers'][$name] = $name;
            } elseif ($entry->target !== null && !str_contains($what, (string)$entry->target)) {
                $one['targets'][$entry->target] = (string)$entry->target;
            }
            unset($one);
        }
        $about = count(array_unique(array_map(static fn (object $entry): ?string => $entry->target, $entries)));
        $said = array_map(static fn (array $one): string => match (true) {
            count($one['callers']) > 1 => self::names(array_values($one['callers'])) . ' now get ' . $one['what'],
            // The target of the action says it when there is only one.
            $about > 1 && $one['targets'] !== [] => $one['text'] . ' (' . self::names(array_values($one['targets'])) . ')',
            default => $one['text'],
        }, array_values($said));
        $more = count($said) > self::NAMED ? count($said) - 2 : 0;

        return implode('; ', $more > 0 ? array_slice($said, 0, 2) : $said) . ($more > 0 ? "; and $more more changes" : '');
    }

    /** An entry in the words of today: entries stay in the log as they were written. */
    public static function said(string $text): string
    {
        return (string)preg_replace(
            ['/^((?:Took back: )?)Masking set to Preview(?= after the first scan$| by the |$)/Du', '/^((?:Took back: )?(?:Marked (?:\d+ columns )?|(?:Removed the|Gave a) reason for ))not sensitive(?=$|: )/Du'],
            ['$1New keys get real values', '$1not personal'],
            $text
        );
    }

    /** @return array{0:string,1:string}|null name of a caller and what it gets, as CallersHandler writes it */
    private static function caller(object $entry): ?array
    {
        $meta = is_string($entry->meta) ? json_decode($entry->meta, true) : null;

        return isset($meta['kind'], $meta['values']) && preg_match('/^(.+?) now gets? (.+)$/Dsu', (string)$entry->text, $m) === 1 ? [$m[1], $m[2]] : null;
    }

    /** @param non-empty-list<string> $names */
    private static function names(array $names): string
    {
        if (count($names) > self::NAMED) {
            return "{$names[0]}, {$names[1]} and " . (count($names) - 2) . ' more';
        }
        foreach (array_slice(array_keys($names), 1) as $i) { // only a sentence begins with a capital
            $names[$i] = $names[$i] === self::NEW_KEYS ? lcfirst(self::NEW_KEYS) : $names[$i];
        }
        $last = array_pop($names);

        return $names === [] ? $last : implode(', ', $names) . ' and ' . $last;
    }
}
