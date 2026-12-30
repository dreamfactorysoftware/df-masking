<?php

namespace DreamFactory\Core\Masking\Scanner;

use DreamFactory\Core\Masking\Classifier\Evidence;
use DreamFactory\Core\Masking\Enforcement\DerivedFields;
use DreamFactory\Core\Masking\Support\Catalog;
use DreamFactory\Core\Masking\Support\Tables;
use Illuminate\Support\Facades\Schema;

/**
 * What the scan says about a column a person decided about, so the decision can be taken back.
 *
 * snapshot() is stored in dm_column.scan_result with the decision, and later scans keep it up to
 * date (ColumnWriter). restore() returns the column's fields without the decision. A decision made
 * before that column existed has no snapshot: then the stored evidence and detected class tell,
 * and a column whose class they do not name is to review, which masking treats as masked.
 *
 * Name rules added since the decision apply, as they would have without it.
 */
final class ScanVerdict
{
    public const COLUMN = 'scan_result';
    public const REASON = 'decided_reason';

    private static bool $stored = false;

    private function __construct()
    {
    }

    /** True when the columns of the migration 2026_12_25_000001 exist. */
    public static function stored(): bool
    {
        if (!self::$stored) {
            try {
                self::$stored = Schema::hasColumns(Tables::COLUMN, [self::COLUMN, self::REASON]);
            } catch (\Throwable $e) {
                return false;
            }
        }

        return self::$stored; // "no" is not remembered: the migration may run any time
    }

    /**
     * Whether a column is "clear" only because the scan found nothing to go by: no name it knows,
     * a key, or too few values. False when the evidence names a reason (a name known as harmless, a
     * date that is no birthday). The admin interface lists the same columns as unchecked.
     */
    public static function nothingRecognized(mixed $evidence): bool
    {
        if (self::unchecked($evidence) !== null) {
            return true;
        }
        $said = false;
        foreach (self::lines($evidence) as $line) {
            $text = (string)($line['text'] ?? '');
            if ($text === '') {
                continue;
            }
            $said = $said || (int)($line['points'] ?? 0) !== 0 || !str_ends_with($text, 'matches no class');
        }

        return !$said;
    }

    /**
     * Why the scan found nothing in a column without having checked its values: key_column,
     * no_values or few_values. Null when it checked them, and when it found something.
     */
    public static function unchecked(mixed $evidence): ?string
    {
        $evidence = self::decode($evidence);
        if ((int)($evidence['total'] ?? 0) >= (int)($evidence['threshold_review'] ?? 40)) {
            return null;
        }
        if (is_string($evidence['unchecked'] ?? null)) {
            return $evidence['unchecked'];
        }
        // Evidence of earlier versions says it in its lines only.
        foreach (self::lines($evidence) as $line) {
            $text = (string)($line['text'] ?? '');
            $why = match (true) {
                preg_match('/^Only (\d+) non-null values sampled/', $text, $m) === 1 => (int)$m[1] === 0 ? Evidence::NO_VALUES : Evidence::FEW_VALUES,
                str_contains($text, 'values were not sampled') => Evidence::NO_VALUES,
                str_starts_with($text, 'Key column') => Evidence::KEY_COLUMN,
                default => null,
            };
            if ($why !== null) {
                return $why;
            }
        }

        return null;
    }

    /** Whether the scan took the column for a key, whatever its name told. */
    public static function isKey(mixed $evidence): bool
    {
        $evidence = self::decode($evidence);
        foreach (self::lines($evidence) as $line) {
            if (str_starts_with((string)($line['text'] ?? ''), 'Key column')) {
                return true;
            }
        }

        return ($evidence['unchecked'] ?? null) === Evidence::KEY_COLUMN;
    }

    private static function decode(mixed $evidence): array
    {
        $evidence = is_string($evidence) ? json_decode($evidence, true) : $evidence;

        return is_array($evidence) ? $evidence : [];
    }

    /** @return list<array> */
    private static function lines(mixed $evidence): array
    {
        return array_values(array_filter((array)(self::decode($evidence)['lines'] ?? []), 'is_array'));
    }

    /** Drops the memo (tests). */
    public static function forget(): void
    {
        self::$stored = false;
    }

    /**
     * @param array $row    verdict, class, score and source as the scan leaves them
     * @param array $lines  evidence lines that explain a stricter result kept from an earlier scan
     */
    public static function snapshot(array $row, array $lines = []): string
    {
        return ColumnWriter::json([
            'verdict' => (string)$row['verdict'],
            'class' => $row['class'] ?? null,
            'score' => (int)($row['score'] ?? 0),
            'source' => (string)($row['source'] ?? 'detected'),
        ] + ($lines === [] ? [] : ['lines' => array_values($lines)]));
    }

    /** @return array{verdict:string,class:?string,score:int,source:string,lines:list<array>}|null */
    public static function read(mixed $json): ?array
    {
        $s = is_string($json) ? json_decode($json, true) : null;
        if (!is_array($s) || !in_array($s['verdict'] ?? null, ['masked', 'review', 'clear'], true)) {
            return null;
        }

        return [
            'verdict' => $s['verdict'],
            'class' => Catalog::has($s['class'] ?? null) ? $s['class'] : null,
            'score' => (int)($s['score'] ?? 0),
            'source' => (string)($s['source'] ?? 'detected'),
            'lines' => is_array($s['lines'] ?? null) ? $s['lines'] : [],
        ];
    }

    /**
     * The fields of dm_column without the person's decision.
     *
     * @param object $row column_name, evidence, examples, detected_class, detected_score, score and,
     *                    where it exists, scan_result
     * @return array{verdict:string,class:?string,tier:?string,score:int,source:string,evidence:string,examples:?string}
     */
    public static function restore(object $row, Rules $rules): array
    {
        $evidence = json_decode((string)($row->evidence ?? ''), true);
        $evidence = is_array($evidence) ? $evidence : ['total' => 0, 'threshold_mask' => 70, 'threshold_review' => 40, 'lines' => [], 'shapes' => []];
        $evidence['lines'] = array_values((array)($evidence['lines'] ?? []));

        $result = self::read($row->{self::COLUMN} ?? null) ?? self::fromEvidence($row, $evidence, $rules);
        foreach ($result['lines'] as $line) {
            $evidence['lines'][] = $line;
        }
        unset($result['lines']);

        $rule = $rules->matchName((string)$row->column_name);
        if ($rule !== null && Rules::rank('masked', $rule['class']) > Rules::rank($result['verdict'], $result['class'])) {
            $result = [
                'verdict' => 'masked',
                'class' => $rule['class'],
                'score' => max($result['score'], Rules::RULE_SCORE),
                'source' => str_starts_with($rule['source'], 'baseline:') ? 'baseline' : 'rule',
            ];
            $text = Rules::describe($rule);
            if (!in_array($text, array_column($evidence['lines'], 'text'), true)) {
                $evidence['lines'][] = Evidence::line(Rules::RULE_SCORE, Evidence::KIND_CONTEXT, $text);
            }
            $evidence['total'] = max((int)($evidence['total'] ?? 0), Rules::RULE_SCORE);
        }

        $class = $result['verdict'] === 'clear' ? null : $result['class'];
        $previous = json_decode((string)($row->examples ?? ''), true);

        return [
            'verdict' => $result['verdict'],
            'class' => $class,
            'tier' => $class === null ? null : Catalog::tierOf($class),
            'score' => $result['score'],
            'source' => $result['source'],
            'evidence' => ColumnWriter::json($evidence),
            'examples' => $class === null ? null : ColumnWriter::json((new Examples())->reuse($class, is_array($previous) ? $previous : [])),
        ];
    }

    /** The result of a decision without a snapshot, from what the scan left on the row. */
    private static function fromEvidence(object $row, array $evidence, Rules $rules): array
    {
        $total = (int)($evidence['total'] ?? 0);
        $class = Catalog::has($row->detected_class ?? null) ? (string)$row->detected_class : null;
        $verdict = $total >= (int)($evidence['threshold_mask'] ?? 70) ? 'masked'
            : ($total >= (int)($evidence['threshold_review'] ?? 40) ? 'review' : 'clear');
        $source = 'detected';
        $lines = $evidence['lines'];

        $rule = $rules->fromEvidence($lines);
        if ($rule !== null && Rules::classRank($rule['class']) > Rules::classRank($class)) {
            $class = $rule['class'];
            $source = str_starts_with($rule['source'], 'baseline:') ? 'baseline' : 'rule';
        }
        // Stricter than its score: kept from an earlier scan, or inherited from other columns.
        $kept = DerivedFields::wasBuiltFrom($evidence) !== null;
        foreach ($lines as $line) {
            $text = (string)($line['text'] ?? '');
            $kept = $kept || str_starts_with($text, ColumnWriter::KEPT_PREFIX) || str_starts_with($text, ColumnWriter::KEPT_RULE_PREFIX);
        }
        if ($kept || ($verdict !== 'clear' && $class === null)) {
            $verdict = 'review';
            $class = $kept ? null : $class;
        }

        return ['verdict' => $verdict, 'class' => $class, 'score' => max(0, min(100, $total)), 'source' => $source, 'lines' => []];
    }
}
