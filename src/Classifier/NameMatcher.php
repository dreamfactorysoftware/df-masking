<?php
declare(strict_types=1);

namespace DreamFactory\Core\Masking\Classifier;

/**
 * Whole-token phrase matching. Never substring: score_credit does
 * not hit "card", average does not contain "age".
 *
 * A hit is an array:
 *   class, rule, seq, strength (strong|weak), start, end, on (column|comment),
 *   demoted_by (?string modifier), plural (single-token match on a plural word),
 *   person_prefix (token before the match is a person noun), promote_if, review_if, types, requires,
 *   last_digits (the name says that the column holds the last four digits: ssn_last4, last_4_of_ssn), from, to
 *   (the phrase itself, without the words about the last digits)
 *
 * The last four digits of an identifier are a part of it. In a class with "last_digits" a phrase next to one of
 * context.last_digits.words covers that word too and is not demoted by it. The names listed in last_digits.names count
 * only there ("acct_last4"). Where a counted thing follows ("account_last_4_months", "last_4_accounts") it is no such part.
 *
 * Phrase options that look at the surroundings (the predicates are listed at Engine::predicates()):
 *   only_if    the phrase counts only where one of them holds; anywhere else it is no hit at all
 *   review_if  a weak phrase that one of them holds for scores into the review band
 *   promote_if a weak phrase that one of them holds for scores like a strong one
 */
final class NameMatcher
{
    /** @var array<string,list<array>> first token => phrases */
    private array $index = [];
    /** @var array<string,list<list<string>>> class => negative sequences */
    private array $negatives = [];
    /** @var array<string,list<array>> class => hint phrases (free text) */
    private array $hints = [];
    /** @var array<string,true> */
    private array $modifiers;
    /** @var array<string,true> */
    private array $personNouns;
    /** @var array<string,true> */
    private array $weakSingleName = [];
    /** @var array<string,true> words for the last digits of an identifier (context.last_digits) */
    private array $lastDigits;
    /** @var array<string,true> words that may stand between them and the identifier */
    private array $between;
    /** @var array<string,true> words for things that are counted */
    private array $counted;

    public function __construct(private readonly RulePack $pack)
    {
        $ctx = $pack->context();
        $this->modifiers = array_fill_keys($ctx['modifiers'], true);
        $this->personNouns = array_fill_keys($ctx['person_nouns'], true);
        $last = $ctx['last_digits'] ?? [];
        $this->lastDigits = array_fill_keys($last['words'] ?? [], true);
        $this->between = array_fill_keys($last['between'] ?? [], true);
        $this->counted = array_fill_keys($last['counted'] ?? [], true);
        $order = 0;
        foreach ($pack->classes() as $class => $c) {
            foreach (['strong', 'weak'] as $strength) {
                foreach ($c['name'][$strength] ?? [] as $k => $p) {
                    $seq = RulePack::phraseSeq($p);
                    $opt = RulePack::phraseOpts($p);
                    if ($seq === []) {
                        continue;
                    }
                    $ph = [
                        'class' => $class, 'rule' => "$class.$strength.$k", 'seq' => $seq, 'len' => count($seq),
                        'strength' => $strength, 'promote_if' => $opt['promote_if'] ?? [],
                        'review_if' => $opt['review_if'] ?? [], 'only_if' => $opt['only_if'] ?? [], 'types' => $opt['types'] ?? null,
                        'requires' => $opt['requires'] ?? null, 'order' => $order++,
                        'modifiers_apply' => ($c['modifiers_apply'] ?? true) !== false,
                        'tier_rank' => $pack->tierRank($class), 'class_order' => $pack->classOrder($class),
                        'parts' => isset($c['last_digits']), 'part_only' => false,
                    ];
                    $this->index[$seq[0]][] = $ph;
                    if ($class === 'person_name' && $strength === 'weak' && count($seq) === 1) {
                        $this->weakSingleName[$seq[0]] = true;
                    }
                }
            }
            foreach ($c['last_digits']['names'] ?? [] as $k => $seq) {
                $this->index[$seq[0]][] = [
                    'class' => $class, 'rule' => "$class.last_digits.$k", 'seq' => $seq, 'len' => count($seq), 'strength' => 'weak',
                    'promote_if' => [], 'review_if' => [], 'only_if' => [], 'types' => null, 'requires' => null, 'order' => $order++,
                    'modifiers_apply' => true, 'tier_rank' => $pack->tierRank($class), 'class_order' => $pack->classOrder($class),
                    'parts' => true, 'part_only' => true,
                ];
            }
            $this->negatives[$class] = array_map([RulePack::class, 'phraseSeq'], $c['name']['negative'] ?? []);
            foreach ($c['name']['hints'] ?? [] as $k => $p) {
                $this->hints[$class][] = ['rule' => "$class.hint.$k", 'seq' => RulePack::phraseSeq($p)];
            }
        }
    }

    /** True for a bare entity-name column ("name", "nombre", "nom" ...). */
    public function isBareEntityName(array $tokens): bool
    {
        return count($tokens) === 1 && isset($this->weakSingleName[$tokens[0]]);
    }

    /**
     * @param array{tokens:list<string>, plural:list<bool>, ordinal:bool} $norm
     * @param list<string> $qualifier extra leading tokens used ONLY for negative checks
     *                                (table noun for bare "name" columns: city.name -> "city name")
     * @param null|\Closure(string,array):bool $holds whether a predicate holds for a phrase occurrence;
     *                                without it, phrases with an only_if option never match
     * @return array{hits:list<array>, suppressed:list<array>, shadowed:list<array>}
     */
    public function match(array $norm, string $on = 'column', array $qualifier = [], ?\Closure $holds = null): array
    {
        $t = $norm['tokens'];
        $n = count($t);
        $occ = [];
        for ($i = 0; $i < $n; $i++) {
            foreach ($this->index[$t[$i]] ?? [] as $ph) {
                $len = $ph['len'];
                if ($i + $len > $n || array_slice($t, $i, $len) !== $ph['seq']) {
                    continue;
                }
                if ($ph['requires'] === 'ordinal' && !$norm['ordinal']) {
                    continue;
                }
                $j = $i + $len - 1;
                $part = $ph['parts'] ? $this->lastDigitsAt($norm, $i, $j) : null;
                if ($part === null && $ph['part_only']) {
                    continue;
                }
                $next = $t[($part[1] ?? $j) + 1] ?? null;
                $o = $ph + [
                    'start' => $part[0] ?? $i, 'end' => $part[1] ?? $j, 'on' => $on, 'last_digits' => $part !== null, 'from' => $i, 'to' => $j,
                    'demoted_by' => ($ph['modifiers_apply'] && $next !== null && isset($this->modifiers[$next])) ? $next : null,
                    'plural' => $len === 1 && ($norm['plural'][$i] ?? false),
                    'person_prefix' => $i > 0 && isset($this->personNouns[$t[$i - 1]]),
                ];
                if ($ph['only_if'] !== [] && ($holds === null || !array_filter($ph['only_if'], static fn ($p) => $holds($p, $o)))) {
                    continue;
                }
                $occ[] = $o;
            }
        }
        $suppressed = [];
        $live = [];
        $q = count($qualifier);
        $qt = array_merge($qualifier, $t);
        foreach ($occ as $o) {
            $neg = $this->negativeCover($t, $o['class'], $o['from'], $o['to'])
                ?? ($q > 0 ? $this->negativeCover($qt, $o['class'], $o['from'] + $q, $o['to'] + $q) : null);
            if ($neg !== null) {
                $suppressed[] = ['rule' => $o['rule'], 'class' => $o['class'], 'seq' => $o['seq'], 'by' => $neg];
                continue;
            }
            $live[] = $o;
        }
        usort($live, static fn ($a, $b) => [$b['end'], $b['len'], $a['strength'] === 'strong' ? 0 : 1, $b['tier_rank'], $a['class_order'], $a['order']]
            <=> [$a['end'], $a['len'], $b['strength'] === 'strong' ? 0 : 1, $a['tier_rank'], $b['class_order'], $b['order']]);
        $kept = [];
        $shadowed = [];
        foreach ($live as $o) {
            foreach ($kept as $k) {
                if ($o['start'] <= $k['end'] && $k['start'] <= $o['end']) {
                    $shadowed[] = ['rule' => $o['rule'], 'class' => $o['class'], 'by' => $k['rule']];
                    continue 2;
                }
            }
            $kept[] = $o;
        }
        return ['hits' => $kept, 'suppressed' => $suppressed, 'shadowed' => $shadowed];
    }

    /**
     * Where the name says that a phrase is about the last digits only: from where to where, with that word and those in
     * between ("ssn_last4", "last_4_digits_of_ssn"). Null when it does not.
     *
     * @param array{tokens:list<string>, plural:list<bool>, ordinal:bool} $norm
     * @return array{0:int,1:int}|null
     */
    private function lastDigitsAt(array $norm, int $start, int $end): ?array
    {
        $t = $norm['tokens'];
        $from = $start;
        $to = $end;
        if (isset($this->lastDigits[$t[$end + 1] ?? ''])) {
            $to = $end + 1;
        } else {
            $k = $start - 1;
            while ($k >= 0 && isset($this->between[$t[$k]])) {
                $k--;
            }
            if ($k < 0 || !isset($this->lastDigits[$t[$k]]) || ($norm['plural'][$end] ?? false)) {
                return null;
            }
            $from = $k;
        }
        return isset($this->counted[$t[$to + 1] ?? '']) ? null : [$from, $to];
    }

    /** Free-text hint phrases (notes, comment, payload ...) present in the tokens. */
    public function hints(array $tokens): array
    {
        $out = [];
        foreach ($this->hints as $list) {
            foreach ($list as $h) {
                $len = count($h['seq']);
                for ($i = 0; $i + $len <= count($tokens); $i++) {
                    if (array_slice($tokens, $i, $len) === $h['seq']) {
                        $out[] = $h['rule'];
                        break;
                    }
                }
            }
        }
        return $out;
    }

    /** @return ?list<string> the negative phrase whose occurrence covers [$s..$e] */
    private function negativeCover(array $t, string $class, int $s, int $e): ?array
    {
        $n = count($t);
        foreach ($this->negatives[$class] ?? [] as $neg) {
            $len = count($neg);
            for ($a = max(0, $e - $len + 1); $a <= $s && $a + $len <= $n; $a++) {
                if (array_slice($t, $a, $len) === $neg) {
                    return $neg;
                }
            }
        }
        return null;
    }
}
