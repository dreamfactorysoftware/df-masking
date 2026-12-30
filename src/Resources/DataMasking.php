<?php

namespace DreamFactory\Core\Masking\Resources;

use DreamFactory\Core\Enums\Verbs;
use DreamFactory\Core\Exceptions\BadRequestException;
use DreamFactory\Core\Exceptions\NotFoundException;
use DreamFactory\Core\Exceptions\ServiceUnavailableException;
use DreamFactory\Core\Masking\Resources\Handlers\AccessHandler;
use DreamFactory\Core\Masking\Resources\Handlers\ActivityHandler;
use DreamFactory\Core\Masking\Resources\Handlers\CallersHandler;
use DreamFactory\Core\Masking\Resources\Handlers\ColumnHandler;
use DreamFactory\Core\Masking\Resources\Handlers\Guard;
use DreamFactory\Core\Masking\Resources\Handlers\MaskHandler;
use DreamFactory\Core\Masking\Resources\Handlers\OverviewHandler;
use DreamFactory\Core\Masking\Resources\Handlers\RehearsalHandler;
use DreamFactory\Core\Masking\Resources\Handlers\RuleHandler;
use DreamFactory\Core\Masking\Resources\Handlers\UndoHandler;
use DreamFactory\Core\Masking\Support\Tables;
use DreamFactory\Core\Resources\BaseRestResource;
use Illuminate\Database\QueryException;
use Illuminate\Support\Facades\Schema;

/**
 * System resource `data_masking` (Gold): /api/v2/system/data_masking[/...].
 *
 *   GET    /                          overview
 *   PATCH  /                          {mode, remove_exceptions?}
 *   GET    /table                     classified tables per covered service
 *   GET    /column?service=&table=    classified columns
 *   PATCH  /column/{svc.table.col}    {class: id|null, reason?}   (or PATCH /column {id, class})
 *                                     {undecided: true} takes the decision back
 *   PATCH  /column                    {ids: [...], class, reason?} the same decision for many
 *   POST   /scan                      {service?, sample?}
 *   GET    /access   PATCH /access    who sees real values
 *   POST   /rehearsal                 what a planned change does to the programs that call the API
 *   GET    /rehearsal?since=&callers= how their calls ended since then
 *   GET    /mask     PATCH /mask      mask format per class
 *   GET    /rule     POST /rule       custom detection rules
 *   DELETE /rule/{id}
 *   POST   /rule/test                 {match, pattern}
 *   GET    /rule/builtin
 *   GET    /activity?kind=&limit=&before=&undo=
 *   POST   /activity/{id}/undo        takes back the change an entry tells of
 *
 * Every request needs a full sys admin (Guard::requireSysAdminAccess). Wire format is
 * snake_case; data (class ids, column names) is never used as an object key. PUT is accepted as
 * an alias of PATCH.
 */
class DataMasking extends BaseRestResource
{
    public function __construct($settings = [])
    {
        $settings = (array)$settings;
        $settings['verbAliases'] = [Verbs::PUT => Verbs::PATCH];
        parent::__construct($settings);
    }

    protected function handleGET()
    {
        Guard::requireSysAdminAccess(false);

        return $this->guarded(fn () => $this->routeGet());
    }

    private function routeGet(): mixed
    {
        $id = $this->rest();

        return match ($this->resource) {
            null, '' => (new OverviewHandler())->overview(),
            'table' => $this->only($id === '', fn () => (new ColumnHandler())->tables()),
            'column' => $this->only($id === '', fn () => (new ColumnHandler())->columns(
                $this->stringParam('service'),
                $this->stringParam('table')
            )),
            'access' => $this->only($id === '', fn () => (new AccessHandler())->get()),
            'callers' => $this->only($id === '', fn () => (new CallersHandler())->get(
                $this->stringParam('service'),
                $this->stringParam('table')
            )),
            'rehearsal' => $this->only($id === '', fn () => (new RehearsalHandler())->since(
                $this->stringParam('since'),
                $this->stringParam('callers')
            )),
            'mask' => $this->only($id === '', fn () => (new MaskHandler())->list()),
            'rule' => match ($id) {
                '' => (new RuleHandler())->list(),
                'builtin' => (new RuleHandler())->builtin(),
                default => $this->unsupported(),
            },
            'activity' => $this->only($id === '', fn () => (new ActivityHandler())->list(
                $this->request->getParameter('kind'),
                $this->request->getParameter('limit'),
                $this->request->getParameter('before'),
                $this->request->getParameter('undo'),
                $this->request->getParameter('grouped')
            )),
            default => throw new NotFoundException("Resource '{$this->resource}' not found."),
        };
    }

    protected function handlePATCH()
    {
        Guard::requireSysAdminAccess(true);

        return $this->guarded(fn () => $this->routePatch());
    }

    private function routePatch(): mixed
    {
        $id = $this->rest();

        return match ($this->resource) {
            null, '' => (new OverviewHandler())->setMode($this->payload()),
            'column' => $id === '' && array_key_exists('ids', $this->payload())
                ? (new ColumnHandler())->decideMany($this->payload())
                : (new ColumnHandler())->decide($this->columnId($id), $this->payload()),
            'access' => $this->only($id === '', fn () => (new AccessHandler())->patch($this->payload())),
            'callers' => $this->only($id === '', fn () => (new CallersHandler())->patch($this->payload())),
            'mask' => $this->only($id === '', fn () => (new MaskHandler())->patch($this->payload())),
            default => $this->unsupported(),
        };
    }

    protected function handlePOST()
    {
        Guard::requireSysAdminAccess(true);

        return $this->guarded(fn () => $this->routePost());
    }

    /** Whether all of an action is meant: whole=true, in the address or in the body. */
    private function whole(): bool
    {
        return filter_var($this->request->getParameter('whole') ?? $this->payload()['whole'] ?? false, FILTER_VALIDATE_BOOLEAN);
    }

    private function routePost(): mixed
    {
        $id = $this->rest();

        return match ($this->resource) {
            'scan' => $this->only($id === '', fn () => (new OverviewHandler())->startScan($this->payload())),
            'activity' => preg_match('~^(\d+)/undo$~D', $id, $m) === 1 ? (new UndoHandler())->undo($m[1], $this->whole(), $this->why()) : $this->unsupported(),
            'callers' => $this->only($id === 'preview', fn () => (new CallersHandler())->preview($this->payload())),
            'rehearsal' => $this->only($id === '', fn () => (new RehearsalHandler())->rehearse($this->payload())),
            'rule' => match ($id) {
                '' => (new RuleHandler())->create($this->payload()),
                'test' => (new RuleHandler())->test($this->payload()),
                default => $this->unsupported(),
            },
            default => $this->unsupported(),
        };
    }

    /** `reason` of the body, or the query parameter change_note as with every other write. */
    private function why(): ?string
    {
        $why = $this->payload()['reason'] ?? null ?: $this->request->getParameter('change_note');
        if ($why !== null && !is_string($why)) {
            throw new BadRequestException('reason must be text.');
        }

        return $why;
    }

    protected function handleDELETE()
    {
        Guard::requireSysAdminAccess(true);

        return $this->guarded(fn () => $this->routeDelete());
    }

    private function routeDelete(): mixed
    {
        $id = $this->rest();

        return match ($this->resource) {
            'rule' => $id === '' || str_contains($id, '/')
                ? $this->unsupported()
                : (new RuleHandler())->delete($id),
            default => $this->unsupported(),
        };
    }

    /**
     * A database error while the df-masking tables are missing (package installed, migrations
     * not run yet) becomes a clear 503 instead of an SQL error.
     */
    private function guarded(\Closure $fn): mixed
    {
        try {
            return $fn();
        } catch (QueryException $e) {
            $migrated = true;
            try {
                $migrated = Schema::hasTable(Tables::COLUMN) && Schema::hasTable(Tables::SETTING);
            } catch (\Throwable $ignored) {
            }
            if (!$migrated) {
                throw new ServiceUnavailableException('Data Masking is not set up yet. Run: php artisan df:masking setup');
            }
            throw $e;
        }
    }

    /**
     * The column id of PATCH column: the path form (column/{service.table.column}), or the body
     * form {"id": "service.table.column"} for names DreamFactory's route pattern rejects (CJK,
     * Polish, Cyrillic, %, quotes ...). The admin UI always sends the body form.
     *
     * @throws BadRequestException
     */
    private function columnId(string $pathId): string
    {
        if ($pathId !== '') {
            return $pathId;
        }
        $id = $this->payload()['id'] ?? null;
        if (!is_string($id) || trim($id) === '') {
            throw new BadRequestException('Send the column id (service.table.column) as id in the body, with class.');
        }

        return $id;
    }

    /** Everything after the first path segment ("column/crm.t.c" -> "crm.t.c"), slashes kept. */
    private function rest(): string
    {
        $parts = (array)$this->resourceArray;
        array_shift($parts);

        return trim(implode('/', $parts));
    }

    private function payload(): array
    {
        $data = $this->request->getPayloadData();

        return is_array($data) ? $data : [];
    }

    private function stringParam(string $name): ?string
    {
        $value = $this->request->getParameter($name);
        if ($value === null || is_array($value)) {
            return null;
        }
        $value = trim((string)$value);

        return $value === '' ? null : $value;
    }

    private function only(bool $ok, \Closure $fn): mixed
    {
        return $ok ? $fn() : $this->unsupported();
    }

    /** @throws BadRequestException */
    private function unsupported(): never
    {
        $path = trim('data_masking/' . $this->resourcePath, '/');
        throw new BadRequestException(ucfirst(strtolower($this->getRequestedAction())) . " is not supported on system/$path.");
    }

    protected function getApiDocPaths()
    {
        $base = '/' . $this->name;
        $op = fn (string $id, string $summary, array $extra = []) => array_merge([
            'summary' => $summary,
            'operationId' => $id,
            'tags' => ['system'],
            'responses' => ['200' => ['description' => 'Success']],
        ], $extra);
        $body = fn (array $properties) => [
            'requestBody' => [
                'content' => ['application/json' => ['schema' => ['type' => 'object', 'properties' => $properties]]],
            ],
        ];
        $query = fn (string $name, string $description) => [
            'name' => $name, 'in' => 'query', 'required' => false, 'description' => $description,
            'schema' => ['type' => 'string'],
        ];

        $format = ['type' => 'string', 'nullable' => true, 'description' => 'What the column is masked as; `formats` of the column lists the choices. '
            . 'Dates: `year` ("2024-••-••"), `year_month` ("2024-03"), `year_iso` ("2024"). Numeric keys: `number`, a negative number that is the same for the same value in every table and answer, '
            . 'so records can be joined on it. It fits a signed column of the same type, and only the key of this server leads back to the value. '
            . 'A filter or an id with such a number finds no record; sent back in an update it leaves the field as it is. null: the format of the class.'];
        $linked = ['type' => 'boolean', 'description' => 'true: the same for the keys linked to it, by a foreign key or the same key name (`linked` of the column).'];
        $values = ['type' => 'string', 'enum' => ['masked', 'real']];
        $one = ['type' => 'object', 'required' => ['service', 'table', 'column', 'values'], 'properties' => [
            'service' => ['type' => 'string'],
            'table' => ['type' => 'string'],
            'column' => ['type' => 'string'],
            'values' => $values + ['nullable' => true, 'description' => 'null: as the caller gets it in general.'],
        ]];
        $ofOne = array_replace_recursive($one, ['properties' => [
            'values' => ['enum' => ['masked', 'held', 'real'], 'description' => 'held: for a column nobody has decided about. Until somebody does, text comes as ***, a key as a stand-in number and everything else empty. '
                . 'null: as the caller gets it in general.'],
            'format' => ['type' => 'string', 'description' => 'With masked: another of the `formats` of the column, for this caller only. nothing: nothing of it comes, whatever is decided about the column later; '
                . 'other than held it waits for nobody.'],
        ]]);
        $links = ['type' => 'string', 'enum' => ['masked', 'real', 'keep'], 'description' => 'Keys linked to each other come alike: all masked by the same stand-in (as when it is not sent) or all real. keep leaves them.'];
        $callers = [
            'changes' => ['type' => 'array', 'items' => ['type' => 'object', 'properties' => [
                'kind' => ['type' => 'string', 'enum' => ['key', 'agent', 'agent_as_admin', 'admins', 'person']],
                'who' => ['type' => 'string', 'description' => 'In place of kind and id: a role (role:14) or its AI sessions (role:14:ai), also a role nobody calls with yet.'],
                'id' => ['type' => 'string'],
                'values' => $values + ['description' => 'For the caller as a whole; columns that differ from it stay. Optional with columns.'],
                'columns' => ['type' => 'array', 'items' => $ofOne, 'description' => 'Single columns otherwise than the caller gets them in general.'],
                'links' => $links,
            ]]],
            'column' => array_replace_recursive($one, ['description' => 'One column, for everybody who can read it.', 'properties' => [
                'new_keys' => ['type' => 'boolean', 'description' => 'true: for keys made from now on and for scripts as well, whatever they get in general.'],
            ]]),
            'new_keys_columns' => ['type' => 'array', 'items' => $ofOne, 'description' => 'Single columns for keys made from now on and for scripts, whatever new_keys is. Everybody there is keeps what they get.'],
            'links' => $links,
            'new_keys' => $values + ['description' => 'What keys made from now on get.'],
            'defaults_answered' => ['type' => 'boolean', 'description' => 'true: new keys and AI signed in as an administrator stay as they are; `defaults` no longer asks.'],
            'version' => ['type' => 'string', 'description' => 'From the answer the changes are based on; 409 when somebody changed it since.'],
            'previous' => ['type' => 'object', 'description' => 'Instead of the others: back to the state before a change.'],
        ];

        return [
            $base => [
                'get' => $op('getDataMaskingOverview', 'Data Masking overview: mode, scan state, counts, your access, coverage.'),
                'patch' => $op('setDataMaskingMode', 'Set the masking mode (off, preview, on).', $body([
                    'mode' => ['type' => 'string', 'enum' => ['off', 'preview', 'on']],
                    'remove_exceptions' => ['type' => 'boolean', 'description' => 'With off or preview: also end the real-value access roles were given while masking was turned on.'],
                ])),
            ],
            $base . '/table' => [
                'get' => $op('getDataMaskingTables', 'Classified tables per covered database service.'),
            ],
            $base . '/column' => [
                'get' => $op('getDataMaskingColumns', 'Classified columns with evidence and masked examples; `why` says in a few words why a column is masked or to review.', [
                    'parameters' => [$query('service', 'Service name.'), $query('table', 'Table name.')],
                ]),
                'patch' => $op('decideDataMaskingColumnById', 'Decide a column given by id in the body (any column name), or many with ids.', $body([
                    'id' => ['type' => 'string', 'description' => 'service.table.column'],
                    'ids' => ['type' => 'array', 'items' => ['type' => 'string'], 'maxItems' => 500, 'description' => 'Instead of id: the same class and reason for all of these columns, or for none when one is not found.'],
                    'class' => ['type' => 'string', 'nullable' => true],
                    'reason' => ['type' => 'string', 'nullable' => true, 'maxLength' => 200, 'description' => 'Why, with class null.'],
                    'undecided' => ['type' => 'boolean', 'description' => 'true instead of class: take the decision back.'],
                    'format' => $format,
                    'linked' => $linked,
                ])),
            ],
            $base . '/column/{id}' => [
                'patch' => $op('decideDataMaskingColumn', 'Decide a column: a class id masks it, null marks it not personal.', $body([
                    'class' => ['type' => 'string', 'nullable' => true],
                    'reason' => ['type' => 'string', 'nullable' => true, 'maxLength' => 200],
                    'undecided' => ['type' => 'boolean'],
                    'format' => $format,
                    'linked' => $linked,
                ]) + ['parameters' => [[
                    'name' => 'id', 'in' => 'path', 'required' => true, 'description' => 'service.table.column',
                    'schema' => ['type' => 'string'],
                ]]]),
            ],
            $base . '/scan' => [
                'post' => $op('startDataMaskingScan', 'Start a background classification scan, or look at single tables at once.', $body([
                    'service' => ['type' => 'string'],
                    'tables' => ['type' => 'array', 'items' => ['type' => 'string'], 'maxItems' => 50, 'description' => 'Names of tables of the service: looks at these only, now, and answers '
                        . 'with their columns (`resource`, as GET column) instead of the overview. Tables a scan has seen stay as they are. Neither the mode nor a default changes. '
                        . '`complete`: false when a table was left for lack of time (send it again) or could not be read; `tables` says which.'],
                    'sample' => ['type' => 'boolean', 'description' => 'Also sample services that bill per query (Snowflake).'],
                ])),
            ],
            $base . '/callers' => [
                'get' => $op('getDataMaskingCallers', 'Everybody who reads data (keys, agents, admins, people), whether they get masked or real values, the people behind each and what they read.', [
                    'parameters' => [$query('service', 'Service name: only what they read of it.'), $query('table', 'Table name, with service.')],
                ]),
                'patch' => $op('setDataMaskingCallers', 'Give callers masked or real values, all changes or none. Any admin can mask; real values need the super admin when there is one. `previous` of the answer, sent as `previous`, takes it back.', $body($callers)),
            ],
            $base . '/callers/preview' => [
                'post' => $op('previewDataMaskingCallers', 'What setDataMaskingCallers would change, with the same body: every column now and then, with an example, the recent calls of the caller that read, filtered or sorted by it, and what stops working; the same for callers that change with them, and the scripts and scheduled tasks that read personal columns when new_keys changes. Nothing is stored.', $body($callers)),
            ],
            $base . '/rehearsal' => [
                'get' => $op('getDataMaskingRehearsalResult', 'How the calls of these callers ended since a change was made, without those of the admin interface.', [
                    'parameters' => [$query('since', 'Time of the change, for example 2026-01-31T14:05:00Z.'), $query('callers', 'kind|id of each, with commas between them, as a rehearsal names them.')],
                ]),
                'post' => $op('rehearseDataMaskingChange', 'What a planned change does to the programs that call the API: for each caller the kinds of calls recorded lately, how many are answered as before, how many change and how many are not known, with the columns, the type of their values before and after, and the filters, look-ups, sortings and groupings that stop. From the settings and the request log; nothing is stored.', $body([
                    'callers' => ['type' => 'object', 'description' => 'The body of setDataMaskingCallers.'],
                    'columns' => ['type' => 'array', 'items' => ['type' => 'object'], 'description' => 'Decisions about columns: [{service, table, column, class, format}].'],
                    'stop' => ['type' => 'array', 'items' => ['type' => 'integer'], 'description' => 'Ids of API keys that would be stopped, replaced or deleted.'],
                    'limit' => ['type' => 'object', 'description' => 'A rate limit as system/limit takes it.'],
                    'role' => ['type' => 'object', 'description' => '{id, access}: all rows of role_service_access of a role as they would be.'],
                ])),
            ],
            $base . '/access' => [
                'get' => $op('getDataMaskingAccess', 'Who sees real values: admins, AI sessions, roles.'),
                'patch' => $op('setDataMaskingAccess', 'Change who sees real values (loosening needs the super admin).', $body([
                    'roles' => ['type' => 'array', 'items' => ['type' => 'object', 'properties' => [
                        'role_id' => ['type' => 'integer'],
                        'enabled' => ['type' => 'boolean', 'description' => 'The role sees real values.'],
                        'scope' => ['type' => 'string', 'enum' => ['all', 'except_restricted']],
                        'enforce' => ['type' => 'boolean', 'description' => 'The role is masked in every mode, also off and preview. Not together with enabled.'],
                        'set_by_turn_on' => ['type' => 'boolean', 'description' => 'With enabled: given while turning masking on.'],
                    ]]],
                    'admins' => ['type' => 'object'],
                    'ai' => ['type' => 'string', 'enum' => ['masked', 'same_as_admins']],
                    'version' => ['type' => 'string', 'description' => 'As returned by GET; 409 when it changed since.'],
                ])),
            ],
            $base . '/mask' => [
                'get' => $op('getDataMaskingFormats', 'Mask format per class.'),
                'patch' => $op('setDataMaskingFormats', 'Change mask formats.'),
            ],
            $base . '/rule' => [
                'get' => $op('getDataMaskingRules', 'Custom detection rules.'),
                'post' => $op('addDataMaskingRule', 'Add a custom detection rule.', $body([
                    'match' => ['type' => 'string', 'enum' => ['name', 'value']],
                    'pattern' => ['type' => 'string', 'maxLength' => 500],
                    'class' => ['type' => 'string'],
                ])),
            ],
            $base . '/rule/{id}' => [
                'delete' => $op('deleteDataMaskingRule', 'Delete a custom detection rule.', ['parameters' => [[
                    'name' => 'id', 'in' => 'path', 'required' => true, 'schema' => ['type' => 'integer'],
                ]]]),
            ],
            $base . '/rule/test' => [
                'post' => $op('testDataMaskingRule', 'Show which columns a pattern would match.'),
            ],
            $base . '/rule/builtin' => [
                'get' => $op('getDataMaskingBuiltinRules', 'Built-in detectors per class.'),
            ],
            $base . '/activity' => [
                'get' => $op('getDataMaskingActivity', 'Masking activity, newest first.', [
                    'parameters' => [
                        $query('kind', 'One kind or a comma list.'),
                        $query('limit', 'Max rows (default 200, max 1000).'),
                        $query('before', 'Only rows older than this activity id (paging).'),
                        $query('undo', 'true: say with each row whether it can be taken back now.'),
                        $query('grouped', 'true: one row per action, with all that one request or all requests with the same change_id wrote (entries), and undone once it was taken back. text names all callers, or the first two and how many more.'),
                    ],
                ]),
            ],
            $base . '/activity/{id}/undo' => [
                'post' => $op('undoDataMaskingActivity', 'Take back the change a row of the activity tells of: who gets masked values, or a decision about columns. '
                    . 'Needs the same right as the change. 409 with context.reason (not_kept, changed_since, gone, taken_back) when something it set was changed since, or when it is no such change.', [
                    'parameters' => [
                        ['name' => 'id', 'in' => 'path', 'required' => true, 'schema' => ['type' => 'integer']],
                        $query('whole', 'true: everything the same action changed, all of it or nothing.'),
                        $query('change_note', 'Why, up to 200 signs; reason in the body does the same.'),
                    ],
                ]),
            ],
        ];
    }
}
