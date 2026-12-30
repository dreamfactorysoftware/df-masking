<?php

namespace DreamFactory\Core\Masking\Resources;

use DreamFactory\Core\Masking\Sheet\Sheet;
use DreamFactory\Core\System\Components\RuleError;

/** system/data_sheet: which values every role gets of every table, by kind of personal data. */
class DataSheet extends DataRuleResource
{
    /** It reads the tables Data Masking has had from its first version on. */
    public static function available(): bool
    {
        return class_exists('DreamFactory\\Core\\System\\Components\\ApiRights');
    }

    protected function handleGET()
    {
        $this->requireSetUp();
        if ((string)$this->resourcePath !== '') {
            throw RuleError::of(404, 'not_found', "There is nothing at '{$this->name}/{$this->resourcePath}'.");
        }
        $service = $this->request->getParameter('service');
        $role = $this->request->getParameter('role');
        if ($service !== null && !is_string($service)) {
            throw RuleError::of(400, 'service', "'service' is the name of an API.");
        }
        if ($role !== null && $role !== '' && (!is_scalar($role) || preg_match('/^[1-9]\d{0,9}$/D', (string)$role) !== 1)) {
            throw RuleError::of(400, 'role', "'role' is the id of a role.");
        }

        return Sheet::of($service === '' ? null : $service, $role === null || $role === '' ? null : (int)$role);
    }

    protected function getApiDocPaths()
    {
        $object = ['type' => 'object'];
        $list = ['type' => 'array', 'items' => $object];

        return [
            '/' . strtolower($this->name) => [
                'get' => [
                    'summary'     => 'Which personal data every role gets, by table and kind.',
                    'description' => 'For administrators without a role. `by` names the roles that can read the table: covered, real, or part when some ' .
                        'columns of the kind come real. AI sessions have an entry `role:4:ai` only where they get something else than the role.',
                    'operationId' => 'get' . camelize($this->getServiceName()) . 'DataSheet',
                    'parameters'  => [
                        ['name' => 'service', 'in' => 'query', 'schema' => ['type' => 'string'], 'description' => 'Only this API.'],
                        ['name' => 'role', 'in' => 'query', 'schema' => ['type' => 'integer'], 'description' => 'Only this role.'],
                    ],
                    'responses'   => [
                        '200' => ['description' => 'The sheet', 'content' => ['application/json' => ['schema' => ['type' => 'object', 'properties' => [
                            'version' => ['type' => 'string'], 'apis' => $list, 'tables' => $list, 'roles' => $object, 'yes' => $list, 'hours' => $list,
                            'you' => $object, 'meta' => $object,
                        ]]]]],
                        '404' => ['description' => 'No such API or role: `error.context.code` is service or role.'],
                    ],
                ],
            ],
        ];
    }
}
