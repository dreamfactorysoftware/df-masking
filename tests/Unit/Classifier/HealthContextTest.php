<?php

namespace DreamFactory\Core\Masking\Tests\Unit\Classifier;

use DreamFactory\Core\Masking\Classifier\ColumnMeta;
use DreamFactory\Core\Masking\Classifier\Engine;
use DreamFactory\Core\Masking\Classifier\NameOnly;
use DreamFactory\Core\Masking\Classifier\Ruleset;
use DreamFactory\Core\Masking\Classifier\TableMeta;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Names such as "condition", "procedure", "result" or "rx" mean health data in one table and
 * something else in the next. The table name, the other columns and the rest of the name decide:
 * next to other health data they wait for review, anywhere else they stay what they were. A name
 * that says what else it is about ("payment_result") stays what it was next to health data too.
 */
final class HealthContextTest extends TestCase
{
    /** @param array<string,string> $columns name => DreamFactory type */
    private static function classify(string $table, array $columns, string $mode = Engine::MODE_HYBRID, ?array $rows = null, array $keys = []): array
    {
        $metas = [];
        foreach ($columns as $name => $type) {
            $metas[] = new ColumnMeta($name, $type, $type, isPrimaryKey: ($keys[$name] ?? '') === 'primary', isForeignKey: ($keys[$name] ?? '') === 'foreign');
        }
        $meta = new TableMeta('', $table, $table, 'table', $metas);
        $engine = Ruleset::engine('2026-12-01');
        $sample = $rows === null ? null : ['rows' => $rows, 'ordered' => 'pk', 'error' => null, 'queries' => 1];

        return $engine->classifyTable($meta, $engine->tableContexts([$meta])[$table], $sample, $mode);
    }

    public static function ambiguous(): array
    {
        return array_combine($names = ['condition', 'conditions', 'procedure', 'result', 'results', 'test_result', 'dosage', 'vaccine'],
            array_map(fn ($n) => [$n], $names));
    }

    #[DataProvider('ambiguous')]
    public function testAnAmbiguousNameWaitsForReviewNextToHealthColumns(string $name): void
    {
        foreach ([Engine::MODE_HYBRID, Engine::MODE_NAME_ONLY] as $mode) {
            $v = self::classify('records', [$name => 'string', 'diagnosis_code' => 'string', 'amount' => 'decimal'], $mode);
            $this->assertSame(['review', 'special_category', 45], [$v[$name]['verdict'], $v[$name]['class'], $v[$name]['confidence']]);
            $this->assertSame('clear', $v['amount']['verdict'], 'only names that can mean health data are looked at');
        }
        // The table name is enough too.
        $this->assertSame('review', self::classify('hospital_visits', [$name => 'string'])[$name]['verdict']);
    }

    #[DataProvider('ambiguous')]
    public function testTheSameNameStaysClearInAnOrdinaryTable(string $name): void
    {
        $v = self::classify('products', [$name => 'string', 'sku' => 'string', 'price' => 'decimal']);
        $this->assertSame('clear', $v[$name]['verdict']);
        $this->assertNull($v[$name]['class']);
    }

    public static function healthNeighbours(): array
    {
        $out = [
            'patient_id bigint' => ['patient_id', 'bigint'],
            'patient_id decimal: a key without a scale' => ['patient_id', 'decimal'],
            'vaccination_date date' => ['vaccination_date', 'date'],
        ];
        foreach (['patient_name', 'paciente', 'diagnosis', 'diagnoses', 'icd_code', 'icd10', 'cpt_code', 'hcpcs', 'medication', 'medicine',
            'prescription_id', 'drug_name', 'clinical_status', 'disease', 'illness', 'allergies', 'surgery', 'vaccination', 'immunization',
            'immunisation', 'blood_type', 'blood_group', 'blood_pressure', 'health_record_no', 'medical_record_number', 'medical_history',
            'medical_condition', 'medical_note', 'medical_notes', 'medical_procedure', 'medical_treatment'] as $name) {
            $out[$name] = [$name, 'string'];
        }

        return $out;
    }

    #[DataProvider('healthNeighbours')]
    public function testAColumnThatHoldsHealthDataIsContext(string $neighbour, string $type): void
    {
        $v = self::classify('records', [$neighbour => $type, 'result' => 'string', 'condition' => 'string', 'procedure' => 'string']);
        foreach (['result', 'condition', 'procedure'] as $name) {
            $this->assertSame(['review', 45], [$v[$name]['verdict'], $v[$name]['confidence']], $name);
        }
    }

    public static function otherNeighbours(): array
    {
        return [
            'a flag' => ['prescription_required', 'boolean'],
            'a flag by its type' => ['prescription', 'boolean'],
            'a flag stored as text' => ['prescription_required', 'string'],
            'a flag stored as a number' => ['is_drug', 'smallint'],
            'an amount' => ['drug', 'decimal'],
            'an amount in cents' => ['medication_cost', 'integer'],
            'a count' => ['patient_count', 'integer'],
            'a benefit' => ['health_insurance_plan', 'string'],
            'another benefit' => ['dental', 'string'],
            'leave' => ['medical_leave', 'integer'],
            'a place' => ['pharmacy', 'string'],
            'another place' => ['hospital_code', 'string'],
            'a job' => ['doctor', 'string'],
            'a customs reference' => ['mrn', 'string'],
        ];
    }

    /** One column about a benefit, a place, a flag or an amount does not make an order or payroll table a health table. */
    #[DataProvider('otherNeighbours')]
    public function testOtherColumnsAreNoContext(string $neighbour, string $type): void
    {
        $v = self::classify('records', [$neighbour => $type, 'result' => 'string', 'conditions' => 'string', 'procedure' => 'string', 'test_result' => 'string']);
        foreach (['result', 'conditions', 'procedure', 'test_result'] as $name) {
            $this->assertSame('clear', $v[$name]['verdict'], $name);
        }
    }

    public function testFlagAndAmountNamesAreNoContext(): void
    {
        $names = array_map(static fn (string $word) => "{$word}_medication", ['is', 'has', 'needs', 'requires']);
        foreach (['required', 'needed', 'allowed', 'flag', 'enabled', 'count', 'total', 'amount', 'cost', 'price', 'fee', 'charge', 'tax',
            'deduction', 'allowance', 'discount', 'budget'] as $word) {
            $names[] = "medication_$word";
        }
        foreach ($names as $name) {
            $this->assertSame('clear', self::classify('records', [$name => 'string', 'result' => 'string'])['result']['verdict'], $name);
        }
    }

    /** Places and jobs count in a table name and in the same name. */
    public function testPlacesCountInTableNamesAndInTheSameName(): void
    {
        foreach (['patient_visits', 'medical_events', 'healthcare_events', 'clinic_events', 'hospital_visits', 'pharmacy_orders', 'physician_visits',
            'doctor_visits', 'nurse_visits', 'dental_records', 'dentist_visits', 'lab_results', 'lab_tests', 'laboratory_results', 'laboratory_tests'] as $table) {
            $this->assertSame('review', self::classify($table, ['result' => 'string'])['result']['verdict'], $table);
        }
        $v = self::classify('records', ['dental_procedure' => 'string', 'procedure_clinic' => 'string', 'procedure' => 'string']);
        $this->assertSame('review', $v['dental_procedure']['verdict']);
        $this->assertSame('review', $v['procedure_clinic']['verdict']);
        $this->assertSame('clear', $v['procedure']['verdict']);
    }

    /** A word in front that names another subject decides, whatever is in the other columns. */
    public function testAnotherSubjectInFrontKeepsANameOut(): void
    {
        $other = ['payment_result', 'item_condition', 'performance_result', 'inspection_result', 'heat_treatment', 'stored_procedure',
            'operating_procedure', 'customs_procedure', 'customs_procedure_code', 'stored_procedure_code'];
        $health = ['test_result', 'exam_result', 'a1c_result', 'patient_condition', 'member_condition', 'heart_condition', 'primary_procedure', 'lab_procedure', 'laboratory_procedure', 'cancer_treatment',
            'result_value', 'treatment_plan', 'procedure_description', 'covid_vaccine', 'physical_therapy'];
        $v = self::classify('visits', array_fill_keys(array_merge(['diagnosis'], $other, $health), 'string'));
        foreach ($other as $name) {
            $this->assertSame('clear', $v[$name]['verdict'], $name);
        }
        foreach ($health as $name) {
            $this->assertSame(['review', 'special_category'], [$v[$name]['verdict'], $v[$name]['class']], $name);
        }
        // The same in a table whose name mentions health.
        $this->assertSame('clear', self::classify('patient_payments', ['payment_result' => 'string'])['payment_result']['verdict']);
    }

    /** Kinds of tests, body parts and words such as "primary" say nothing else than the ambiguous word itself. */
    public function testPlainWordsInFrontKeepANameIn(): void
    {
        $names = array_map(static fn (string $word) => "{$word}_result", explode(' ', 'test exam examination screening scan imaging sample specimen culture biopsy pathology radiology lab '
            . 'laboratory blood urine stool glucose cholesterol pcr antigen antibody covid flu mri ct ecg ekg eeg '
            . 'ultrasound xray ray cancer heart cardiac skin kidney liver lung eye respiratory mental surgical acute '
            . 'chronic underlying existing known abnormal normal critical primary secondary principal main other current '
            . 'previous past prior new initial first last latest final preliminary planned performed ordered requested '
            . 'billed admission admitting discharge visit encounter inpatient outpatient emergency'));
        $v = self::classify('visits', array_fill_keys(array_merge(['diagnosis'], $names), 'string'));
        foreach ($names as $name) {
            $this->assertSame(str_starts_with($name, 'lab') ? 'enforce' : 'review', $v[$name]['verdict'], $name);
        }
    }

    /** MRN is a medical record number in a hospital and a movement reference number at customs. */
    public function testACustomsDeclarationIsNotAHealthTable(): void
    {
        $v = self::classify('declarations', ['id' => 'integer', 'mrn' => 'string', 'procedure_code' => 'string', 'commodity_code' => 'string', 'result' => 'string', 'gross_mass' => 'decimal']);
        $this->assertSame('enforce', $v['mrn']['verdict']);
        $this->assertSame(['review', 45], [$v['procedure_code']['verdict'], $v['procedure_code']['confidence']], 'to review in any table');
        foreach (['commodity_code', 'result', 'gross_mass'] as $name) {
            $this->assertSame('clear', $v[$name]['verdict'], $name);
        }
        $this->assertSame('review', self::classify('clients', ['mrn' => 'string', 'procedure_code' => 'string'])['procedure_code']['verdict'], 'a table of people');
        $this->assertSame('enforce', self::classify('records', ['patient_id' => 'integer', 'procedure_code' => 'string'])['procedure_code']['verdict']);
    }

    public function testAClaimIsNotAlwaysAMedicalClaim(): void
    {
        foreach (['claims', 'expense_claims', 'warranty_claims', 'freight_claims', 'insurance_claims'] as $table) {
            $this->assertSame('clear', self::classify($table, ['claim_no' => 'string', 'procedure' => 'string', 'amount' => 'decimal'])['procedure']['verdict'], $table);
        }
        $this->assertSame('review', self::classify('claims', ['diagnosis_code' => 'string', 'procedure' => 'string'])['procedure']['verdict']);
        $this->assertSame('review', self::classify('medical_claims', ['procedure' => 'string'])['procedure']['verdict']);
    }

    public function testAColumnIsNotItsOwnNeighbour(): void
    {
        // "drug" is a health word: alone it waits for review, a second health column confirms it.
        $this->assertSame('review', self::classify('items', ['drug' => 'string'])['drug']['verdict']);
        $this->assertSame('enforce', self::classify('items', ['drug' => 'string', 'prescription_id' => 'integer'])['drug']['verdict']);
        // The rest of a name counts: "medical result".
        $this->assertSame('review', self::classify('items', ['medical_result' => 'string'])['medical_result']['verdict']);
    }

    public static function claimColumns(): array
    {
        return [
            'member number' => ['member_number', 'string', 'special_category'],
            'member number as a number' => ['member_no', 'integer', 'special_category'],
            'subscriber id' => ['subscriber_id', 'string', 'special_category'],
            'policy number' => ['policy_nbr', 'string', 'special_category'],
            'service date' => ['service_date', 'date', 'special_category'],
            'date of service' => ['date_of_service', 'timestamp', 'special_category'],
            'dos' => ['dos', 'date', 'special_category'],
            'denial code' => ['denial_code', 'string', 'special_category'],
            'denial reason' => ['denial_reason', 'string', 'special_category'],
            'notes' => ['reviewer_notes', 'text', 'free_text_pii'],
            'comment' => ['comment', 'text', 'free_text_pii'],
        ];
    }

    #[DataProvider('claimColumns')]
    public function testNumbersDatesCodesAndNotesNextToHealthDataWaitForReview(string $name, string $type, string $class): void
    {
        foreach ([Engine::MODE_HYBRID, Engine::MODE_NAME_ONLY] as $mode) {
            $v = self::classify('records', [$name => $type, 'diagnosis' => 'string', 'amount' => 'decimal'], $mode);
            $this->assertSame(['review', $class], [$v[$name]['verdict'], $v[$name]['class']]);
            $this->assertSame('clear', $v['amount']['verdict']);
            $this->assertSame('clear', self::classify('records', [$name => $type, 'amount' => 'decimal'], $mode)[$name]['verdict'], 'nothing else about health');
        }
    }

    /** The names of key columns are looked at, whatever the key is made of; ordinary keys stay what they are. */
    public function testAKeyThatNamesAPersonNextToHealthDataWaitsForReview(): void
    {
        foreach (['member_id', 'subscriber_id', 'policy_id', 'beneficiary_id'] as $name) {
            foreach (['', 'primary', 'foreign'] as $key) {
                foreach (['integer', 'bigint', 'uuid', 'string'] as $type) {
                    foreach ([Engine::MODE_HYBRID, Engine::MODE_NAME_ONLY] as $mode) {
                        $columns = ['id' => 'integer', $name => $type, 'provider_id' => 'integer'];
                        $v = self::classify('records', $columns + ['diagnosis' => 'string'], $mode, null, [$name => $key]);
                        $this->assertSame(['review', 'special_category', 45], [$v[$name]['verdict'], $v[$name]['class'], $v[$name]['confidence']], "$name $key $type $mode");
                        $this->assertSame(['clear', 'clear'], [$v['id']['verdict'], $v['provider_id']['verdict']]);
                        $this->assertSame('clear', self::classify('records', $columns, $mode, null, [$name => $key])[$name]['verdict'], 'nothing about health');
                    }
                }
            }
        }
    }

    /** The values of a key are not looked at, whatever they resemble. */
    public function testTheValuesOfAMemberNumberDoNotDecide(): void
    {
        $rows = array_map(static fn (int $i) => ['member_id' => 4111111111111111, 'diagnosis' => 'asthma'], range(1, 30));
        $v = self::classify('records', ['member_id' => 'bigint', 'diagnosis' => 'string'], Engine::MODE_HYBRID, $rows)['member_id'];
        $this->assertSame(['review', 'special_category', 45], [$v['verdict'], $v['class'], $v['confidence']]);
    }

    /** A key is what it is called only when its name ends so; its values never decide. */
    public function testNamesOfKeysAskForReview(): void
    {
        $columns = ['id' => 'integer', 'ssn' => 'integer', 'email_id' => 'integer', 'diagnosis_id' => 'integer', 'phone_type' => 'integer'];
        $rows = array_map(static fn (int $i) => ['id' => $i, 'ssn' => 123450000 + $i, 'email_id' => $i, 'diagnosis_id' => $i, 'phone_type' => 1], range(1, 30));
        $v = self::classify('people', $columns, Engine::MODE_HYBRID, $rows, array_fill_keys(array_keys($columns), 'foreign'));
        $this->assertSame(['review', 'national_id', 45], [$v['ssn']['verdict'], $v['ssn']['class'], $v['ssn']['confidence']]);
        foreach (['id', 'email_id', 'diagnosis_id', 'phone_type'] as $name) {
            $this->assertSame('clear', $v[$name]['verdict'], $name);
        }
        $this->assertSame('enforce', self::classify('people', ['ssn' => 'integer'])['ssn']['verdict'], 'no key: as before');
    }

    /** No column names an illness, but only a medical claim has all of these. */
    public function testTheColumnsOfAMedicalClaimAreHealthContext(): void
    {
        $v = self::classify('claims', ['claim_id' => 'integer', 'member_id' => 'integer', 'provider_id' => 'integer', 'billed_cents' => 'bigint',
            'service_date' => 'date', 'denial_code' => 'string', 'reviewer_notes' => 'text']);
        foreach (['member_id', 'service_date', 'denial_code', 'reviewer_notes'] as $name) {
            $this->assertSame('review', $v[$name]['verdict'], $name);
        }
        foreach (['claim_id', 'provider_id', 'billed_cents'] as $name) {
            $this->assertSame('clear', $v[$name]['verdict'], $name);
        }
        foreach ([
            'warranty_claims' => ['claim_no' => 'string', 'service_date' => 'date', 'denial_code' => 'string', 'notes' => 'text'],
            'appointments' => ['member_id' => 'integer', 'provider_id' => 'integer', 'service_date' => 'date', 'notes' => 'text'],
            'loan_applications' => ['applicant_id' => 'integer', 'denial_reason' => 'string', 'comments' => 'text'],
        ] as $table => $columns) {
            foreach (self::classify($table, $columns) as $name => $verdict) {
                $this->assertSame('clear', $verdict['verdict'], "$table.$name");
            }
        }
    }

    public function testNamesWithAnotherMeaningAreNotHealthData(): void
    {
        $v = self::classify('interfaces', ['rx' => 'integer', 'tx' => 'integer', 'rx_bytes' => 'bigint', 'rx_power' => 'decimal']);
        foreach ($v as $name => $verdict) {
            $this->assertSame('clear', $verdict['verdict'], $name);
        }
        $v = self::classify('shipments', ['customs_procedure_code' => 'string', 'customs_procedure' => 'string', 'cpt' => 'string']);
        foreach ($v as $name => $verdict) {
            $this->assertSame('clear', $verdict['verdict'], $name);
        }
        $this->assertSame('clear', self::classify('jobs', ['stored_procedure' => 'string', 'procedure_name' => 'string'])['stored_procedure']['verdict']);
    }

    /** Values add to a name in the review band but do not decide an ambiguous name on their own. */
    public function testValuesDoNotDecideAnAmbiguousName(): void
    {
        $rows = [];
        for ($i = 0; $i < 40; $i++) {
            $rows[] = ['condition' => 'E' . (10 + $i % 30) . '.' . ($i % 10), 'diagnosis' => 'x'];
        }
        $v = self::classify('records', ['condition' => 'string', 'diagnosis' => 'string'], Engine::MODE_HYBRID, $rows)['condition'];
        $this->assertSame('review', $v['verdict']);
        $this->assertGreaterThan(45, $v['confidence']);
    }

    public function testNumericLabResultsAreHealthData(): void
    {
        $v = self::classify('visits', ['lab_result' => 'decimal', 'lab_result_value' => 'double', 'lab_result_id' => 'integer', 'lab_result_date' => 'date']);
        $this->assertSame('enforce', $v['lab_result']['verdict']);
        $this->assertSame('enforce', $v['lab_result_value']['verdict']);
        $this->assertSame('clear', $v['lab_result_id']['verdict'], 'a key');
        $this->assertSame('clear', $v['lab_result_date']['verdict'], 'a date');
    }

    public function testEvidenceSaysWhy(): void
    {
        $lines = fn (array $columns, string $name): array => array_column(NameOnly::classifyTable('records', $columns)[$name]['evidence']['lines'], 'text');
        $this->assertContains('Column name "result" next to other health data', $lines(['result' => 'varchar(50)', 'diagnosis' => 'varchar(50)'], 'result'));
        $this->assertContains('Column name "treatment"', $lines(['treatment' => 'varchar(50)'], 'treatment'));
        $this->assertContains('Column name "result" matches no class', $lines(['result' => 'varchar(50)'], 'result'));
    }

    /** A result inside a JSON document follows the table it is in. */
    public function testJsonDocumentsUseTheSameContext(): void
    {
        $rows = array_fill(0, 20, ['payload' => json_encode(['result' => 'positive', 'ref' => 'x1'])]);
        $this->assertSame('clear', self::classify('events', ['payload' => 'text'], Engine::MODE_HYBRID, $rows)['payload']['verdict']);
        $this->assertSame('review', self::classify('clinic_events', ['payload' => 'text'], Engine::MODE_HYBRID, $rows)['payload']['verdict']);
        $rows = array_fill(0, 20, ['payload' => json_encode(['lab_result' => 'positive', 'ref' => 'x1'])]);
        $this->assertSame('enforce', self::classify('events', ['payload' => 'text'], Engine::MODE_HYBRID, $rows)['payload']['verdict']);
    }

    public function testOrdinaryNamesKeepTheirResults(): void
    {
        $want = [];
        $tables = [];
        foreach (file(__DIR__ . '/fixtures/ordinary_names.csv', FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) as $line) {
            if ($line[0] === '#') {
                continue;
            }
            [$table, $column, $type, $hybrid, $nameOnly] = str_getcsv($line, ',', '"', '');
            $tables[$table][$column] = $type;
            $want["$table.$column"] = [$hybrid, $nameOnly];
        }
        $this->assertGreaterThan(200, count($want));
        $got = [];
        foreach ($tables as $table => $columns) {
            $hybrid = self::classify($table, $columns);
            $nameOnly = self::classify($table, $columns, Engine::MODE_NAME_ONLY);
            foreach ($columns as $column => $_) {
                $got["$table.$column"] = array_map(
                    static fn (array $v) => $v['verdict'] . ':' . ($v['class'] ?? '-') . ':' . $v['confidence'],
                    [$hybrid[$column], $nameOnly[$column]]
                );
            }
        }
        $this->assertSame($want, $got);
    }
}
