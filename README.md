# df-masking: Data Masking and Compliance baselines for DreamFactory

`dreamfactory/df-masking` is a commercial (Gold) DreamFactory package with two features:

- **Data Masking** finds the sensitive columns in your SQL databases and masks their values in API
  responses. Apps, roles and AI/MCP tools get masked values. So do admins, until someone gives them
  access.
- **Compliance baselines** give you presets, live checklists and evidence exports for HIPAA,
  PCI DSS, GLBA, CJIS, GDPR, SOC 2 and ISO 27001. A baseline covers only the settings DreamFactory
  owns. It is not a certification.

The screens are in the admin app under **Security > Data Masking** and **Security > Compliance**
(in the command palette, Ctrl/Cmd-K, typing `pii`, `pci`, `phi` or `mask` lists Data Masking first).
On an instance without this package, those pages show DreamFactory's standard paywall on every
license (Gold included), like Rate Limiting, Scheduler and Reporting when their resource is missing.
This package is the backend: the classifier, the scanner, enforcement, the `system/data_masking` and
`system/security_baseline` APIs, and `php artisan df:masking`.

Installing the package changes nothing on its own: API responses stay byte-for-byte identical.
Masking starts **Off**. The first scan that finds columns moves it to **Preview**, unless someone
already chose a mode, or nothing calls the instance yet (see
[new instances](#new-instances)). Preview changes no response: the Activity tab records which callers would get
masked values, and from which tables. Values are masked only after an admin turns masking **On**, and
On is refused until a scan has found columns.

## Requirements

| | |
|---|---|
| DreamFactory | 7.8 or later 7.x, **Gold**. The package requires `dreamfactory/df-core ~1.0.4` and `dreamfactory/df-system ~0.6.2`. |
| License | `dreamfactory/df-masking` is distributed with the DreamFactory Gold package and is licensed under the DreamFactory Terms of Use ([LICENSE](LICENSE)); it is not licensed for other tiers. The instance's license level must be Gold: on other levels `system/data_masking` and `system/security_baseline` answer 403 ("Data Masking is not available for your license. Please upgrade to Gold."), `df:masking` keeps only `status`, `help`, `revoke` and `mode off`, and service changes start no background scan. Masking already turned on keeps applying. |
| PHP | 8.3 or later with `json` and `mbstring` (the DreamFactory images have both). |
| Databases | SQL services from `dreamfactory/df-sqldb` and its connectors (MySQL/MariaDB, PostgreSQL, SQL Server, SQLite, Oracle, Snowflake and others) are the covered service types. |
| System database | MySQL/MariaDB, PostgreSQL, SQL Server or SQLite (see [System databases](#system-databases)). |
| Cache | Any Laravel cache store for one node; several nodes need one shared store (see [Several DreamFactory nodes](#several-dreamfactory-nodes)). |
| Optional | `dreamfactory/df-compliance` (root admin), `dreamfactory/df-limits` and `dreamfactory/df-logger` (checked by the Compliance baselines). |

---

## Quickstart

From nothing to masking On takes a few minutes.

### 1. Install the package

Skip this step if your Gold build already includes `dreamfactory/df-masking`. Otherwise add the
package's GitHub repository and require it:

```bash
cd /opt/dreamfactory
composer config repositories.df-masking vcs https://github.com/dreamfactorysoftware/df-masking
composer require "dreamfactory/df-masking:~0.1.0" --update-no-dev
```

### 2. Scan your databases

Data Masking scans the SQL databases you have added as DreamFactory services.

- **Existing install** (your databases are already services): run one command, or open
  **Security > Data Masking** and click **Scan databases**. `setup` creates the tables, scans every
  SQL service, and applies a baseline if you name one:

  ```bash
  php artisan df:masking setup                    # or: setup --baseline=hipaa
  ```

  `--baseline` takes `hipaa`, `pci_dss`, `glba`, `cjis`, `gdpr`, `soc2` or `iso27001`.
- **New install:** a default install has only the empty built-in `db`, so there is nothing to scan
  yet. Add your SQL databases as services first, then run `setup`. If you run `setup` before that, it
  ends with `Next: add a SQL database service, then run php artisan df:masking scan.` Once a scan has
  run (or the mode is Preview or On), each database service you add is scanned as soon as you create
  it.

A typical database takes a few seconds. When the first scan that finds columns finishes, the mode is
**Preview**.

### 3. Review, then turn masking On

1. In **Data Masking > Columns**, open **To review**. For each column pick **Keep masked**, **Not
   sensitive** or another class. Columns waiting for review are masked once masking is On.
2. Switch the mode to **On**, or run `php artisan df:masking mode on`.
3. Check: `php artisan df:masking status` prints `Mode: On` and the column counts.

Before you turn masking On for existing apps, read [What changes for apps in mode On](#what-changes-for-apps-in-mode-on).

### Docker

Run the commands inside the container as the web user:

```bash
docker exec -u www-data <container> php /opt/dreamfactory/artisan df:masking setup
docker exec -u www-data <container> php /opt/dreamfactory/artisan df:masking status
```

**Make the install survive container re-creation.** A package installed with `composer require`
inside a running container lives in that container's writable layer. Pulling a new image, or
re-creating the container for any other reason, removes it. The Data Masking settings survive in the
system database, but nothing enforces them, so apps get real values again and nothing warns you. Bake
the package into your image instead:

```dockerfile
FROM <your DreamFactory Gold image>
RUN cd /opt/dreamfactory && composer require dreamfactory/df-masking --no-interaction
```

After every deploy, `php artisan df:masking status` should exit 0. It exits 1 when the package or its
tables are missing, so you can use it in a deploy check or a container health check.

### Several DreamFactory nodes

All nodes must share one cache store (for example `CACHE_DRIVER=redis` or `memcached`). Data Masking
keeps its settings and table policies in the cache for up to an hour, under a version number that
every change bumps in that cache. With a per-node cache (`file`, `apc`), a change made through one
node does not reach the others: in a test with two nodes on one system database, after masking was
turned On through the Redis node, the node with a `file` cache kept serving real values until
`php artisan cache:clear` ran on it.

### Upgrading

Run `php artisan df:masking setup` again (or `php artisan migrate --force`, then a scan). `setup`
applies the package's pending migrations ("Updating Data Masking tables..."), re-scans, and is safe to
re-run on a live instance: `--mode` only ever raises the mode, and otherwise prints
`Masking is already On; leaving it On (use df:masking mode preview to lower it).`

The package's migrations are additive and portable across MySQL/MariaDB, PostgreSQL, SQL Server and
SQLite system databases.

### Turning it off, removing it

`php artisan df:masking mode off` (or the switch in the admin app) makes the package a no-op:
responses are byte-for-byte those of an instance without it, even with scan results stored.

To remove the package and its tables:

```bash
cd /opt/dreamfactory
php artisan migrate:reset --path=vendor/dreamfactory/df-masking/database/migrations --force
composer remove dreamfactory/df-masking
php artisan cache:clear
```

`migrate:reset --path` rolls back only this package's migrations. It drops the `dm_*`
tables and removes their rows from `migrations`. It lists DreamFactory's other migrations as
"Migration not found" and leaves them alone. If you already removed the package, drop the tables
(`dm_setting`, `dm_column`, `dm_mask_format`, `dm_rule`, `dm_admin_grant`, `dm_role_access`,
`dm_activity`, `dm_scan`, `dm_baseline`, `dm_caller_column`, `dm_decider`, `dm_question`,
`dm_question_link`, `dm_yes`) and delete the rows by exact name:

```sql
DELETE FROM migrations WHERE migration IN ('2026_10_29_000001_create_dm_tables',
  '2026_10_29_000003_dm_exact_names_and_scan_failures', '2026_10_29_000004_dm_scan_scope',
  '2026_10_29_000005_dm_scan_read_services', '2026_10_29_000100_create_dm_baseline_table',
  '2026_12_25_000001_dm_decision_reason', '2026_12_26_000001_dm_role_enforce', '2026_12_27_000001_dm_callers',
  '2026_12_28_000001_dm_caller_column', '2026_12_28_000002_dm_format_chosen', '2026_12_29_000001_dm_caller_column_format',
  '2026_12_29_000002_dm_decisions', '2026_12_29_000003_dm_later_columns');
```

Then run `php artisan cache:clear`. Leaving a row behind makes a later reinstall skip that
migration. Do not use a `LIKE` pattern: `'%_dm_%'` also matches df-compliance's
`2019_04_01_142947_add_is_root_admin_to_user`. The package's migrations drop its cached settings
themselves when they create or drop the tables, so a reinstall starts at mode Off, and mode On is
refused until a scan of the new install finds columns, even without `cache:clear`. Run `cache:clear`
anyway: until it runs, a node can keep a cached table policy. Once the package is gone, the admin
app's Data Masking and Compliance pages show DreamFactory's standard paywall, on Gold too.

---

## What changes for apps in mode On

These apply to callers who get masked values, on covered services, with masking On. In Preview and
Off, requests and response bodies are unchanged.

- **Values** come back in the column's mask format (see [Classes and formats](#classes-and-formats)).
- **Filters on masked columns match no rows.** A comparison the caller may not make on a masked
  column is unknown, like a comparison with SQL `NULL`, and a row is returned only when the whole
  filter is true. These comparisons are unknown:
  - on restricted and free-text columns: every operator except `IS NULL` and `IS NOT NULL`;
  - on identity and quasi-identifier columns: `LIKE`, `CONTAINS`, `STARTS WITH`, `ENDS WITH`, ranges
    (`<`, `>`, `<=`, `>=`), and `IN` / `NOT IN` lists of more than 25 values;
  - any function or expression over a masked column (`substr(ssn,1,3) = '123'`);
  - a filter that mentions a masked column and that Data Masking cannot parse with certainty.

  | Filter | Rows returned |
  |---|---|
  | `ssn = '123-45-6789'` | none |
  | `(state = 'IL') AND (ssn = '123-45-6789')` | none |
  | `(state = 'IL') OR (ssn = '123-45-6789')` | the IL rows |
  | `NOT (ssn = '123-45-6789')`, `ssn != '123-45-6789'` | none |
  | `email = 'jane@example.com'`, `email IN (...)` (up to 25 values) | the exact matches, as without masking |
  | `ssn IS NOT NULL` | as without masking |

  The answer never depends on the masked value, so a filter cannot be used to guess it, and an app
  that looks a record up by a masked value gets no record rather than someone else's. The response
  is still 200 and keeps DreamFactory's own shape (`count_only`, `include_count`, related records,
  JSON, XML and CSV): when nothing can match, DreamFactory receives an always-false filter such as
  `(id IS NULL) AND (id IS NOT NULL)`. This covers every spelling of the column (`customers.ssn`,
  `` `ssn` ``, `[ssn]`, `SSN`), `having`, and the filters DreamFactory uses to read related records.
  Look records up by id or by a column that is not masked.
- **Numeric keys** come back as a stand-in number (format `number`): negative, within the size of a
  signed column of its type, and the same for the same value in every table and answer. Records can be joined on it in
  the app. In a request it stands for no record: a filter, an id in the path or `ids` with a stand-in finds
  nothing. A filter with the stored number follows the rules above.
- **Sorting, grouping and functions in `fields`** on masked columns are left out of the request, and
  the response is 200. This covers `MAX(DISTINCT ssn)`, `MAX(ssn) AS m` and the other spellings above.
  DreamFactory used to answer 400 to some of these.
- **Lookups by id** on a masked id field (`id_field=ssn`, or the primary key when it is masked)
  follow the filter rule: they are unknown for restricted and free-text id fields, and for identity
  and quasi-identifier id fields with more than 25 ids. A read is answered the way DreamFactory
  answers ids that do not exist, without running the lookup: 404 `Record with identifier '•••' not
  found.` for `_table/{table}/{id}`, and 400 `Batch Error: Not all requested records could be
  retrieved.` for `ids=` and for records sent in the body. The batch holds a 404 for the first id,
  or one per id with `continue=true`. A write by such ids gets 400 `Writes may filter masked columns (ssn) only
  by exact match (=, IN), and never restricted or free-text columns.` Identity id fields such as
  `email` with up to 25 ids work as before.
- **Writes with a filter** (PUT, PATCH, DELETE) that compares a masked column in a way the caller may
  not get the same 400. Data Masking never rewrites a write's filter, because that could change
  other rows.
- **Updates** (PUT, PATCH, MERGE) treat masked values sent back as unchanged.
- **Inserts** (POST) that contain masked values (bullets, tokens of the column's class, or negative numbers for a
  key with stand-in numbers) get 400
  `Masked values can't be inserted. Send real values or leave the field out.` A null is a real null and
  is inserted.
- **Database errors** that can carry row data become
  `Database error during insert (SQLSTATE 23000). Data Masking removed the details.` (the operation is
  insert, update, delete, read, call or request). This applies to SQLSTATE classes 22, 23, 27, 38, 39,
  44 and P0, and to any message with DETAIL or CONTEXT lines or `key (...)=(...)`, in any server
  language. Other database errors keep their text with values removed. DreamFactory's own validation
  messages stay readable and keep the field names the caller sent, for example
  `Invalid field '1' in order by clause.`, `Invalid or unparsable field in filter request: 'nosuchcol'`
  and `Required field 'created_at' can not be NULL.`
- **Package export** (`POST system/package`) that includes covered `_table` data gets 403
  `Exporting table data needs real-value access. Ask the super admin for a grant, or export without
  table data.` Importing a package that contains masked values refuses those records (400 each).
- **Callers without a session** get masked values: scheduler tasks without a run-as app, queue, MQTT
  and AMQP workers, and `php artisan` commands that call the API. Give a scheduler task that needs
  real values a run-as app, and give that app's role real-value access (**Data Masking > Access >
  Roles**).
- **Event scripts and `platform.api` calls** are masked like the caller they run for.

Two DreamFactory behaviors to know when you write filters. DreamFactory reads `NOT` only at the
very start of a filter, so Data Masking writes the negations it produces as inverted comparisons
(`state != 'IL'`, `age <= 3`, `NOT IN`, `NOT LIKE`, `IS NOT NULL`). Parts of a filter with no unknown
comparison keep your text exactly, including `NOT`, `XOR` and `NOR`, and DreamFactory treats them as
it would without masking. DreamFactory also ignores filters sent as an array (`filter[]=...`),
so Data Masking leaves array forms (`filter[]`, `having[]`) as sent and reports nothing for them.
DreamFactory reads no `having` parameter at all; the string form is still checked in case a
connector reads it.

### Headers

An MCP client gets the masked fields with the result of a tool, not in a header of the REST call behind it:
`result._meta["dreamfactory/masked_fields"]` is a list of `{service, table, fields}`. It is missing when no
field was masked, and when the MCP server streams its answer. The header `X-DreamFactory-Masked-Fields` of
the MCP answer has the same names as `service.table.field`.

Data Masking decides on the server what each caller gets, from the mode and from who is calling. It
reads no request header of its own, and nothing a client sends can turn masking off. In mode On it
adds up to two response headers that say what it changed in that response. It never reads them from
requests: sending them changes nothing.

| Response header | Example | Means |
|---|---|---|
| `X-DreamFactory-Masked-Fields` | `email, ssn, orders_by_customer_id.card_number` | These fields are masked in this response. Fields of related records appear as `relation.field`. `*` is used for `_proc`, `_func` and `_spec?model=true` responses (the `_spec` body lists the fields in `masked_columns`). |
| `X-DreamFactory-Masking-Rewrites` | `filter:ssn, order:email` | Data Masking changed these parts of the request because they use a masked field. Sent even when the response contains no masked field. |

| Rewrites item | What happened |
|---|---|
| `filter:<field>`, `having:<field>` | Conditions on the field matched no rows (see **Filters on masked columns match no rows** above). A lookup by a masked id field found no record. |
| `filter:*` | A filter Data Masking could not check matched no rows. |
| `order:<field>`, `group:<field>` | The sort or grouping was left out. |
| `fields:<field>` | A function on the field, such as `MAX(ssn)`, was left out of `fields`. |

A rewritten filter never matches a row the original filter would not. Exact matches that still work
(`email = 'jane@example.com'`, `IN` with up to 25 values, `IS NULL`) are not reported. Items from the
requests DreamFactory makes internally while serving the request are included, for example
`filter:tax_ssn` when related records joined on a masked key were withheld.

```http
GET /api/v2/crm/_table/customers/1?fields=id,email,ssn

HTTP/1.1 200 OK
X-DreamFactory-Masked-Fields: email, ssn

{"id": 1, "email": "EMAIL_7f3a9c21", "ssn": "••••••••"}

GET /api/v2/crm/_table/customers?fields=id&filter=ssn like '123%'&order=email

HTTP/1.1 200 OK
X-DreamFactory-Masking-Rewrites: filter:ssn, order:email

{"resource": []}
```

**No header** means Data Masking changed nothing in that response: the mode is Off or Preview, the
caller sees real values for every field returned, no masked field was returned, or the service is
not covered. Don't rely on it to tell whether data is protected: services Data Masking cannot cover are never masked,
and scrubbed database error text is not reported. To see what an app gets, call the API with that
app's API key (Data Explorer, **Roles with read access**, **Copy curl**).

Values are comma-separated, capped at 1024 bytes, and end with `, +N more` when cut. Names are
percent-encoded (RFC 3986, UTF-8) outside visible ASCII, and so are `%` and `,`: split on `,`, trim,
and decode each item with `decodeURIComponent` or `rawurldecode`. A browser app on another origin can
read these headers only if the instance's CORS entry lists both under exposed headers. The admin
app's Data Explorer reads them: masked columns get an icon in their header, the toolbar shows a
**Masked** chip, and a line such as `Conditions on masked columns match no rows: ssn · Sort ignored
on masked columns: email` appears under the toolbar.

**One DreamFactory request header adds masking.** A request that carries `X-DreamFactory-Trace-Id`
counts as an AI session: masked unless **Access > AI and MCP sessions** is **Same as admins**, and in
mode On refused (403) by database services Data Masking cannot cover. The MCP daemons and AI Chat
send it on every call. DreamFactory also returns it on every response for log correlation. A gateway
or SDK that copies it into later requests turns them into AI sessions: more masking, never less. The
Activity tab labels these calls `(AI session)`.

---

## How it works

### Classification

The classifier is deterministic and uses no machine learning. Each column gets a score from column
name tokens (`ssn`, `email_addr`, `dob`), sampled values checked by validators (Luhn, SSN area rules,
IBAN mod-97, email syntax, phone shapes, identifiers inside short or long free text) and table context.

| Score | Verdict | Counted as | Effect |
|---|---|---|---|
| 70 or more | `masked` | masked | masked |
| 40 to 69 | `review` | to review | masked until an admin decides (fails closed) |
| below 40 | `clear` | not personal | not masked |

These bands apply when values were sampled. A column classified from its name alone (warehouses
scanned without `--sample`, and new columns before their first scan) is masked at 70 or more and to
review at 15 or more.

The three counts are disjoint and add up to the total, in the admin app, the API, the CLI and the
evidence export. Admin decisions are sticky: rescans, rules and baselines only add masking and never
clear it silently.

Sampled values only live in memory. The system database stores verdicts, evidence text and
examples that are already masked, never raw values.

A column with an IP name (`x_forwarded_for`) in which free-text detection finds only IP addresses
(`unknown, 203.0.113.7`) is classed as IP address, not Free text, and masked with the IP address
format; by default the token hides the whole value. Lists made only of addresses
(`203.0.113.7, 198.51.100.4`) are detected the same way in such columns; under other names they stay
not personal (see [Limits](#limits-v1)).

Health data is recognized by names such as `diagnosis`, `medication`, `lab_result`, `rx_number` or
`cpt_code`. Names that mean health data only in some tables depend on what is around them:

- `condition`, `procedure`, `result` and names built on them (`test_result`, `result_value`) are to review
  when the table name (`patient_visits`, `clinic_events`), another column or the rest of the name mentions
  health (evidence: `Column name "result" next to other health data`). In any other table they stay not
  sensitive.
- Another column mentions health when it holds health data or names a patient (`diagnosis`, `drug_name`,
  `patient_id`). Flags and amounts (`prescription_required`, `drug_cost`), benefits, places and jobs
  (`dental_plan`, `pharmacy`, `doctor`) and `mrn`, which is also a customs reference, do not count.
- A word in front that names another subject decides first: `payment_result`, `item_condition` and
  `stored_procedure` stay not personal next to health data too.
- `dosage` and `vaccine` are to review next to health data and in a table of people. `cpt` and `ndc` are
  masked next to health data only.
- `procedure_code`, and a text column named just `treatment`, `therapy`, `drug` or `rx`, are to review in
  any table. Next to health data `procedure_code`, `drug` and `rx` are masked, and in a table of people
  `treatment`, `therapy`, `drug` and `rx` are.

**Computed fields.** Virtual fields, and fields with a SELECT `db_function`, inherit the strictest
masking of the masked or to-review columns their expression reads (evidence: `Built from: first_name,
email`). A partial format (last 4, initial, year, span) is kept only when the expression reads exactly
one masked column; otherwise the field is redacted. An expression that Data Masking cannot check
(a subquery, or names that are not columns of the table) is to review, redacted; the admin app shows
it as **Redact** with **Choose a class**. `COUNT(...)` alone is not masked. An admin decision on the
field itself wins. Filters on a field whose FILTER `db_function` reads masked columns are unknown,
like filters on those columns.

When the expression is later removed or changed, the field stays masked, because automatic rescans
never remove masking. Its evidence then reads `Was built from: ssn` above `An earlier scan classified
this as National ID (masked); automatic rescans never remove masking (mark it not personal to clear
it)`. Mark it **Not personal** to clear it.

### Classes and formats

There are 23 classes in 4 tiers:

- **Restricted:** national ID, tax ID, passport number, driver's license, card number, card
  security code, bank account, credential, health and special category.
- **Identity:** email, phone, person name, street address, date of birth, IP address, username,
  precise location.
- **Quasi-identifiers:** postal code, gender, age, card expiry, personal financial.
- **Free text:** free text containing personal data.

Each class has a default format and a set of allowed formats:

| Format | What it returns |
|---|---|
| `redact` | `••••••••` |
| `last4` | `•••• •••• •••• 1234` |
| `initial` | `J••• D••` |
| `year` | `1984-••-••` |
| `token` | `EMAIL_7f3a9c21`: an HMAC that is stable per instance, so you can join on it |
| `null` | `null` |
| `year_month` | `2024-03`: the year and month as ISO 8601 writes them; dates only, chosen per column |
| `year_iso` | `2024`: the year as ISO 8601 writes it; dates only, chosen per column |
| `number` | `-1730442196`: whole-number keys only, see below |
| `span` | free text only: replaces the emails, phone numbers, card numbers and IDs it detects |

**Format of one column.** `PATCH data_masking/column` with `format` sets it for a column, `format: null` goes
back to the class. Dates of any class can show `year`, `year_month` or `year_iso`. The last two
are for programs that read dates: `2024-03` comes in place of the date, always with two digits for the month. Sent back in an update it leaves
the stored date as it is; a date with a day is stored. In a filter it finds no records, since no date is equal to a month. `formats` of a column lists its choices
with an example, the kind of value a program gets (`json_type`) and that value as it stands in the JSON (`json`), `dates` the other dates of its table and `linked` the keys to decide about together: linked by
a foreign key, or with the same key name. `linked: true` in the request decides those along with it.

**Numeric keys.** A masked column with whole numbers that the database declares as a key, or whose name ends
in `_id` or `Id` (not `national_id`, `tax_id` and the like, which name a person and no record), has the format `number` unless its class uses `token` or `null`. Declared keys are known from
the next scan on. The number is made with the token key, and only that key leads back to the stored value.
Types too small for it (`tinyint`, `mediumint`, decimals below 19 digits), zero and negative values give `null`.
A stand-in for an unsigned column is negative too: a client that reads such a column as an unsigned type needs
a signed one, or the column another format.

Other numbers and booleans come back as `null` under every format except `token`. Restricted classes never use
`token`, because hashing a list of likely values could reverse it. The token key is generated on first use and
stored encrypted with your `APP_KEY`. You can also set `DF_MASKING_TOKEN_KEY` (base64 of 32 bytes).

### Custom rules

A custom rule masks columns the classifier misses. It has a target (`name` matches column names, not
table names; `value` matches sampled values), a pattern and a class. Patterns are PCRE, written
without delimiters, case-insensitive, up to 500 characters. A pattern matches anywhere in the text
unless it is anchored with `^` and `$`.

The admin app reads each rule as a sentence and writes the pattern for you:

| Rule in the admin app | Pattern |
|---|---|
| Column name is `emp_ssn` or `social_sec` | `^(?:emp_ssn\|social_sec)$` |
| Column name contains `ssn` | `ssn` |
| Column name starts with `tax_` | `^tax_` |
| Column name ends with `_ssn` | `_ssn$` |
| Column values look like `AA######` | `^\p{L}{2}\d{6}$` |
| Column values contain `@example.com` | `@example\.com` |
| Column values start with `EMP-` | `^EMP-` |
| Column name matches regex, Column values match regex | the pattern as typed |

Several terms mean any of them. Terms are matched literally (the app escapes `.`, `(`, `|` and the
other regex characters). In `look like`, `A` is any letter and `#` any digit, in any script
(`\p{L}` and `\d` under the `u` flag); every other character is itself. Typing an example such as
`AB123456`, `Müller` or `山田-٣٤` turns it into `AA######`, `AAAAAA` or `AA-##` before anything is
sent; only that shape is tested and saved, never the example. A `#` in an example is a digit slot
too, so values that really contain `#` (`INV#00012`) need match regex.

A rule a Compliance baseline added is listed with its `title` ("Medical record, patient and chart
numbers"), which the admin app shows instead of the regex.

- **Value rules** mask a column when at least half of its sampled non-null values match, and at least
  3 do. Values are trimmed first, so space-padded `CHAR(n)` values match anchored patterns.
- **Adding a value rule** scans every active covered database again, so the rule applies without
  pressing Scan (`scan_started` in the answer). When a scan is running, the next one starts as it
  ends. An instance that was never scanned and whose mode is Off waits for its first scan, which
  applies the rule.
- **Name rules** apply to scanned columns at once, without a scan.
- **Rules only add masking.** When several rules match, the strictest class wins. A rule never
  clears or weakens a column, never changes a column an admin decided, and deleting it leaves the
  columns it masked masked.

- `member_number`, `subscriber_id`, `policy_number` and `beneficiary_number`, dates of service
  (`service_date`, `dos`), `denial_code`, `denial_reason` and `remark_code`, and free text (`notes`,
  `comment`, `remarks`) are to review next to health data only.
- A table also counts as health data when at least three of its columns are those of a medical claim
  (denial, date of service, member, provider, NPI, place of service).
- **Key columns** (primary and foreign keys, integer and UUID ids): the values are not looked at, the
  name is. A key whose name says it identifies a person (`ssn`, or `member_id`, `subscriber_id`,
  `policy_id` and `beneficiary_id` next to health data) is to review. Ordinary keys (`id`, `order_id`,
  `patient_id`) stay not personal, and say that they were not checked.
- **Checked or not.** A column in which nothing was found has `checked: false` when the scan could not
  look at its values, with `unchecked_reason`: `key_column`, `no_values` (an empty column, or names only)
  or `few_values` (fewer than 5). `checked` is about the scan, also when an admin has decided.

- **Why.** Each column that is masked or to review has `why: {code, text, by}`, one reason in a few words, such
  as "looks like a date of service". `by` says what it comes from: `name`, `values`, `both`, `rule` or `person`.
- **Single tables.** `POST data_masking/scan` with `{"service": "claims", "tables": ["visits"]}` looks at up to 50 tables at
  once and answers with their columns in `resource`. A table a scan has seen is left as it is unless it has a new
  column. `complete: false` means that a table was left for lack of time (`left`: send it again) or could not be read
  (`failed`). This is no scan of the database: the mode, the defaults and the scan history stay as they are.

### Modes

| Mode | Behavior |
|---|---|
| Off | No enforcement, no headers, no request activity rows. Setting changes are still logged, and AI sessions are still refused writes to the masking and baseline settings. |
| Preview | Responses unchanged, no headers. At most one "would mask" activity row per caller and table per hour, naming the columns (none when the response has no masked column). |
| On | Masks covered responses, including related records, before event scripts, caching, logging and response formatting (JSON, XML, CSV). See [What changes for apps in mode On](#what-changes-for-apps-in-mode-on). Responses report what changed in two headers (see [Headers](#headers)). |

- **Turning On** needs a completed scan that found at least one column. Before that, the API answers
  409 `Scan your databases before turning masking on.` and the CLI exits 1 with the same message. A
  scan of empty databases (a default install's built-in `db`) does not count, and only scans in this
  install's scan history count, so a reinstall starts over. `setup --mode=on` scans first.
- **Lowering from On** (to Preview or Off) needs the super admin; other admins get 403 `Only the super
  admin can lower the masking mode.` Raising the mode, and switching between Preview and Off, are
  always allowed. `php artisan df:masking mode ...` always works.
- **The first scan** that finds columns switches the mode to Preview only when nobody has chosen a
  mode yet. An Off chosen before the first scan (CLI or API) stays Off.
- <a id="new-instances"></a>**An instance that nothing calls yet** (no keys, people with a role, agents, MCP servers,
  script services, event scripts or scheduled tasks of its own) goes to On instead: keys made from then on, and AI signed in as an
  admin, get masked values; admins keep real ones. Every other instance keeps what its callers get.
  `defaults: {ask, new_keys, agent_as_admin, suggested}` is there to ask once whether both should be masked; it
  is answered by changing one of them or by `PATCH data_masking/callers` `{defaults_answered: true}`.
- **If the settings table cannot be read**, Data Masking keeps the last mode it read, or On when it
  knows none. An instance without the `dm_*` tables keeps the defaults (Off).
- **A request Data Masking cannot check** (for example because a `dm_*` table cannot be read) is
  passed through unchanged in Preview, and the error is logged (at most once a minute per PHP
  process). In mode On it is withheld: 500 `Data Masking could not check this request.` A response Data
  Masking cannot mask in mode On is withheld too: 500 `Data Masking could not mask this response, so
  it was withheld.`

### Who sees real values

| Caller | Access |
|---|---|
| Admins | Masked by default. Real-value access is `none`, `selected` (per admin, for 1h, 8h, 24h, 7d or until turned off) or `all`. To see what an app gets, call the API with that app's API key. |
| Roles | Can be given real values for all classes, or for all classes except restricted ones. Or they can be masked in every mode (see below). |
| AI and MCP sessions | Always masked by default. The alternative is "same as admins". When the mode is On, AI sessions are blocked from database services that masking cannot cover. They can read but never change masking or baseline settings. A request that carries `X-DreamFactory-Trace-Id` counts as an AI session (see [Headers](#headers)). |
| The super admin | The df-compliance root admin. Without df-compliance, or when no root admin is designated, every full system admin is the super admin. Only the super admin can loosen: give or extend grants, widen admin access, set AI to "same as admins", enable or widen a role, or lower the mode from On. Any admin can always tighten. Marking a column not personal and switching a class to a less strict allowed format need a full system admin, not the super admin. |

**Masked in every mode.** With `enforce: true` on a role (`PATCH data_masking/access`), its callers are
masked in Off and Preview exactly as in On: records, related records, filters, sorting, models, scripts and
agents that call with the role, and the headers. Preview writes no "would mask" row for them, and other
callers are not affected. In mode On it changes nothing.

- It needs a finished scan (409 before). Any admin can set it; ending it needs the super admin.
- A role has real values or is masked in every mode, not both. A change that would leave both answers 400
  and says what to send. One request can swap them: `{role_id, enabled: false, enforce: true}`.
- System admins have no role, so it does not apply to them, also when they send the key of such a role.
- Database and script services with `cache_enabled` keep one answer per kind of caller: a masked caller's
  GET has the extra parameter `dm_view`, which the scripts of the service see among the request
  parameters.
- When no role uses it, calls in mode Off make no extra database query.

**By caller.** `GET data_masking/callers` lists everybody who reads data with what they get. A change is stored
in the settings above: masking a key masks its role in every mode, and `also_changed` of the answer names the
others who share the role. Beside the roles there are two settings of their own: admins masked in every
mode, and AI signed in as an admin masked in every mode. The AI sessions of a role can be masked alone. An
AI session never gets more than the role or admin behind it. Any admin can mask; real values need the super
admin. When admins get real values by grant, `people_real` names them; `values` is `real` once every admin has one.
Real values for a key do not extend to AI sessions its role gets later, those are given their own.

**Single columns.** A caller can get some columns otherwise than in general: `columns: [{service, table, column,
values}]` of a change, with `values` `masked`, `real`, or `null` for "as in general again". They count in every mode.

- It is set for the role, so callers with the same role get the same; `also_changed` names them with the
  columns. AI sessions of the role get a masked column masked too, and a real one only when they are named or
  had it before the change. A column masked for administrators is masked for those with a grant too.
- A personal column that is added later comes masked for a role whose other personal columns are all covered, in every
  table it can read, from the first call on. The entry in `exceptions` has `via: "others_covered"`, and so has the
  activity as `origin`. Taking it back gives the column as stored to this role, and no scan covers it again. With one
  personal column as stored, a new one comes as stored too; one that still waits for a decision does not count. Columns known before the update stay as they are.
  `later` in the `data` of `system/rule_draft/check` says beforehand, for each role, how such a column would come (`gets`:
  `covered` or `real`) and names a column that comes as stored already (`like`).
- What a caller gets anyway is not stored. When the caller as a whole changes, the columns that differ
  from it stay.
- `column: {service, table, column, values}` beside or instead of `changes` is one column for everybody who can read
  it. With `new_keys: true` it is for keys made later and for scripts as well; without, they get what `new_keys` says.
- `new_keys_columns: [{service, table, column, values}]` is only for keys made later and for scripts. Everybody there
  is keeps what they get. A new key with a role other callers have gets what they get, as always.
- Keys linked by a foreign key or the same name come alike in the tables the caller can read. `links: masked` (the
  default) masks all of them by the same stand-in number, also one that is not personal for others;
  `links: real` gives all of them real; `links: keep` leaves them. A key that is masked only for its link has
  `for_link: true`, and ends with it.
- A column that is not personal cannot be masked for one caller otherwise: say what it is first.
- A column nobody has decided about can be held for a role or for new keys: `values: "held"`. Text comes as `***`, a
  key as a stand-in number, everything else empty. Once it has a kind it is masked; once somebody says that it is not
  personal, the hold ends.
- `format` beside `values: "masked"` is another of the `formats` of the column for this caller only, for example
  `year_month`.
- `who` (`role:14`, `role:14:ai`) names a role in place of `kind` and `id`, also one that nobody calls with yet.
- Results of procedures are matched by the name of the column, as strictly as in any table.
- Callers without such columns cost no extra query.

**Who decides.** `PUT system/data_decision/decider` names people from `system/contact` who decide about the data of an API,
with or without an account. `POST system/data_decision/question` asks one of them by a link what a role gets; the page of the
link needs no sign-in and shows made-up examples only. An answer that gives the same or less than now acts at once, one that
gives more waits for `POST system/data_decision/question/{id}/apply`. No answer by its day changes nothing.
`php artisan masking:decisions`, every five minutes by the scheduler, sends reminders when e-mail is set up.
`GET system/data_sheet` shows for every role and table what comes real, covered or held, and why.

**What a change does to your programs.** `POST data_masking/rehearsal` takes a planned change and stores nothing: `callers` (the body of
`PATCH callers`), `columns` (`[{service, table, column, class, format}]`), `stop` (ids of keys), `limit` (as `system/limit` takes it) and `role`
(`{id, access}`, all its rows as they would be), alone or together. For each caller it concerns it goes through the kinds of calls of the last
30 days in the request log: `kinds` says how many are answered as before (`same`), how many change (`changes`) and for how many the log does not
tell (`not_known`, with the reasons). `columns` has the kind of value before and after, and the look-ups, filters, sortings and groupings that
stop; `join` there means that related records found by the column stay out. A call that finds no record before and after counts as `same`.
`writes` has the tables whose masked values it may send back; `by_id` is false where a record can no longer be changed by its id. `unchanged` names the callers with the same role, or who read the same columns, that go on as today. A limit is run over the recorded calls: how many
would have been above it, and the busiest period; `limit.calls` also counts calls that ended in an error, as the limit does. It reads the settings and the request log, never one of your databases.
`can_read` says who may read each column that changes, from the roles and the settings alone, so it is there without a request log:
`columns` with `callers` (`now` and `then`: `real`, `masked`, or `refused` where the caller cannot read the table), `by_kind` with the
numbers of each kind of caller, and `scripts` that name the table. `scripts_not_told` lists scripts of which it cannot be told what they
read.

`GET data_masking/rehearsal?since=<time>&callers=key|4` says afterwards how the calls ended.

`POST data_masking/callers/preview` takes the same body and stores nothing. For every caller named it lists the
columns that change, or are named, strictest kinds first: `now`, `then`, `format`, `example`, `masked_as` (in words),
`calls` (what the caller did with the column in 30 days by the request log of df-agents, without tests: `read`,
`filtered`, `sorted`, `by_id`, ...; null where the log does not tell callers apart) and `stops`, what no longer
works as before (`filter`, `filter_loosely`, `by_id`, `sort`, `group`), in words. `links` has the linked keys, with
`ask: true` when they change only for the link. `needs_super_admin` and `allowed` say whether you may do it.

`POST security_baseline/{id}/readers` with `{control, change}`, where `change` is a body of `PATCH data_masking/callers`,
answers the same list with what exactly that change would leave open. Nothing is stored.

`GET security_baseline/{id}/readers?control=masking.mode` lists everybody a check about real values speaks of
(`masking.mode`, `access.ai`, `access.roles_restricted`, `access.admins_all`, `access.grant_expiry`): `kind` and `id` as `PATCH
callers` takes them, the columns each gets real, and `reads` of the last 30 days (null where the log does not
tell). `still_open` is what the check says once all of them and new keys are masked.

**Access given while turning masking on.** Send `set_by_turn_on: true` with the role to mark it. Going back
with `PATCH data_masking` `{mode: "off", remove_exceptions: true}` removes the marked access and keeps the
rest. A role that had access except to restricted classes, and got all while turning on, has what it had
before. Changing the access later makes it an ordinary one.

Only full system admins can use `system/data_masking` and `system/security_baseline`, for reads and
writes. A role or API key that was granted the system service gets 403 `Only a system administrator
can view Data Masking settings.` (or `change`); blocked writes appear in the activity log. In the
admin app, a change the server refuses with 403 shows the server's reason and changes nothing on
screen.

### Covered services and scans

Covered services are every SQL service built on `df-sqldb`: MySQL, MariaDB, PostgreSQL and AlloyDB,
SQLite, SQL Server, Oracle, Snowflake, and other df-sqldb connectors. Snowflake and other warehouses
that bill per query (Databricks, Trino, Dremio, BigQuery) are classified from column names only;
sampling them is opt-in (`--sample`, or `"sample": true` with `POST /scan`).

Scans keep themselves current once any scan has run (even one of empty databases) or the mode is
Preview or On:

- Creating or changing a covered service scans it right away. Only one scan runs at a time; a scan
  requested while another runs starts when that one ends.
- A table or column that appears between scans is classified from its name on its first request and
  enforced at once. In mode On, a text column whose name says nothing is span-masked until it is
  scanned: emails, phone numbers, card numbers and national IDs in it are hidden, while UUIDs, codes,
  numbers and prose pass unchanged, so keys and joins keep working. Until then it counts as to review
  (Free text, evidence `Not scanned yet: personal data in its values is masked until a scan reads
  them`). Numbers, dates, booleans, UUID-typed and JSON columns keep their name-only verdict. In
  Preview such columns are only reported.
- Seeing such a column starts a scan of its service right away, at most once per service per minute.
  A request inside that minute is run when the minute ends (by the first request after it), never
  dropped. The scan usually replaces the name-only verdict within seconds.

When a scan cannot read a database, the scan still finishes for the others:

- The overview's `scan` has `last_status` (`done`, `partial` or `failed`) and `failed`
  (`[{service_id, service, label, reason}]`); `/table` services have `scan_error`.
- A database the last scan could not read does not count as scanned, and the Compliance check "All
  databases scanned" fails for it. Reasons carry no data, for example `Could not connect (SQLSTATE
  HY000)`.
- Once every database a scan failed on is deleted, `last_status` falls back to the previous scan that
  still concerns an existing database (or `null`), and Data Masking and Compliance stop reporting the
  failure. Deleting the database a scan was started for does not hide the failures of databases that
  still exist.
- A database that another database's scan read (a scan also reads the databases that became due
  while it ran) counts as scanned, even when it has no tables.
- Activity texts name databases by label (the name when there is none), for example `Scan failed:
  could not read Warehouse`. `df:masking scan` output and `dm_scan.error` use service names.
- When the scan history itself cannot be read, the overview's `scan.unknown` is `true` and every
  `/table` service has `scan_unknown: true`, rather than looking never scanned. The admin app then
  shows `Couldn't read the scan history. Check the DreamFactory log.` and offers no first scan.
- `df:masking scan` and `status` name each database they could not read, with the reason.
- Columns whose values cannot be read (for example a SQL Server type the driver cannot render) are
  retried one by one. Those that still fail are set to review with the evidence line `Values could not
  be read (SQLSTATE ...)` until a scan reads them. SQL Server `rowversion` columns are never sampled.

Scans only read. Every table and column name is quoted with the database's quote character doubled,
never parsed as SQL, so any column name DreamFactory can describe can be sampled, quotes, brackets and
dots included. A table DreamFactory itself cannot describe (on MySQL, for example, a table name with a
backtick) is reported as `1 table could not be read` and keeps its earlier classification. Each sample
read runs in a transaction that is always rolled back: PostgreSQL `READ ONLY` with a statement
timeout; MySQL and MariaDB `READ ONLY` with `MAX_EXECUTION_TIME`; SQL Server `SNAPSHOT` isolation when
the database has `ALLOW_SNAPSHOT_ISOLATION ON` (no shared locks on your rows), otherwise the default
isolation. Other drivers read in autocommit within a per-table time budget. On Informix only plain
identifier names can be sampled.

### Request attribute for logs

For an answered call to a covered database, the request has the attribute `dm.fields` when the application
terminates: `{masked: [...], real: [...]}`, the names of the sensitive fields in the answer, at most 20
each, never values. It is not set when this is not known, for example for a table no scan has read.

`dm.no_rows` is set when a call found nothing and covered columns may be the reason, names only:
`{filter: [...], compared: [...], link: [{related, column}]}`. `filter`: conditions on these columns were not
worked out. `compared`: these were compared with the stored value, which is not what the caller sees. `link`:
related records that did not come because the column that links the tables is covered.

### Performance

Measured for this release on a development stack (DreamFactory 7.7.1, MySQL 5.7 system database,
Redis cache, shared host): `GET crm_mysql/_table/customers?limit=100` as an app, with 11 of 16 columns
masked, p50 of 100 requests per mode, client wall time. Over five runs, mode On added 5.1 to 10.8 ms
(median 8.7 ms) and Preview 0.8 to 5.0 ms; runs on the same host vary by several milliseconds. Part of
the On cost is the larger body: tokens are longer than most values (59.6 KB instead of 41.5 KB here).
Development installs (`bin/dev-install.sh`) keep the package out of Composer's optimized classmap, so
production installs cost slightly less. Requests to non-database services, and every request while
the mode is Off, make no df-masking database queries. Scanning a 50-column MySQL database takes about
a second.

---

## Compliance baselines

| Baseline | Maps to |
|---|---|
| HIPAA | HIPAA Security Rule and Privacy Rule (45 CFR 164) |
| PCI DSS | PCI DSS v4.0.1 |
| GLBA | FTC Safeguards Rule (16 CFR 314, non-bank financial institutions) and the Interagency Guidelines (banks: 12 CFR 30 App. B, 208 App. D-2, 364 App. B; credit unions: 12 CFR 748 App. A) |
| CJIS | FBI CJIS Security Policy v6.1 (control IDs such as AC-6, AU-11 and SC-28, which v5.9.5 uses too) |
| GDPR | EU GDPR (Regulation (EU) 2016/679) |
| SOC 2 | AICPA 2017 Trust Services Criteria (With Revised Points of Focus, 2022) |
| ISO 27001 | ISO/IEC 27001:2022 |

References were re-checked on 2026-10-29 against CJISSECPOL v6.1 and v5.9.5, eCFR, PCI SSC SAQ D
v4.0.1, Cornell LII and gdpr-info.eu. They are not legal advice.

**Apply** only tightens. It never loosens a setting, clears masking or removes an admin decision, and
rules it adds stay after you stop tracking. Apply with masking On is refused (409) until a scan has
found columns. Apply on an instance where no scan has found columns yet starts a scan
(`scan_started: true`).

Checks worth knowing:

- Checks about what callers get to see pass only with masking On: "AI and MCP sessions get masked
  values", "Admins need a grant to see real values", "Admin grants expire within N hours", "Roles
  never see ...", the format checks and "A super admin approves real-value access". In Off and Preview
  they fail with what is prepared (`Masking for admins is prepared, but new keys get real values: nothing
  is masked yet.`) and link to the masking mode. A setting that is wrong is named first, in every
  mode. The other checks do not depend on the mode.
- A database without tables is nothing to scan: a SQLite service whose file does not exist yet or is
  empty, such as the Local SQL Database of a new installation. It is not counted as unscanned, and when
  there is no other database the scan, review and "marked not personal" checks are n/a. This is read
  from the service configuration and the file, without connecting; the first table makes it a database
  to scan.
- Masking checks never pass before the first scan, and a database the last scan could not read counts
  as not scanned. "All databases scanned in the last 30 days" becomes a manual check when there are
  database services Data Masking cannot scan (MongoDB, DynamoDB, Cassandra...).
- Check details name databases by their label (the service name when there is no label), as Data
  Masking does: `The last scan couldn't read Warehouse.`
- If the scan history cannot be read (a system database error), the masking checks say `Could not be
  checked: see the DreamFactory log.` with a link to Data Masking, never "never scanned". The review
  and "marked not personal" checks keep their counts when the column table shows a problem. The JSON
  report then has `masking.inventory.scan_history_error`.
- "No ... marked not personal" counts only columns detected with a score of 70 or more: rejecting a
  to-review suggestion does not fail it. HIPAA also protects age, tax IDs, free text and usernames;
  GDPR also protects direct identifiers (email, phone, name, address, date of birth, IP, username).
- "Roles never see restricted real values" (PCI DSS: "Roles never see full card data") fails when a
  role has real-value access that includes restricted classes.
- "A super admin approves real-value access" passes when a df-compliance root admin is designated
  (`A super admin is designated: only they can give access to real values or lower the masking mode.`)
  and masking is On.
  It fails when none is designated (fix: `php artisan df:root_admin --admin_id=<id>`) and without
  df-compliance.
- "Reads from every SQL database are logged" passes when the MongoDB request log is on, or when an
  active Logstash service gets `<svc>._table.{table_name}.get` and `<svc>._table.{table_name}.{id}.get`
  (or `<svc>.*`) for every covered SQL service. Without either, DreamFactory's request log (df-agents)
  passes it when it has calls and goes on getting them, keeps them as long as the framework asks
  (`DF_AGENTS_LEDGER_RETENTION_DAYS` of 365 or more, or 0, for PCI DSS and CJIS), and no active script,
  scheduled task or built API reads databases inside the server. The check says since when the log has
  calls and what it leaves out: the values callers searched for and the rows they got.
- "Every column is recognized or decided" also fails, with the code `no_reason`, while a column is marked
  not personal without a reason although the scan found something in it or its table holds health data.
  Such columns have `reason_needed: true`; the decision itself is accepted without a reason. The check
  also says how many of the undecided columns were not checked (`key_column`, `no_values`, `few_values`).
- **The chosen baseline** is one setting for all admins: the one this instance works towards. Choosing
  changes nothing else. Until somebody chooses, it is the baseline applied last.
- Every check has a `code` that stays the same when its sentence changes (`ok`, `nothing_to_check`,
  `unknown`, `waits_for_masking`, or what is open, such as `too_long`) and, where the sentence has
  numbers, `params`. Codes are unique within a check; manual items have none.
- "Idle sessions require signing in again after N minutes" also needs `DF_JWT_REFRESH_TTL` at or below
  N (15 for PCI DSS, 30 for CJIS, 60 for HIPAA, GLBA and ISO 27001), because DreamFactory renews an
  expired token without credentials until `refresh_ttl` after sign-in (default 14 days). The
  trade-off: users sign in again at least every N minutes, even while active.
- Other automatic checks: admins unused for 90 days, open user registration, masking activity kept for
  a year (`DF_MASKING_ACTIVITY_RETENTION_DAYS` of 365 or more, or 0), debug mode, HTTPS, CORS and rate
  limits.
- Infrastructure controls (encryption at rest, backups, agreements...) are manual items.

**Evidence exports** (`/report?format=json|csv`) contain no data values. `format=csv` always returns
`text/csv; charset=utf-8` as an attachment named `dreamfactory-<id>-baseline-YYYY-MM-DD.csv`, whatever
the `Accept` header or DreamFactory's `accept=` parameter says. `format=json` is a normal DreamFactory
response (`download=true` adds an attachment header). Every CSV row carries `frameworks` and
`disclaimer` columns, and the JSON report carries both fields. A check has the same status and detail
in the list, the detail and both exports. In the JSON report, `masking.in_force` and `access.in_force`
say whether the listed settings have an effect (masking On) or are only prepared, and
`masking.inventory.services[].empty` marks a database without tables. `masking.marked_not_sensitive`
lists the columns a person marked not personal, with who, when and why (`reason_needed` where a reason is
asked for). `reads` counts the calls of the last 30 days from DreamFactory's request log (df-agents), as its
own filter does: `real` (answers with real sensitive values), `masked`, `by_admins` (real ones by
administrators, included in `real`) and `not_known` (reads of records without such a note) with
`not_known_reason` (`no_log`, `before_recording`, `not_scanned`, `not_covered`, `other`, `unreadable`) and
`since`, from when on the log notes it. A call that got both counts in `real` and in `masked`. Numbers are
null when they cannot be known. `tests` says how many of `real` and `masked` were test calls from the admin
app. An open check has `open_title`, what is open. `access.readers` lists the keys,
agents, signed-in users and admins that can read a covered database, each with `values` (`masked`, `real`
or `partly`), `people` (users the key is assigned to, or who sign in), `created_by` (who made the key) and `classes` (what it reaches, national ids first) and `changes`
(the tables among them where it can add or change rows, `write`, and delete them, `delete`; for an agent of an MCP server only when that has tools that write); `access.keys` counts the keys that get masked values, and `access.users_without_role` names
active users without a role (up to 5000; `users_without_role_total` counts all).

---

## Console

```bash
php artisan df:masking status [--json]
php artisan df:masking scan [--service=NAME] [--sample]
php artisan df:masking mode off|preview|on
php artisan df:masking grant ADMIN_EMAIL [--for=1h|8h|24h|7d|forever]
php artisan df:masking revoke ADMIN_EMAIL | --all
php artisan df:masking baseline list | apply ID [--mode=on]
php artisan df:masking setup [--baseline=ID] [--mode=preview|on]
```

The console is the recovery path when nobody can reach the admin UI. Shell access means you are the
operator, so every subcommand can tighten and loosen, and changes are logged as "Command line".
Typical recovery: `revoke --all` (every admin masked again), `mode off`, or `grant you@example.com
--for=1h` when no admin can see real values and the super admin is away. `mode on` and `baseline apply
--mode=on` exit 1 until a scan has found columns. `baseline apply` on an instance where no scan has
found columns yet starts one and prints `First scan started: php artisan df:masking status`. Run
artisan as the web user (`www-data`) where you can; run as root, `df:masking` hands the files it
creates under `storage/` back to their owner. When the license level is not Gold, only `status`,
`help`, `revoke` and `mode off` run; the other subcommands exit 1 with the license message.

## API summary

Both APIs are system resources (Gold) under `/api/v2/system/`, for full system admins only, on an
instance whose license level is Gold (403 otherwise). Bodies are snake_case, and errors use
DreamFactory's standard error envelope.

### `data_masking`

| Method and path | Purpose |
|---|---|
| `GET /data_masking` | Overview: `mode`, `features` (what this version can do: `undecide`, `reason`, `check_codes`, `decide_many`, `rule_preview`, `role_enforce`, `exception_origin`, `checked`, `rule_why`, `baseline_chosen`, `report_reads`, `reason_needed`, `callers`, `column_formats`, `stand_in_numbers`, `mcp_masked_fields`, `report_people`, `caller_columns`, `callers_preview`, `defaults_question`, `columns_by_caller`, `report_service`, `report_not_known`, `preview_scripts`, `preview_also`, `activity_undo`, `suggestions`, `scan_tables`, `column_why`, `report_incomplete`, `finding_readers`, `rehearsal`, `column_json`, `activity_actions`, `column_alike`, `class_groups`, `rehearsal_can_read`, `column_groups`, `column_matches`, `reader_changes`, `callers_waiting`, `callers_to_check`, `callers_tests`, `readers_change`, `column_new_keys`, `format_chosen`), `defaults`, `scan` (`status` `idle` or `running`, `progress`, `finished_at`, `columns`, `last_status`, `failed`, `unknown`: true when the scan history could not be read), `counts` (`masked`, `review`, `clear`), `groups` and `groups_by_service` (the columns counted by `stands`), `you`, `coverage` |
| `PATCH /data_masking` | Set the mode: `{mode: off\|preview\|on}` (409 until a scan has found columns; lowering from On needs the super admin). With `off` or `preview`, `remove_exceptions: true` also removes the real-value access marked `set_by_turn_on`. |
| `GET /data_masking/table` | Classified tables per covered service, with a per-column strip, `scanned_at` (null = never scanned), `scan_error` and `scan_unknown` (true when the scan history could not be read) |
| `GET /data_masking/column?service=&table=` | Columns with verdict, class, confidence, evidence, a masked example, and `gets` (`{real, total, new_keys}`: how many callers who can read it get real values now, and what new keys and scripts get). `stands` is the group it is in: `personal`, `decide`, `not_personal` (a person said so) or `nothing_found`. `matches` names, for a key linked to others, those that come as the same stand-in (`with`) and those that do not (`apart`) |
| `PATCH /data_masking/column` | Decide a column: `{id: "service.table.column", class: <id>\|null}` (null = not personal), with an optional `reason` (up to 200 characters) when it is null. `{id, undecided: true}` takes a decision back: the column has the scan's verdict again, and name rules added since apply. Both answer the column. Works for any column name. The path form `PATCH /data_masking/column/{id}` still works. `{ids: [...], class, reason?}` decides up to 500 columns at once, all or none, and answers `{resource: [...]}`. `format` and `linked` work with one id and with many (see [Classes and formats](#classes-and-formats)). |
| `GET /data_masking/callers[?service=&table=]` | `new_keys`, `callers` (`kind`, `id`, `name`, `values`, `people`, `created_by`, `reads`, `exceptions`, `waiting`, `to_check`, `last_read_at`, `last_test_at`, `shared_with`), `new_keys_columns`, `defaults` and `version`. `waiting` has the columns nobody decided about that are probably personal and that the caller gets as they are stored (`why`: `scan`, or what stands beside the column); `to_check` counts all columns of the group `decide` that it gets as they are stored. A column in `reads` has `gets` and `exception`. `last_read_at` covers 30 days and is null when it is not known; tests of the admin interface are in `last_test_at` instead. |
| `PATCH /data_masking/callers` | `{changes: [{kind, id, values?, columns?, links?}], column?, links?, new_keys?, new_keys_columns?, defaults_answered?, version?}`, all or none. Answers the new state, `also_changed` and `previous`; `{previous: ...}` takes the change back. |
| `POST /data_masking/rehearsal` | What a planned change does to the programs that call the API, from the settings and the request log. Nothing is stored |
| `GET /data_masking/rehearsal?since=&callers=` | How the calls of these callers ended since then |
| `POST /data_masking/callers/preview` | What the same body would change with PATCH. Nothing is stored. `also_changed` has the columns and calls of the other callers it changes (`detail`), and with `new_keys` `scripts` names scripts and scheduled tasks that read personal columns; `known: false` when that cannot be told. |
| `POST /data_masking/scan` | Start a background scan: `{service?, sample?}`. Idempotent while a scan runs. |
| `GET` and `PATCH /data_masking/access` | Admins (mode, grants), AI, roles, and `version`. Send `version` back with PATCH: if access changed since, the answer is 409 `Access settings changed since you loaded them. Reload and try again.` (the admin app shows `Access settings changed elsewhere. Showing the latest.` and re-reads). New grants need a duration; a grant sent without one must still be live (409 otherwise). `roles` may list only the roles you change; each has `enabled`, `scope`, `enforce` and `set_by_turn_on`. |
| `GET` and `PATCH /data_masking/mask` | Format per class: `{resource:[{class, format}]}` |
| `GET` and `POST /data_masking/rule` | Custom rules: `{match: name\|value, pattern, class}`. PCRE, case-insensitive, up to 500 characters (see [Custom rules](#custom-rules)). Each rule has `matches`: how many scanned columns it matched. Rules a baseline added also have `title`. POST also answers `scan_started`: true when adding a value rule started a scan, or one starts when the running scan ends. |
| `DELETE /data_masking/rule/{id}` | Delete a rule. Columns it masked stay masked. |
| `POST /data_masking/rule/test` | Preview a rule's matches: `{match, pattern}` returns `{matches:[{id}], partial}` |
| `GET /data_masking/rule/builtin` | The built-in detectors per class |
| `GET /data_masking/activity?kind=&limit=&before=` | Activity, newest first. `kind` is one kind or a comma list (`mode`, `decision`, `access`, `scan`, `blocked`, `rule`, `baseline`, `preview`); `limit` defaults to 200 (max 1000); `before=<activity id>` pages back. Returns `has_more`. Rule rows also carry `match` (`name` or `value`), so their `target`, the pattern, reads back as the rule. Filters on masked columns appear under `blocked` as `Conditions on a masked column matched no rows` (or `A filter Data Masking could not check matched no rows`). With `grouped=true` one row per action: all that one request, or all requests with the same `change_id`, wrote (`entries`, `count`), with `undone` (`at`, `actor`) once it was taken back. Its `text` is about all of them (`says_all`): it names every caller, or of more than three the first two and how many more; `target` is null when they have different ones |
| `POST /data_masking/activity/{id}/undo` | Takes back what an entry tells of: who gets masked values, or a decision about columns or their format. Works while nothing it set was changed since, by the same right as the change; otherwise 409 with `context.reason` (`not_kept`, `changed_since`, `gone`, `taken_back`). A later change of the same settings comes first, also when it ended alike. `GET /data_masking/activity?undo=true` says it per entry (`undo`), with the entries (`with`) and the number of column decisions (`columns`) that go back together. With `whole=true` everything the same action changed, all or nothing |

### `security_baseline`

| Method and path | Purpose |
|---|---|
| `GET /security_baseline` | All baselines, with live scores |
| `GET /security_baseline/{id}[?mode=on]` | Controls with pass, fail, manual or n/a status, framework references, and the exact `changes` Apply would make (with `mode=on`: Apply with masking On). A pending detection rule has `matches` and `new`. `services` lists the databases with the kinds of data the baseline protects, `suggested_service` is the one with the most. |
| `PATCH /security_baseline/{id}` | `{chosen: true\|false}`: the baseline this instance works towards, for all admins. The list has `chosen`, the detail also `chosen_by` and `chosen_at`. |
| `POST /security_baseline/{id}/apply` | Adopt the baseline: `{mode?: 'on'}`. Returns `scan_started`. 409 for `mode: 'on'` until a scan has found columns. |
| `GET /security_baseline/{id}/rules` | What the baseline's rules would match, before applying it: `{rules: [{match, pattern, class, exists, matches, new, columns}]}` with up to 200 columns per rule. `new` counts the columns that would become masked. A name rule without a match has `why`: `{code, columns, databases}` with the code `key_column` (`columns` are keys that may hold it), `not_scanned` (`databases` were never scanned) or `no_such_name`. |
| `DELETE /security_baseline/{id}` | Stop tracking. Settings stay. |
| `GET /security_baseline/{id}/report?format=json\|csv[&download=true][&service=]` | Evidence export. `service` limits inventory, decisions, readers, reads and activity to one database; controls and settings are those of the instance. CSV (always `text/csv`, as an attachment) columns: `baseline_id, baseline, control_id, title, status, detail, references, generated_at, frameworks, disclaimer`. |

AI and MCP sessions get a 403 on every write. Every write is recorded in the activity log.

## Configuration

`config/df-masking.php` reads every value from the environment:

| Variable | Default | Meaning |
|---|---|---|
| `DF_MASKING_TOKEN_KEY` | (generated) | Token HMAC key, base64 of 32 bytes |
| `DF_MASKING_ACTIVITY_RETENTION_DAYS` | 400 | Activity rows older than this are pruned. 0 keeps them forever. |
| `DF_MASKING_RULE_TEST_BUDGET_MS` | 3000 | Time budget for value-rule tests |
| `DF_MASKING_RULE_BACKTRACK_LIMIT` | 100000 | PCRE backtrack limit while admin patterns run |
| `DF_MASKING_SCAN_STALE_MINUTES` | 5 | A scan with no heartbeat for this long is reported as failed |
| `DF_MASKING_ACCESS_CACHE_SECONDS` | 30 | Longest time a grant or role decision is cached. Writes apply immediately. |
| `DF_MASKING_PHP_BINARY` | (found) | PHP CLI binary for the detached scan process. Without it: `PHP_BINARY` when running from the CLI, then the PHP executable on the path, `/usr/bin/php`, `/usr/local/bin/php`. When none is found or `proc_open` is disabled, the scan runs inside the request. |
| `DF_MASKING_SCAN_TABLE_BUDGET_MS` | 20000 | Sampling time budget per table |
| `DF_MASKING_SCAN_STATEMENT_TIMEOUT_MS` | 10000 | Per-statement timeout while sampling (PostgreSQL and MySQL; elsewhere the table budget is checked between statements) |

New columns start a scan of their service at once, at most once per service per minute.

Masking policy (mode, column decisions, access, formats, rules) lives in the system database, not in
this file, and the cache must be shared between nodes (see [Several DreamFactory nodes](#several-dreamfactory-nodes)).

## Limits (v1)

- **Event scripts that set or change filters are not checked.** A `pre_process` script runs after the
  request guard, so a filter, order or group it adds on a masked column runs on real values, and its
  results can reveal those values. Event scripts are admin-authored code with full trust; changing
  their filters would silently change results (for example tenant scoping). Mitigation: limit who can
  edit event scripts (give non-admin roles no access to `system/event_script`) and review scripts that
  build filters from request parameters.
- **SQL services only.** MongoDB, Cassandra, CouchDB, DynamoDB, Salesforce and other database services
  are not masked. Humans and apps keep normal access to them; AI sessions are blocked from them while
  the mode is On.
- **Scripts that open their own database connections** do not go through the API, so they are not masked.
- **Names inside free text** are not detected. Span masking covers emails, phone numbers, cards,
  national IDs, IBANs, IP addresses and credentials.
- **Lists of IP addresses** (`203.0.113.7, 198.51.100.4`, typical of `x_forwarded_for`) are detected
  as IP address only in columns whose name suggests IP addresses (`x_forwarded_for`, `client_ip`, ...).
  The same lists under other names (`hops`) stay not personal, to keep false positives down: add a
  name rule (for example `{match: "name", pattern: "^hops$", class: "ip_address"}`) or decide the
  column as IP address.
- **New tables and columns** are classified from their names until their scan finishes (seconds, or
  minutes on large databases). In mode On, text columns among them are span-masked meanwhile. They use
  the Free text format: if you changed it from `span` to `redact` or `null`, those columns, keys
  included, are fully hidden until their scan finishes. A database the scanner cannot read keeps its
  new text columns masked and to review until a scan succeeds.
- **Tables keyed on a restricted or free-text masked column** cannot be read or edited by id by masked
  callers: reads answer 404 and writes 400 (see [lookups by id](#what-changes-for-apps-in-mode-on)).
  Data Explorer edits of such rows show the write message.
- **Relationships keyed on a masked column** (for example on email) can return empty related records
  for masked callers. Fails closed. The same goes for a link that is masked in the record and not in the
  related table: the related record is null, or the list is empty, and `X-DreamFactory-Masked-Fields` has the
  name of the relation. Masked on both ends, related records come as usual.
- **Computed fields stay masked** after their expression is removed or changed, until an admin marks
  them not personal (evidence `Was built from: ...`).
- **Upserts.** On services with `allow_upsert`, a PUT or PATCH that ends up inserting a row stores
  NULL for masked fields that were stripped as unchanged.
- **Stored procedures and functions** (`_proc`, `_func`) are masked on a best-effort basis: result
  cells by column name, and spans in every other string.
- **Internal `_spec` calls** from server-side scripts are not intercepted. HTTP `_spec` model requests
  are (sample data and enum values masked), in every URL form.
- **Masking configuration is not part of package export.** `system/package` does not offer Data
  Masking or Compliance settings. Re-apply them, or apply the same baseline, on the target instance.
- **Per-node caches** are not supported: every node must use the same cache store (see
  [Several DreamFactory nodes](#several-dreamfactory-nodes)).
- **AI detection** covers the MCP daemons (they send `X-DreamFactory-Trace-Id` on every call), df-agents
  agent keys and df-ai-chat. A non-AI client or gateway that forwards `X-DreamFactory-Trace-Id`
  (DreamFactory returns one on every response) is treated as an AI session: masked values even when
  its role has real-value access, and in mode On 403 from services masking cannot cover. Don't
  forward it from non-AI clients. Not detected as AI: admin-defined MCP custom tools that call the data API, script callbacks
  made over HTTP, and an LLM driving a human's credentials directly.
- **GraphQL type nullability** is not adjusted for masked columns.
- **PostgreSQL partitioned tables without a primary key** may be under-sampled.
- **Statement timeouts** while sampling are enforced on PostgreSQL and MySQL only.
- DreamFactory itself may write database error text, which can include submitted values, to its own
  log. df-masking never logs values.

## System databases

The `dm_*` tables hold no raw values. Install, scans, column decisions, access and mode changes, and
enforcement were verified for this release on these DreamFactory system databases: MySQL 5.7,
PostgreSQL 16, SQL Server 2022 and SQLite (the trial default); the `dm_scan.scope` migration was run
up, back down and up again on MySQL 5.7, PostgreSQL 16 and SQL Server 2022, and the
`dm_scan.read_services` migration on MySQL 5.7. MariaDB takes the MySQL
code path but was not tested separately.

## Development

```bash
# Offline install into a running DreamFactory container. Mount the package at /src/df-masking.
# Idempotent: symlinks the package into vendor/, registers it in installed.json, runs composer
# dump-autoload, package:discover and migrate, and clears caches. Stops with an error (and rolls the
# registration back) when the package does not autoload or a migration fails.
bin/dev-install.sh <container>

# Unit tests: the image's PHP and a PHPUnit 11 phar, in a throwaway container (--network none)
bin/test.sh [--testsuite Platform|Classifier|Scanner|Masking|Enforcement|Baselines|Integration]

# Live suites against a running stack (see tests/Live/README.md)
tests/Live/run.sh all
```

Opt-in tests: `tests/Unit/Scanner/SystemDbPortabilityTest.php` runs against real system databases
(`DM_SYSDB_URLS='pgsql://u:p@host:5432/db;mysql://...;sqlsrv://...'`, empty throwaway databases; run it
on a docker network that reaches them, not through `bin/test.sh`), and
`tests/Unit/Classifier/SpikeParityTest.php` compares against the reference corpus (`DM_SPIKE_DIR`).

| Path | Contents |
|---|---|
| `src/Support` | Shared building blocks: catalog, settings, policy version, activity, caller, access, coverage, formats, rule patterns, scan history, retries |
| `src/Resources` | The `data_masking` and `security_baseline` system resources (handlers in `Resources/Handlers`) |
| `src/Classifier`, `src/Scanner` | The classification engine and scans |
| `src/Masking`, `src/Enforcement` | Mask formats and request/response enforcement |
| `src/Baselines` | Compliance baselines |
| `src/Console` | `df:masking` |
| `database/migrations` | `dm_*` tables, portable across MySQL/MariaDB, PostgreSQL, SQLite and SQL Server |
| `tests/Unit/<Area>` | PHPUnit suites (`Integration` holds regression tests for the cross-area wiring) |
| `tests/TestCase.php` | An isolated Laravel harness |
| `tests/Live` | Scripts that check a running instance end to end |

## License

Commercial software, part of the DreamFactory Gold package, licensed under the DreamFactory Terms of
Use in [LICENSE](LICENSE). Copyright DreamFactory Software, Inc. Support: dspsupport@dreamfactory.com.
