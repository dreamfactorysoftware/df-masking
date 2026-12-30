# Changelog

All notable changes to `dreamfactory/df-masking` are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow semantic versioning.

## [Unreleased]

### Rules: who gets what, on one page
- Request attribute `dm.no_rows`: the covered columns a filter or a link used in a call that found nothing.
- `PATCH data_masking/callers` takes up to 5,000 columns of a caller at once (500 before).
- `GET system/data_sheet` names in `empty` the columns nothing comes of also for numbers and for columns nobody has decided
  about, and in `part` the columns of a kind that come covered where a caller gets others of that kind as stored.
- Related records follow the link they are read by: when it is masked in a record and not in the related table, the
  related record is null or the list empty, and `X-DreamFactory-Masked-Fields` names the relation.
- A personal column that is added later is covered automatically for a role whose other personal columns are all covered,
  from the first call on. The activity says so (`origin: "others_covered"`), `exceptions` in `GET data_masking/callers`
  has `via`, and it can be taken back for this role alone. Columns known before stay as they are. Run `php artisan migrate`.
- A column nobody has decided about can be answered for one caller: `values: "real"` for a role in `PATCH
  data_masking/callers` or `system/rule_draft` keeps its values as stored for that role only. The column stays undecided
  for everybody else, and a kind given to it later does not change the answer. Every caller has `decided`, the columns
  answered for it. Needs a super administrator. `overview.features` has `caller_decides`.
- The check of a rule draft lists every column of its tables with kind, reason, what the role gets now and then, the
  choices and a made-up example of each (`data.columns`), and callers outside the draft whose values change.
- On a server without keys, new keys and AI signed in as an administrator get masked values from first use on, not only
  after a first scan. A server that has keys, or where somebody chose, stays as it is. The setting is in the activity
  and can be taken back.
- What a scan sets for new keys is in the change log and can be taken back.
- Scans in the background leave databases that charge per query alone until somebody asks for one.
- Taking a change back accepts `reason`. The activity says why a change was taken back and how long it stood; the
  evidence report marks what was taken back within ten minutes as `tried`.
- `GET system/data_sheet` tells for every role which kinds of personal data it gets real, covered or in part, table by
  table, what is held or waits for a decision, and what was said about it.
- A column nobody has decided about can be held for a role or for new keys (`values: "held"` in `PATCH
  data_masking/callers`): text comes as `***`, everything else empty, keys as a stand-in, until somebody decides. A kind
  makes it masked, "not personal" ends it.
- `POST data_masking/rehearsal` tells for a decision about a column what callers get for whom it is held:
  `can_read.columns[].callers` has `then: "real"` with "not personal", and `opens: true` where a text that was held can be
  read with only addresses and numbers masked.
- A role or new keys can get a masked column in another of its formats (`format` beside `values: "masked"`), for example
  only the month of a date.
- `PATCH data_masking/callers` can name a role with `who`, also one no key has yet.
- Takes part in `system/rule_draft`: says what the roles of a draft would see, also new ones, and stores it together
  with the rest.
- `system/data_decision`: name people who decide about the data of an API, also without an account, and ask them by a
  link who gets which kind of data. The page of the link needs no sign-in, shows made-up examples only, and an answer
  reaches only the columns that were asked.
- An answer that gives the same or less than now acts at once. One that gives more waits until an administrator puts it
  live. The change log names both.
- Questions end on their day; no answer changes nothing. With mail and the scheduler the person is reminded, then the
  deputy.
- `system/data_decision/yes` keeps why somebody gets data, who said so and until when. Two weeks before that day it is
  asked again; the day itself ends nothing.
- `system/rule_draft` keeps the reasons entered in a draft.
- The activity log keeps a change that follows from the answer of somebody who decides about data in the name of that
  person, with `origin: "answer"`.

### Recognition of columns
- The scan recognizes the last four digits of an identifier as part of it: `ssn_last4`, `last4_ssn`, `tin_last_four`,
  `passport_last4` and similar names are masked like the whole; `card_last4` and `acct_last4` are to review. Values and
  types count as for other names. Counts such as `last_4_weeks` stay as they are.
- These rules are in rule pack 2026.12.4; the next scan applies them, and until then nothing changes. What a person
  decided about a column stays. Where a key has settings of its own for single columns, a newly recognized column follows
  the rule for personal columns added later; one that was known before that rule comes as it did.

### Added
- `to_check` per caller in `GET data_masking/callers` and per reader in the compliance report: how many columns of the
  group `decide` come as they are stored. `waiting` still names those that are probably personal.
- Tests made in the admin interface are recognised by a mark the server issues (df-core).
- The compliance report says per reader where it can add or change rows and where it can delete them (`changes`), for
  keys, agents, people and administrators. `waiting` is there for administrators and AI signed in as one, too.
- Every column says in `stands` where it stands: `personal`, `decide` (somebody has to look), `not_personal` (a person
  said so) or `nothing_found` (the scan recognized nothing). `GET data_masking` counts the same four in `groups` and
  `groups_by_service`; `counts` stays as it is. The compliance report has them too (`masking.inventory.groups`).
- `GET data_masking/callers` names per caller the columns that are probably personal, wait for a decision and come as
  they are stored (`waiting`), and says when a test in the admin interface last read (`last_test_at`, beside
  `last_read_at`). The compliance report has `waiting` per reader.
- One column can be masked for keys made from now on and for scripts: `new_keys: true` in `column` of
  `PATCH data_masking/callers`, or `new_keys_columns`. Everybody else keeps what they get. `GET` lists these columns,
  and `gets` of a column says what new keys get.
- Keys that link tables say which of the others come as the same stand-in (`matches`), and a key without a class of
  its own says what a masked caller gets of it (`alike.as_linked`).
- `POST security_baseline/{id}/readers` takes the planned change and says what the check would leave open after it;
  `still_open` of the `GET` is worked out from the settings the change would leave.
- One action is one row: `GET data_masking/activity?grouped=true` lists what one request changed, or all requests that
  came with the same `change_id` (a query parameter of every write), with one `undo` for all of it, and `undone` with
  who took it back when. `POST data_masking/activity/{id}/undo?whole=true` takes all of it back at once. Every entry
  has `origin`: interface, api, command_line or scan.
- `POST data_masking/rehearsal` names in `can_read` who may read each column that changes, by role: keys, people,
  agents, administrators and AI signed in as one, with real, masked or refused values now and then, and the scripts
  that name the table. This needs no request log. A call of a script counts as not known only when the script reads the
  column's table, or when it cannot be told what it reads.
- Columns say who chose their format and when (`format_from`, `format_by`, `format_at`). Run `php artisan migrate`; it
  takes both from the activity log for formats that were chosen before.
- A key that comes as it is stored names the sensitive keys of the same record in every list (`alike`).
- `class_groups` with `GET data_masking`, and `group` on every column: classes that go together in an answer, such as
  national ids and tax ids.
- `POST data_masking/rehearsal` says what a planned change does to the programs that call the API: who gets masked
  values, decisions about columns, keys that are stopped, a rate limit, the tables of a role. For each caller: how many
  kinds of calls of the last 30 days are answered as before, how many change, how many the request log does not tell,
  the kind of value before and after, and the filters, look-ups and sortings that stop. Nothing is stored.
  `GET data_masking/rehearsal` says how the calls ended since the change.
- Dates can be shown as `year_month` (`2024-03`) or `year_iso` (`2024`), as ISO 8601 writes them, so that programs can
  read them. Sent back in an update they leave the stored date as it is.
- `formats` of a column says what a program gets with each: `json_type` and `json`. The API description of a database
  lists its masked columns with an example of each.
- The compliance report names the columns each reader gets, table by table, real or masked (`reads`).
- The HIPAA baseline checks how long the request log keeps the calls, and names the setting.
- `POST data_masking/scan` takes `tables` with `service`: it looks at these tables at once and answers with their
  columns. Tables a scan has seen stay as they are, unless they have a new column. The mode, the defaults and the scan
  history stay as they are.
- Every masked column and every column to review has `why`, one reason in a few words ("looks like a date of service").
- `GET security_baseline/{id}/readers?control=` lists everybody a check about real values speaks of, with the columns
  each gets and how often it read them, and says in `still_open` what stays to do once all of them are masked.
- The compliance report names the parts that could not be read in `incomplete`.
- `POST data_masking/activity/{id}/undo` takes back a change of who gets masked values, or a decision about columns
  or their format, as long as nothing it set was changed since; otherwise it answers 409 with the reason in
  `context.reason`. It needs the same right as the change. `GET data_masking/activity?undo=true` says for each entry
  whether that is possible, and what goes back together with it. Later changes come first: an older one can be taken
  back once those after it are. Entries written before this version cannot be taken back.
- The compliance report lists reads by caller and table with the last read (`by_caller`), says from when each kind
  of record exists (`starts`), and marks APIs that no longer exist (`gone`). Each number comes with the `filter` of
  `system/request_log` that lists its calls; the preview of a change counts in the same way.
- `POST data_masking/callers/preview` names scripts and scheduled tasks that read personal columns when the data of
  new keys changes (`scripts`), and has the columns and recent calls of callers in `also_changed`, too (`detail`).
- `GET data_masking/column` has `suggestions` for columns to look at: the same name decided in another way in the same
  API, linked to a masked column, or a date, place or id in a table with a person's name. They change nothing.
- Single columns can differ from what a caller gets in general, in both directions: a key that is masked but
  gets `service_date` real, admins who get real values but `ssn` masked. `PATCH data_masking/callers` takes `columns`
  per caller, or `column` for everybody who can read it; `GET` says per column whether it is an exception. It
  applies to records, related records, filters, sorting, procedures, headers, the request log and the
  compliance report. Callers with the same role get the same. Run `php artisan migrate`; it changes nobody's
  values.
- Keys that link tables come alike for a caller: all as the same stand-in number, or all real (`links`).
- `POST data_masking/callers/preview` shows a change before it is made: every column now and then, with an example,
  the recent calls of the caller that read, filtered or sorted by it, and what stops working. Nothing is stored.
- An instance that nothing calls yet (no keys, people with a role, agents, MCP servers, scripts or scheduled tasks of its own) starts
  with new keys and AI signed in as an admin masked when its first scan ends. All others keep what they have;
  `defaults` in `GET data_masking` and `GET data_masking/callers` asks once.
- Columns say how many callers get their real values (`gets: {real, total}`).
- Compliance report for one database (`service=`), with `services` and `suggested_service`: the databases that hold what
  a baseline is about. The record of reads has `rows` with tests counted apart, and `not_known_by` names the
  tables behind reads that are not known. Pending detection rules say how many columns they would match.
- The activity log names test calls from the admin interface (`Test by ...`).
- DreamFactory's change log can record who gets something else after a change, by caller and column.
- `GET data_masking/callers`: everybody who reads data (keys, agents, agents signed in as an admin, admins,
  people), whether they get masked or real values, the people behind each and what they read, for one table
  too. `PATCH data_masking/callers` changes them together, all or none, and answers what takes it back. Modes
  and `data_masking/access` stay as they are. Run `php artisan migrate`; it changes nobody's values.
- Admins, and AI signed in as an admin, can be masked whatever the mode, and so can the AI sessions of a role.
- Numeric keys (`member_id`) are masked as a stand-in number instead of `null`: negative, the same for the same
  value in every table and answer, and within the size of the column's type, so records can still be joined. The API
  description of a database lists its keys and says what a stand-in does in a filter. A column can go back
  to the format of its class.
- Format of a single column: `PATCH data_masking/column` takes `format`. Dates of any class can show the
  year, or the year and the month. `linked: true` decides the keys linked by a foreign key or the same key name
  together; `linked` and `dates` of a column name them.
- MCP tool results name their masked fields in `_meta["dreamfactory/masked_fields"]`.
- Compliance report: the people behind each key, what kinds of data each caller reaches with national ids first,
  test reads counted apart (`tests`), and complete lists of names. Open checks have an `open_title` that says
  what is open.
- Support for the enriched data model (`_spec?model=true&enrich=true`), including tables with an alias.
- More health data names: lab results (numeric ones too), CPT and HCPCS codes, prescription (`rx_number`),
  drug and medicine names, vaccinations, surgery and medical treatments are masked.
- Names that mean health data only in some tables (`condition`, `procedure`, `result`, `dosage`, `vaccine`)
  are to review when the table name or another column mentions health, and keep their result elsewhere. A
  name with another subject (`payment_result`, `item_condition`) keeps its result everywhere.
- `procedure_code`, and a text column named just `treatment`, `therapy`, `drug` or `rx`, are to review in
  any table. Next to health data `procedure_code`, `drug` and `rx` are masked, and in a table of people
  `treatment`, `therapy`, `drug` and `rx` are.
- Next to health data, member, subscriber, policy and beneficiary numbers, dates of service, denial codes
  and reasons, and free text notes are to review. A table with the columns of a medical claim counts as
  health data too.
- These rules are in rule pack 2026.12.3; the next scan applies them. An admin's decision about a column
  stays.
- Compliance report: `masking.in_force` and `access.in_force` say whether the listed settings have an
  effect (masking On) or are prepared, and `masking.inventory.services[].empty` marks a database
  without tables.
- Column decisions can be taken back (`PATCH data_masking/column` with `{id, undecided: true}`): the
  column has the scan's verdict again. A "Not sensitive" decision can carry a short reason, shown with
  the column, in the activity and in the compliance report (`masking.marked_not_sensitive`). Run
  `php artisan migrate`.
- `GET data_masking` lists `features`, and every compliance check has a `code` and `params` beside its
  sentence.
- Roles can be masked in every mode: `PATCH data_masking/access` takes `enforce` per role. With it, callers
  of that role get masked values in Off and Preview too, with the same rules, formats and headers as in
  On. A role either has real values or is masked in every mode. Any admin can set it, the super admin ends
  it. Run `php artisan migrate`.
- Database and script services with `cache_enabled` get the extra parameter `dm_view` with a masked caller's
  GET.
- Real-value access given to roles while turning masking on can be marked (`set_by_turn_on`), and
  `PATCH data_masking` with `{mode, remove_exceptions: true}` removes it again when going back.
- `PATCH data_masking/column` decides up to 500 columns at once: `{ids: [...], class: null, reason}`.
- Columns have `checked` and, when the scan could not look at the values, `unchecked_reason` (`key_column`,
  `no_values`, `few_values`).
- The names of key columns are looked at: `member_id`, `subscriber_id`, `policy_id` and `beneficiary_id`
  next to health data, and keys named like `ssn`, are to review. Ordinary keys such as `id` keep their
  result.
- Columns have `reason_needed`: "Not sensitive" asks for a reason where the scan found something or the
  table holds health data. The compliance check on decided columns names decisions without one
  (`no_reason`).
- `GET security_baseline/{id}/rules` says why a name rule matches nothing (`why`).
- A baseline can be chosen for all admins: `PATCH security_baseline/{id}` with `{chosen: true}`.
- Compliance report: `reads` counts the calls that got real and masked values in the last 30 days, from the
  request log.
- Compliance check `masking.undecided`: columns the scan recognized nothing in and nobody has decided
  about.
- `GET security_baseline/{id}/rules` shows which scanned columns the rules of a baseline would match,
  before it is applied.
- Compliance report: `access.readers` lists who can read databases and how they come in (key, agent, signed
  in, admin), with what they get: masked, real or partly. `access.keys` counts keys that get masked values,
  and `access.users_without_role` names users who have no role (up to 5000, with
  `access.users_without_role_total`).
- The activity rows of a scan, and of the Preview the first scan sets, name who started the scan.
- Request attribute `dm.fields`: the names of the masked and the real sensitive fields of an answer (at
  most 20 each), for request logs.
- The compliance check on logged reads takes DreamFactory's request log into account and says since when
  it has calls, how long it keeps them and what it leaves out.

### Changed
- The history, the compliance report and the messages say `not personal` in place of `not sensitive`, and `New keys get
  real values` in place of `Masking set to Preview`, also for entries written before. Codes and parameters stay.
- The text of a row of `GET data_masking/activity?grouped=true` names all callers of the action, or the first two and
  how many more (`says_all`); `target` is null when its entries have different ones.
- The compliance report lists the reads of a deleted key or person in a row of their own (`deleted`), also when a new
  one got the same number. The last read of a caller, the readers of a finding, the preview and the rehearsal of a
  change count from the time the key or person was made.
- Titles of open checks: "Columns nobody has confirmed as not personal" for `masking.undecided`, and "Some databases
  have not been scanned" for `masking.mode` when that is all that is left.
- Compliance checks about what callers get to see (masked values for AI sessions, admins and roles,
  formats, grant duration, super admin) pass only with masking On. In Off and Preview they say what is
  prepared and link to the masking mode. The review check says whether waiting columns are masked.
- A database without tables, such as the Local SQL Database of a new installation, no longer counts as
  unscanned. With no other database, the checks about scanned columns are n/a.

## [0.1.0] - 2026-11-18

First release, shipped with DreamFactory 7.8.0. Commercial (Gold). Requires DreamFactory 7.8 or
later 7.x.

### Added
- Data Masking: deterministic column classification (names, validated value samples, table
  context) for every df-sqldb-family service, with masked / review / clear verdicts, evidence and
  masked examples. Raw values never leave memory. Rule pack 2026.11.1.
- Response masking (mode Off / Preview / On) for covered services, including related records,
  ahead of event scripts, caching and logging; request guards for filters, ordering, grouping,
  functions, write-back, inserts and error text; AI/MCP sessions masked by default and blocked from
  uncovered database services when On.
- 23 classes in 4 tiers with formats redact, last4, initial, year, token (per-instance HMAC),
  null and span. Virtual fields and SELECT `db_function` fields inherit the masking of the columns
  their expression reads.
- Response headers in mode On: `X-DreamFactory-Masked-Fields` lists the masked fields
  (`relation.field` for related records) and `X-DreamFactory-Masking-Rewrites` lists the filter,
  order, group and field items Data Masking rewrote. Headers report what happened and never control
  masking; Preview records its impact in Activity instead.
- Real-value access: admins (none / selected with expiring grants / all), roles (all or all
  except restricted), AI sessions (masked / same as admins); loosening, and lowering the mode from
  On, reserved to the super admin (the df-compliance root admin when one is designated).
- Custom detection rules (column name and value patterns) with live testing. Adding a value rule
  re-scans the covered databases so the rule applies right away (`scan_started` in the response);
  each rule reports how many columns it matched.
- Compliance baselines: HIPAA, PCI DSS v4.0.1, GLBA (FTC Safeguards Rule and the Interagency
  Guidelines), CJIS (Security Policy v6.1), GDPR, SOC 2 (2017 TSC, 2022 points of focus) and
  ISO/IEC 27001:2022 presets, live checklists mapped to framework references, and JSON/CSV evidence
  reports that carry the frameworks and a "not a certification" disclaimer.
- System resources `data_masking` and `security_baseline` (Gold, full system admins only), masking
  activity log, and `php artisan df:masking` (status, scan, mode, grant, revoke, baseline, setup).
  Without those resources (package not installed) the admin app's Data Masking and Compliance pages
  show DreamFactory's standard paywall on every license, Gold included.
- License level: the settings API, the baselines API and `php artisan df:masking` need a Gold
  license level, as df-compliance's service reports do (403 "Data Masking is not available for your
  license. Please upgrade to Gold."). On other levels the command keeps `status`, `help`, `revoke`
  and `mode off`, service changes start no background scan, and masking already turned on keeps
  applying.
- The first scan that finds columns switches the mode Off -> Preview (no data changes) when no mode
  was chosen yet.
- Background scans: a covered service is scanned as soon as it is created or changed (once any
  scan has run or the mode is not Off); tables and columns seen between scans are classified by name
  at once, span-masked in mode On when they hold text, and start a scan of their service at once (at
  most once per service per minute, deferred rather than dropped).
- Configuration through `DF_MASKING_*` environment variables (token key, activity retention, rule
  test budget, scan timeouts, access cache, PHP binary for detached scans).
- Additive migrations for the `dm_*` tables, portable across MySQL/MariaDB, PostgreSQL, SQL Server
  and SQLite system databases.
- `tests/Live`: end-to-end suites for a running instance (enforcement, filters, cleanup,
  baselines, performance, byte-for-byte existing-instance diff, stored-value check), for MySQL,
  PostgreSQL, SQL Server and SQLite system databases.

### Unchanged behavior
- Installing the package changes nothing on its own: with mode Off, API responses are
  byte-for-byte identical to an instance without the package.
