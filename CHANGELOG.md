# Changelog

## Unreleased

**The database migrates to schema 15**: back it up first.

### Added

- **Threat intelligence page** (#71-#75): address lists downloaded once a day at the hour you choose (known crawlers, IPsum, Spamhaus DROP, Tor exit nodes) plus your own known ranges. Each alert is classified as known bots, reported addresses or Tor, comparing on your server. All lists are off until you turn them on.
- **Known networks** (#91-#95): address lists for corporate security gateways (Zscaler, Netskope and others), iCloud Private Relay, cloud and hosting providers and monitoring services, with three new classes and the vendor named in the alert. Ownership is matched locally against the public-domain ASN database.
- **VirusTotal and GreyNoise** (#77, #78): two more services each client can turn on with its own key, next to AbuseIPDB.
- **Threat intelligence per client** (#69): each client can enter its own AbuseIPDB API key on its page. Alerts then say how many of the busiest addresses have abuse reports. Only totals are stored, private addresses are never sent, and it is off until a key is saved. VirusTotal and GreyNoise are not included yet.
- **Access profiles** (#64, #66): a named set of clients with a role (analyst or read-only), given to as many users as you like. Changing a profile changes everyone who has it. In the console under **Users**, and with `oaw profiles`. See [docs/soc.md](docs/soc.md#access-profiles).
- **Several profiles per person**: analyst of some clients and read-only on others. One client never gets two roles; such a combination is refused, naming the client and both profiles.
- A profile in use is not removed, and the console lists exactly which users have it.

### Changed

- The landing page links a live demo, says how OAW differs from CrowdSec and Coraza, and says that most of the code is written by an AI coding agent.
- Decisions are checked client by client in the console too: the alert queue and the service pages only offer actions on the clients where the person is an analyst.
- `GET /api/users` gives `profiles` and `read_only` for each user, and `GET /api/session` says for each client whether the session may `decide` on it.

### Fixed

- `oaw backup` refuses a destination whose folder does not exist, with one `Error:` line and exit code 2. It used to create the folders, so a typo in the path went unnoticed (#84).

## 0.13.0

Email: one mail server for the whole installation, own templates, several notifications per client, and a mail server in Compose. No database change.

### Before upgrading

- `oaw users remove` and `oaw tenants remove` are now `disable`. `remove` keeps working.
- In `compose.yaml` the `oaw` service joins the `egress` network, so that it can reach the optional `mail` service.

### Added

- The SMTP server, sender and password can be set **once** for the whole installation, in the console (new **Mail server** screen, with a test to the address you type) or as `[mail_server]` in the server file (#58). An email notification without `host` uses it; those with their own server keep working as before.
- **Email templates.** Own subject, text and HTML with `{{variables}}`, CC, BCC, sender name and reply-to.
- **Several email notifications per client**, each with its own recipients, template and events.
- **A mail server in Compose** (`--profile mail`, Postfix) that relays to your provider, and `tools/mail_probe.py` to try it.
- `tools/check_waf_schemas.py` compares every rule OAW can write for AWS, Google Cloud Armor, Azure (Front Door and Application Gateway), Akamai and Imperva with the definition the vendor publishes.
- **`oaw proposals --json`.** Prints one JSON object per line with the same fields as the text output (`id`, `window_start`, `service`, `status`, `times`, `rule`, `reason`), consistent with `oaw export`. `--service` and `--status` filter it as before; empty results print nothing so the output can be piped straight to `python -m json.tool --json-lines`.

### Changed

- `oaw users remove` and `oaw tenants remove` are now `disable`, because they delete neither the user nor the history. `remove` keeps working.

### Fixed

- Email with no SMTP user and no STARTTLS (`tls = "none"` or `"implicit"`) did not greet the server, which Postfix and others refuse with 503 (#54).
- On a phone, the menu did not take the focus when it opened: its links were still hidden at that moment.
- **Escape did not go back to the queue** from an alert whose recommendation card offers a choice (since 0.12.0).
- `oaw server --demo` logged the loading of its history right after printing the passwords, which pushed them off the screen (#61). It now logs only warnings; `-v` shows everything.
- `oaw server --demo` refused its own passwords when `OAW_DATABASE` was set, as it is in the Docker image.
- The parallel watcher could leave a database connection open if it was closed while a service was finishing.

## 0.12.0

Stronger rules on distributed attacks, and deciding on an alert: what is recommended, what can be chosen, and a confirmation for shared networks.

### Before upgrading

- **A rule that reaches a shared egress network is approved only with an explicit confirmation.** These are the networks whose addresses unrelated people share (today AS13335, AS36183 and AS54113: Cloudflare WARP and iCloud Private Relay). The server refuses the approval without it, from the console, the local panel, the command line (`--confirm-shared-network`) and the API (`confirm_shared_network`). **An API token cannot give it** (`403` `token_cannot_confirm_shared`): an integration that approved such rules now has to leave them to a person.
- A rule of this kind that was approved before upgrading and has not been created in the WAF goes back to pending when somebody tries to create it from the console: it is approved again, with the confirmation.
- `GET /api/proposals/{id}` gains `choices`, `similar` and `needs_second_person`; history entries gain `choice`. `POST /api/proposals/{id}/decide` still refuses unknown fields and now knows three more.

### Added

- **A recommendation card at the top of each alert** in the console: the level the engine recommends and why (when the engine stored one), what the rule covers of the attack and matches of the past traffic, the warnings, and what approving does. Alerts raised by earlier versions show what they have.
- **Choosing when approving.** Among the rules the engine measured for the alert (the proposed one, and a narrower and a wider one when it stored them) and among the actions the WAF of the service offers. The console shows the compiled rule of the choice before approving (`GET /api/proposals/{id}/preview`). The API takes `alternative` and `waf_action`, both optional; the default is still the proposed rule with the action set for the service. What was chosen is in the audit entry and in the history, and it is the rule that is compiled, downloaded, reported, told in events and created in the WAF.
- **Limits of the choice, checked in the server.** A rule is named by its position among those stored with the alert, never by its text. An action that blocks needs `allow_block` on the service, and creating from the console a rule with an action visitors notice needs `allow_visitor_impact` and, unless the service says otherwise, two people. An API token can choose a narrower rule or an action with less impact, never a wider rule or more impact (`403` `token_cannot_raise_impact`).
- **Similar alerts decided before**, of the same client only: same pattern, same fingerprint and network, or same rule, with who closed each and why.
- `oaw approve` takes `--alternative`, `--waf-action` and `--confirm-shared-network`.

### Detection

- **More rules on distributed attacks.** A group that fails, looks for paths the site does not have and is not sent by one network is also measured against the 4xx in excess of the window, not only against the requests in excess. In `oaw evaluate --realistic`: a rule on the attack in 66 of 300 windows instead of 25, with the same 3 rules against new legitimate traffic and the same 2 harmful ones; on a seed kept apart, 130 of 821 instead of 45, with 14 and 5 as before. All the new rules are for a fingerprint never seen that arrives from many networks. The alert says when the coverage is of failures.
- **Advice level** with every rule: `observe`, `challenge` or `block`, and its reasons (`advice` in the data of the alert). In the three evaluation runs, 0 of 150 `block` rules were harmful against 10 of the other 175; `observe` and `challenge` do not differ in harm.
- **Other rules to choose from** (`rule_options`): the proposed rule and, when there is one, a narrower and a wider one that passed the same checks. They are rare: 9 of 325 rules had one.
- New threshold `focus_groups` (1). With 2 the engine asks a second group how it behaves. It is off because of what it did on the third seed.
- `oaw evaluate --realistic` counts the rules of each advice level and, with `--json`, the other rules offered.
- Tried and left out, with their figures in [testing and limits](docs/testing-and-limits.md#coverage-measured-on-failures): pooling an hour of windows, lower floors of requests and of share, a noise floor scaled by clustering, and a wider search.

## 0.11.0

Notifications: lifecycle events, per-channel choice, email and authenticated webhooks. Operating the server: what "healthy" means, nothing lost in silence, and less work per request. Detection: fewer rules, and alerts that say more. Database schema 13.

### Before upgrading

- **The database goes to schema 13** (a new table, `outbox`, and two columns of `windows`). Back it up first (`oaw backup`): an earlier version refuses to open a database once upgraded. Databases from 9, 10 and 11 upgrade on the first start, and nothing that happened before is sent afterwards.
- **Existing channels receive what they received.** The new events are sent only to channels that ask for them.
- **Webhook bodies gain `delivery`, `how` and `by`,** and requests the `X-OAW-Delivery` header. The schema number is still 1. A receiver that rejects unknown fields has to accept them.
- In the server file, `allow_http` of a channel has to be `true` or `false`; any other value is now refused at start.

### Added

- **Lifecycle events** `alert.reviewed`, `alert.approved`, `alert.closed`, `rule.applied` and `rule.withdrawn`, kept in an outbox written in the same transaction as the change, delivered at least once and dropped after 7 days with a notice.
- **Per-channel subscription** (`events`, or the checkboxes of the client page).
- **Email channel** over SMTP with STARTTLS or implicit TLS.
- **Webhook authentication header** (a named header or Basic) for receivers such as Cortex XSOAR, and a **delivery identifier** to drop repeats.
- **Test event** for a client channel, from the console (`POST /api/tenants/<id>/notifications/<type>/test`).
- [docs/notifications.md](docs/notifications.md), and updated XSOAR and n8n examples.
- **Withdraw a rule that is in force**, from the alert or with the `withdraw` action of `POST /api/proposals/<id>/decision` (a reason is required). It needs permission to decide; API tokens are refused, as they never touch a WAF.
- The confirmation of "Create in Cloudflare" shows the compiled rule that will be written, and the effect of the rule is stated next to the buttons that approve it.

### Fixed

- A channel that was down with many events waiting, or a mail server answering very slowly, could hold back the notifications of every client. Both are now bounded.
- Closing an alert as a known actor from the console stored its reason without its code, so the history showed it untranslated.

- **`GET /api/health` without a console session answers only `ok` and `watcher`.** The figures (`max_lag_minutes`, `services_ok`, `services_with_error`, `stuck_notifications`, `rules_pending_withdrawal`) need a session. A monitor that reads the status code and `ok` needs no change. As in 0.10.0, an `Authorization` header is not looked at on this route.
- **If you copied the container healthcheck, change it to `oaw health --live`** (see `compose.yaml`). Plain `oaw health` fails while a client loads its history.
- A rule in a WAF with the mark of the installation and no alert in the database is no longer deleted on its own. The other notes are in [docs/upgrading.md](docs/upgrading.md#to-0110).
- The status column of the queue is no longer the one hidden on narrow screens.
- Names of the fields given to a review model are removed from the texts reviewers read.
- With no services registered, the console no longer says that everything is being watched.

### Detection

- **Fewer rules.** A rule is chosen on the history without its last day and must also hold on that day. No rule for a combination never seen where never-seen traffic is common, nor for what looks like a new version of an app or a browser. Each of these alerts says why there is no rule.
- **Sampled Cloudflare analytics** are bounded on the requests observed. Sampled traffic alerts less.
- **New in the alerts:** limit the requests per address first when almost everything comes from very few; what the rule does within its network; a warning for shared exits (AS13335, AS36183, AS54113); and "lack of history" when a rule matches nothing seen before.
- **New thresholds:** `holdout_days`, `max_novelty`, `cluster_cap`, `min_observed`, `few_clients`.
- **`oaw evaluate --realistic`** measures the engine on long-tailed, bursty and sampled traffic. The numbers are not good: see [testing and limits](docs/testing-and-limits.md#with-realistic-traffic).
- **The database migrates on its own to schema 13. Back it up first:** a migrated database does not open in 0.10.0.

### Changed

- **Liveness apart from readiness.** `oaw health --live` (and `--live --url http://HOST:PORT`) says only whether the process is up and advancing. The image and `compose.yaml` use it, so a client loading its history, a SIEM that is down or a missing secret no longer make the container "unhealthy". `oaw health` and `GET /api/health` keep telling whether every service is watched.
- **The watcher is alive while it works.** Every window read counts as progress, so a pass longer than 15 minutes is not reported as stopped (503). Passes that all fail for that long still are. With a session the health adds `pass_in_progress`, `last_pass_seconds_ago` and `last_progress_seconds_ago`.
- **Unknown rules in a WAF are never deleted automatically.** After restoring a backup, or with a copy of the database, rules newer than it were removed from the WAF on the first cycle. They are now left in place, audited (`rule_unknown`), told once and listed by `oaw unknown-rules`. `oaw unknown-rules --remove ID --person NAME --yes` deletes one on purpose. See [Backups](docs/soc.md#rules-the-restored-database-does-not-know).
- **Alerts of a service that is no longer configured are surfaced.** They kept the health bad until retention deleted them. Each one now says in its history that it was not notified and whoever runs the server gets one notice. The notice that a rule has expired is still sent.
- **Rules that expired while the server was down are withdrawn at start-up**, and on every pass before any history is loaded. A rule that outlived its term by more than 15 minutes says for how long, in its history and in a notice.
- **Errors are logged.** A failure outside the API handlers was a cut connection and a line at DEBUG: it is now an ERROR and a `500`. Unexpected failures name what SQLite or the operating system reported (`database is locked`, `No space left on device`). Other exception texts stay out of the log, as before.
- **Less work per request.** New indexes for the queries behind the health, the notifications and the overview, created the first time the database is opened. `GET /api/tenants` builds its core once (1,000 services: 4.4 s to 0.1 s). The overview is reused while nothing changes (50,000 alerts: 1.3 s to 0.2 s, 2 ms when polled). The public health computes its figures at most every 5 seconds.
- Refusals are counted per IPv6 /64, like the login throttle, forgotten after an hour, and failed logins and tokens are audited at most 600 times an hour in all.
- WAF corrections: a warning that Cloud Armor regional policies do not match on JA4, Akamai dates with milliseconds, vendor pages with their sources, and [docs/verify-a-waf.md](docs/verify-a-waf.md).
- **A wrong second-factor code after a right password is answered `totp_code_wrong`** instead of `bad_credentials`. A wrong password is still answered `bad_credentials`, with or without a code.
- `mark_applied` no longer requires a reason.
- "Change my password" is now "My account". The Spanish texts use the informal address throughout.

## 0.10.0

Integrations: a contract for the webhook, API tokens with a reference, and an optional second factor. Detection and the compiled rules do not change.

### Before upgrading

- **The database migrates on its own to schema 11. Back it up first:** a migrated database does not open in 0.9.x.
- **Changing a password, or turning the second factor on, revokes the API tokens of that user.** Integrations that use them need new tokens afterwards.
- A request with both a session cookie and a bearer token is rejected (`400`).
- Nothing else changes until somebody turns a second factor on or creates a token. The other notes are in [docs/upgrading.md](docs/upgrading.md#to-0100).

### Added

- **A contract for the webhook.** The body of a `webhook` channel is versioned and documented in [docs/webhook.md](docs/webhook.md), with a [JSON Schema](docs/webhook.schema.json) that the tests check real bodies against. New fields, and nothing removed: `schema` (`1`), `event` (`alert.created`, `alert.reminder`, `rule.expired`, `rule.withdrawal_due` or `notice`), `tenant`, `priority` and `expires`. Teams and Slack messages do not change. Events for approval, application, withdrawal and closing are not sent yet.
- **Examples** in [`examples/integrations/`](examples/integrations/): Cortex XSOAR (mapping, classifier, playbook outline), an n8n workflow and a script that checks the signature. The signature code is run by the tests; the XSOAR and n8n examples have not been tried against those products.
- **API tokens.** Each user creates tokens for their own tools under "Change my password" (the password is asked again, and a code if they have a second factor): `Authorization: Bearer oaw_...`, no cookie and no `X-OAW` header. A token is shown once and stored as a hash, expires (90 days by default, 365 at most) and is either `read` or `decide`. It acts as its owner as they are at that moment, within limits: it never administers, never touches passwords, second factors or tokens, and never creates or withdraws a rule in a WAF. A `decide` token approves (a person creates the rule), closes alerts whose rule is not in a WAF, and sets known actors for 30 days and deployment windows for 24 hours at most; creating one sends a notice. Everything a token writes is in the audit log with its id. Tokens that are not valid are slowed down per address; good ones never wait for them, and the public `GET /api/health` does not look at a token at all, so a monitor with a stale header is not refused. `oaw users tokens NAME` and `oaw users token-revoke ID`; administrators also see and revoke them through `GET /api/tokens`. What a stolen token can do at worst is in [docs/api.md](docs/api.md#if-a-token-is-stolen-the-worst-case) and [SECURITY.md](SECURITY.md).
- **Webhook signature.** The body is written once and the bytes signed are the bytes sent. The example verifiers (Python, JavaScript, the n8n node) refuse an empty key and a date that is not a short number.
- **API reference** in [docs/api.md](docs/api.md), with an example of each route. Its list of routes is written by `tools/api_reference.py` from the route table, and a test fails when it falls behind.
- **Optional second factor (TOTP).** Each user can turn it on from "Change my password"; nothing forces it. Ten recovery codes, and `oaw users totp-reset NAME` for a lost device. Wrong codes are limited per account, turning it on or off closes the other sessions of the user, and turning it off asks for a code as well as the password. What it covers and what it does not is in [SECURITY.md](SECURITY.md).

### Documentation

- Both READMEs, the [documentation index](docs/README.md), [architecture](docs/architecture.md), [what leaves your network](docs/data-leaving-the-network.md), the [FAQ](docs/faq.md) and the [operations guide](docs/soc.md#second-factor-and-api-tokens) describe the three features. Nothing says "coming in 0.10" any more.
- The roadmap moves what was planned for 0.10 and not built to 0.11: lifecycle events, email, OpenAPI and `/api/v1`, OpenID Connect and the rest.

### Not in this release

Lifecycle events (approved, applied, withdrawn, closed) and per-channel subscription, an authentication header and a delivery identifier for webhook channels, email, an OpenAPI document and the `/api/v1` prefix, a role per client, a QR code and an encrypted secret for the second factor, and a console page for administrators to manage tokens. See the [roadmap](ROADMAP.md).

## 0.9.1

Documentation and fixes. No change to detection, to the configuration or to the database schema, and no new feature.

### Documentation

- **The README is a landing page** (about 120 lines, from 385): one quick start (`oaw server --demo`), the real detection, the ten WAFs with their log sources, how it works, and links. The Spanish README follows the same structure.
- The reference material moved to `docs/`, corrected on the way: [local mode](docs/local-mode.md), [configuration](docs/configuration.md), [how it decides](docs/how-it-works.md), [what is tested and known limits](docs/testing-and-limits.md), [upgrading](docs/upgrading.md). Roles and the first setup of a server are now in the [operations guide](docs/soc.md).
- New pages: [architecture](docs/architecture.md) with diagrams, [what leaves your network](docs/data-leaving-the-network.md), [FAQ](docs/faq.md), [a real detection](docs/real-detection.md), a [documentation index](docs/README.md) and [good first issues](docs/good-first-issues.md). New example: [`examples/nginx/oaw.conf`](examples/nginx/oaw.conf).
- Removed what was stale: the "debate" between models, which the code refused since the review panel replaced it; tables that listed five WAFs of the ten; the log sources table without the AWS, Azure and F5 APIs; the claim that the model texts are always in English.
- The review panel on the day of the launch: it did not answer during the live test because the OpenRouter key entered was a management key; run again on the same alert with a valid key, 3 of 3 reviewers said "attack". Stated as one case, not a measurement, in the README, [models.md](docs/models.md) and the new case page.
- The glossary fixes four words: SOC console, local panel, review panel and command line.
- The restore procedure names `secrets.env`, the configuration and `ca/`, and says that a migrated database does not open in an older version.

### Fixed

- **Console:** the reasons of a reviewer no longer wrap in a narrow column next to its verdict.
- **Command line:** the hint printed with a proposal was `oaw approve ID or oaw reject ID`, which fails because both need `--person` and `--reason`. It now carries them.
- **`oaw demo`** no longer suggests deciding on an alert of its temporary database, which is gone when it ends: it prints the next steps instead. It shows a domain (`shop.example.com`, not the service identifier) and, for Cloudflare, a filled deployment target.
- **Help:** every option and argument has a description (`-c`, `-v`, `--listen`, `--port`, `--person`, `--reason`, `--hours`, `--since` and others), and a test fails if one is added without it. The description of the command no longer says the logs must be in a SIEM.
- `examples/oaw.toml` lists the ten WAF identifiers; `examples/soc.toml` uses the same model name as the rest.

### Repository

- Images that no page referenced are deleted (19 files, among them screenshots of another project).
- The "WAF verification" issue template named a label that does not exist, which GitHub drops without warning.
- Added `SUPPORT.md`, `.github/CODEOWNERS`, `.github/release.yml` (categories for generated release notes) and an issue template chooser with a link to private vulnerability reports.
- Dependabot no longer proposes a minor or major Python for the image: CI does not test it.
- The roadmap follows the new order: integrations (0.10), identity (0.11).

**Upgrading:** nothing to do.

## 0.9.0

One name everywhere: Open Autonomous WAF, `oaw` in the code. Detection and the format of the compiled rules do not change.

### Breaking

There are no aliases: what used an earlier name has to be updated.

- **Python package and command.** The package is `oaw` and the only command is `oaw` (or `python -m oaw`).
- **Environment variables.** `OAW_CONFIG`, `OAW_DATABASE`, `OAW_USE_PROXY` and, in Compose, `OAW_NAME`. The secret of a new connection is stored as `OAW_SECRET_<TENANT>_<CONNECTION>`; connections already in a database keep the variable they had, which is no longer hidden in error texts nor erased by `tenants purge`: add them again.
- **HTTP headers.** The API requires `X-OAW: 1` in every request that changes something, and takes `X-OAW-Background`. Webhooks are signed with `X-OAW-Date` and `X-OAW-Signature` (compare names without regard to case: they are sent as `X-Oaw-…`). The session cookies are renamed: everyone has to log in again.
- **Rules.** Rule names are `oaw-<id>`, the reference in Cloudflare is `oaw_<id>`, its description starts with `OAW <id>`, and the Akamai tag is `oaw`. A rule with another reference is not recognised as its own when the WAF and the database are compared.
- **Default files.** `oaw.toml` and `oaw.db`; in the container, `/etc/oaw/oaw.toml` and `/var/lib/oaw/oaw.db`. The local mode service of Compose, the systemd unit and the system user are `oaw`.
- **Log and audit.** The logger, the syslog application name and the author of automatic actions are `oaw`.
- **Message codes of the API.** `deploy_how_direct`, `deploy_remove_direct` and `deploy_remove_now_direct` name what OAW creates or withdraws itself.
- **`migrate-config` is removed**, and so is the conversion of files and databases of 0.4.0 and earlier. A database of 0.5.0 or later still opens.

**Upgrading:** withdraw the rules that are in place, make a backup, install in a new virtual environment, and rename your configuration, database and variables. Automatic actions already in the audit log keep the name they were written with.

### Changed

- Each WAF is one module of `oaw.waf`, with its conditions, actions, deployment fields and compiler. [How to add one](docs/adding-a-waf.md). `/api/session` carries `target_fields`, and the client of the Cloudflare API is in `oaw.clients.cloudflare`.
- The texts of both pages are in `oaw/locales/en.json` and `es.json`, and their style in `oaw/ui` (`base.css`, shared, plus `soc.css` and `panel.css`). `oaw.pages` puts them into the page when it is served, under the same content policy.

### Removed

- The scripts of the original prototype and the plan of 0.3.0, which were only history.

### Fixed

- Rule creation and withdrawal tried once against the real Cloudflare API, with a `managed_challenge` rule. The notices and the documentation say so; before, they said it had only been tried against a simulator.

## 0.8.0

The project is renamed to **Open Autonomous WAF** (OAW), and the `oaw` command is added. Nothing else changes: not detection, the database, the configuration, the environment variables, the HTTP headers or the rule names.

- The distribution is now `open-autonomous-waf`. It installs the `oaw` command and keeps the previous one. The Python package keeps its name.
- The pages, the demo, `--version`, the Teams and Slack cards, the title of server notices and the name of the CSV download show the new name.
- The repository is `psiquis/open-autonomous-waf`.

**Upgrading:** uninstall the previous distribution before installing: both carry the same package.

## 0.7.1

The interface catches up with 0.7.0 and applies the second design and accessibility review. No change to detection or to the database.

### Added

- Change reference (ticket) next to the reason when approving, creating a rule or marking it as applied; shown in the history and in the audit log.
- Notification language per client; source warnings on saving a service, on the client page and on each of its alerts; a queue filter for rules added by hand that are past their term.
- Clear messages for the refusals of 0.7.0 and a dialog that asks for the current password.
- Queue: assign or close several alerts at once (keys `x` and `a`), alerts with the same source grouped together. Overview: search and sorting when there are many clients.

### Changed

- "Approve (deploy by hand)" is the main action. "Create in Cloudflare" is secondary, marked experimental, and shows the warnings of the rule before it is confirmed.
- The alert page reads summary, reasons, rule, decision. The panel lists alerts compactly, with the same decisions and wording; it no longer offers "Reject", and closing an alert needs a reason.
- English and Spanish texts rewritten.

### Fixed

- Layout at 390 px with long client names, 44 px touch targets, contrast and disabled actions while the connection is lost, skip link and announcements.
- A refused request while the console was refreshing (for example an alert that is not yours) was reported as a lost connection.

## 0.7.0

Fixes the findings of four reviews of 0.6.0 and of a run against the real Cloudflare API. Detection changes, the database goes to schema 8, and some things the console could do now need the server configuration file.

### Before upgrading

- Make a backup. A version before 0.7.0 cannot open the database afterwards.
- `allow_block`, `allow_visitor_impact` and `dual_approval = false` are no longer accepted from the console or the API. The migration takes them out of the stored services (with a warning in the log and an audit entry) and an action that blocks goes back to the default. Grant them again in `[permissions."client/service"]` of the server file.
- Known actors stored without an expiry get one.
- `max_events` can be at most 1,000,000 (it was 10,000,000). A higher value is refused.
- A rule cannot be approved until its service says where it goes (deployment target).
- On a server, to create rules a service needs a Cloudflare connection of its own client.

### Fixed

- Upgrading from 0.4.0 wrote Spanish field names into connections and services; schema 8 repairs them.
- Known actors and exceptions are left out of the history too, not only of the window.
- Nested sensitive paths, a changed `window_minutes`, expired rules that set traffic aside for ever, status `0`, gaps after a stop, and the cause shown for a window that was not analyzed.
- Fewer rules against legitimate traffic: no rule that would hit people loading static files, the network of a known crawler, or one shared network with a common browser. Rules keep only the conditions that reduce collateral. A source without ASN and JA4 says so.
- Templates of AWS ALB and CloudFront.

### Security

- An approval is for what was seen: if the rule, the action or the domain change, it has to be approved again. A rule nobody decides on expires after 7 days.
- The current password is asked for again to create or take over an administrator, to turn rule creation on, and to change the domain or target. A domain must be visible to the client's own token and belongs to one client.
- Failed logins no longer lock accounts: they slow down that address and user. Connections are capped per address.
- Audit log with structured detail and a hash chain (`audit-verify`); failed logins and refusals are recorded; downloads and reports are limited.
- Secrets nothing uses are deleted; `tenants purge` erases a client.
- Teams Markdown is escaped, NAT64 and 6to4 addresses are judged by where they lead, every secret is hidden from error texts, an existing database is set to permissions 600, the panel key leaves the address bar, two processes do not create the same rule, and the Cloudflare rule description no longer names the analyst (`[cloudflare] description_names` brings it back).
- A refused write to Cloudflare names the permission it needs (`Zone > Zone WAF: Edit`).

### Working with alerts

- `public_url`: notifications link to the alert. Notification language per client (`en` or `es`).
- A notice to the global channels when a service fails or falls behind, and when users, known actors, deployments or sensitive settings change.
- Approve, create and mark as applied require a reason and take an optional ticket (history, audit, CSV, `--ticket`).
- Deployment target: AWS account id and Azure subscription are required, Akamai needs a contract or account switch key; rule name and order are shown.
- Priority that tells alerts apart, one alert per attacker, one per service and day for those without a rule, and a queue of rules added by hand that are due.
- OpenSearch asks only for the fields it uses.

### API

- `POST /api/proposals/ID/decide`: `reason` required for `approve`, `apply` and `mark_applied`; optional `ticket`.
- `current_password` in the body where asked (`current_password_required`, `current_password_wrong`).
- New refusals: `permission_server_only`, `apply_needs_own_connection`, `zone_not_visible`, `zone_of_another_client`, `target_incomplete`, `expiry_required`, `deployment_already_open`, `too_many_downloads`, `since_out_of_range`, `password_weak`.
- Adding or changing a service answers with `warnings`. Clients have `language`. History and audit entries carry `ticket`; the CSV has a `ticket` column; `GET /api/queue?withdraw=manual`.
- `deploy_to` adds `minimal` (alert without a rule), `rule_name` and `order`.
- A message parameter can be another message (`{code, params, message}`); the debate of the models names its two sides by code; `locked` in `/api/users` now means the account has to wait somewhere.

## 0.6.0

The console is reworked for a team that looks after several clients, and every proposal says where to apply it. Detection does not change. No migration: same database and configuration.

### Deployment target

- Each service has an optional `target` per WAF (Cloudflare zone name; AWS web ACL, scope, region and ARN; Azure subscription or resource group and policy; Akamai security configuration and policy; F5 XC tenant, namespace and load balancer), checked on save and editable in the console.
- Every proposal carries a "Deploy to" block with client, domain, WAF, those fields, what is missing, a console path (guidance), who creates it, the initial action and its effect, and when to remove it: in the API (code and parameters), both pages, `show`, Teams, Slack, webhook and the CSV report (six new columns at the end).
- One account of who removes a rule and when, the same everywhere.

### Console and panel

- English and Spanish, chosen in the header, kept per browser, or with `?lang=es`.
- Client switcher with pending counts, kept in the address, and an overview of all clients (`GET /api/overview`).
- Alert page: decision, verdict, coverage and collateral first; rule below. Queue with one line per alert and a "What changed" column; cards on a phone.
- Visible warning when data stops arriving, unsaved-changes warning, drafts of note and reason kept, errors next to their field, focus kept.
- A connection is tested on saving and shows Verified, Not verified or Failing.
- Local panel: confirmation before creating a rule, a reason is required to reject, no browser prompts.

### Static demo

- `docs/demo/index.html`, built by `tools/build_static_demo.py`: the console in one file with sample data and no server.

### Changes to check

- `POST` decisions from the local panel without a reason for a rejection are refused.
- Webhook notifications carry a new `deploy_to` field.

### Fixed

- Notifications and `show` could print a percentage followed by a second percent sign.

## 0.5.0

Everything is now in English: code, commands, configuration, API, database, pages and documentation. The behavior does not change.

### Breaking change

No Spanish aliases are kept. To upgrade from 0.4.0:

1. Make a backup of the database, the configuration and `secretos.env`.
2. Run the `migrate-config` command on your configuration file (it exists up to 0.8.0). It converts the keys and values, keeps the original with the `.0.4.bak` suffix and renames `secretos.env` to `secrets.env`.
3. Start the new version. The database moves to schema 7 on its own. An earlier version cannot open it.
4. Update scripts, monitoring and integrations that use commands, options, API routes and fields, or Compose service and volume names.

- Commands and options are renamed (`servidor` is `server`, `usuarios alta --rol` is `users add --role`, and so on).
- TOML keys, API routes and JSON fields, stored statuses and role names are renamed. The roles are `admin`, `analyst` and `read-only`.
- The environment variable of the SIEM secret written by the local panel is now `SIEM_SECRET`.
- The starting queries and field templates use English field names. A converted configuration keeps the mapping to the names your logs already use.
- The Compose services are the one of local mode, `server` and `proxy`, and the volumes `data` and `soc-data`: a new volume starts empty.
- The prompts sent to the model are in English. Their results have not been measured again.

### Also

- The texts of both web pages are gathered in one message table per page, ready for more languages.
- The server sends its visible texts as a code with parameters, besides the English sentence.
- The `migrate-config` command is new.
- The Spanish README is in `docs/README.es.md`.
- The screenshots still show the Spanish interface of 0.4.0.

## 0.4.0

Second round of the audit: false positives, attacks that went unseen, SOC operation and structure.

### To know when upgrading

- The database moves to schema 6 and migrates on its own from any earlier one. An earlier version cannot open it.
- There is a new alert, "unusual volume", which never carries a rule.
- The server watches up to four services at once (`workers`, 1 to 16).
- Alerts store sample paths (masked), networks and tools of the traffic that caused them.
- Closing an alert through the API as `legitimate` or `handled_elsewhere` requires a reason. `reject` still works.

(Names are given as they are since 0.5.0, here and below.)

### Detection

- Requests the WAF had already stopped count neither as traffic nor as errors. 5xx are counted apart, with a warning if the origin is down.
- Known actors per service (ASN, User-Agent or both, with expiry): they are left out of the analysis and no rule touches them.
- Volume alert: requests or failures of a sensitive path, or the total, far above the same time on other days.
- URL-encoded User-Agents are decoded. If fields are missing from the logs, they are named.
- `evaluate` adds four legitimate cases with errors and five stealthy attacks, with and without known actors.

### Operation

- New closing statuses: legitimate traffic and attack handled elsewhere. Rules added by hand can be marked as added and as removed.
- Context in every alert, a ready query for the SIEM and a note of the same fingerprint in other services.
- Announced deployments, metrics and a CSV report per tenant. A queue that can be sorted and filtered by assignment, a "Summary" screen and exceptions from the service form.
- The audit log records logins, logouts and downloads, and can be forwarded by syslog or signed webhook (`[audit]`).
- Commands `approve`, `reject`, `legitimate`, `handled-elsewhere`, `mark-applied` and `mark-withdrawn`.
- Field templates for Akamai, AWS ALB, CloudFront, Azure Front Door and F5 XC. Only the Cloudflare one is verified.

### Under the hood

- Hourly aggregates for the baseline and history loading by ranges (files, OpenSearch, and Splunk with `{step}`).
- One HTTP server for the panel and the SOC, one decision path, and registries of sources, WAFs and appliers.
- CI builds the wheel, installs it clean and starts the demo. Versions pinned in `constraints.txt`.

## 0.3.1

Fixes from the audit of 0.3.0 (first round: safety of the cycle, engine and server).

### Something has to be done when upgrading

- Creating rules in the WAF requires `allow_apply` in each service. Without it, as in every 0.3.0 configuration, none is created.
- The default action is `log` in Cloudflare and `NEXT_POLICY` in F5. Actions that visitors notice require `allow_visitor_impact`, and blocking ones, `allow_block`.
- `waf_options` only accepts keys and values from a closed list.
- Internal addresses entered from the web are blocked except those in `[network] allowed`. Proxies from the environment are ignored unless `use_proxy` is set.
- The database moves to schema 5 and migrates on its own. An earlier version cannot open it.
- scrypt goes up to n=131072 (about 128 MB per computation). Passwords are rehashed at login.

### Engine

- Coverage is measured over the total excess of the window, and up to three rules may be proposed.
- Exceptions also protect the excepted traffic of the window. Collateral is also checked on each half of the history.
- With 14 days of baseline or more it also compares with the same day of the week.
- Without an IP address it does not assume a single client. Records without path or method are invalid.
- If the way paths or User-Agents are grouped changes, the differing field is not used until the history is reloaded.
- Less memory with high cardinality, and no limit of rules in the baseline query.

### Cycle, WAF and watcher

- A failure in one service or channel does not stop the others. Deliveries run in their own thread, with growing waits.
- The creation of a rule is written down before calling Cloudflare, reconciled if the answer is lost, and failed withdrawals are visible and retried.
- An expired rule does not silence an attack that returns. Pending alerts that go on are reminded.
- A window that always fails is taken as unreadable and notified. The history is retried without limit.
- Each service purges its own history. Maximum time per service in each pass.
- Long stop: the gap is loaded as history on startup.

### Security and server

- Dual approval when the action affects visitors. The audit log and the rule say who approved and who applied.
- The attempt limit only counts failures. Sessions expire on inactivity. A new password has to be different.
- Response size limits, pagination of queue and audit log, caps on notes and connections, and a deadline per request.
- `/api/health` reports services, notifications and pending rules, and answers 503 if the watcher does not advance.
- The error text of remote servers goes to the log, not to the interface.
- `compose.yaml`: internal network with the proxy, stop grace period and pinned image versions.

## 0.3.0

SOC mode: one server for several tenants and analysts. Local mode works as before, except for retention.

- Tenants, connections and services in the database. Secrets stay outside, in `secrets.env` or in the environment.
- Users with a role (administrator, analyst, read-only) and isolation per tenant. Passwords with scrypt, lock after five failures and an attempt limit per address.
- `server` command with API, background watching and `--demo` mode.
- SOC web panel: queue with priority, filters and search, detail with notes and assignment, tenants and their status, users, audit log and password change. The detail refreshes on its own and tells if another person has acted.
- Notifications and Cloudflare token per tenant, with retry channel by channel. A tenant can be kept out of the model.
- `tenants`, `users`, `backup` and `export` commands.
- Rejecting through the API requires a reason, and the errors of the interface use no internal field names.
- New retention, `retention_days` (400 by default). **In local mode too:** alerts without activity in that time are deleted, with their history.
- The database moves to schema 4 and migrates on its own from any earlier one. An earlier version cannot open it.
- Fixed the "database is locked" failure when opening a newly created database from two places at once.
- `compose.yaml` with the server behind an example proxy.

## 0.2.0

- Local panel with a wizard: you choose WAF, domains, log source and model.
- Connection with Cloudflare: list of domains, traffic from its analytics and, if enabled, creation and withdrawal of the approved rule.
- Debate between two analysts and a judge, with the option of mixing a local model and Claude.
- Fixes from a week of real traffic: the site's own 429 no longer counts as an error, and a per-IP limit is suggested when almost everything comes from a single client.
- Simulated account to try everything without credentials.

## 0.1.0

First version. It starts from the prototype of the ciberseguridad.blog article, with these changes in substance:

- The path condition is replayed and compiled with the same meaning. In the prototype they could differ.
- The engine only proposes conditions that the target WAF expresses exactly.
- At least one hostile signal is needed. A client looking automated is not enough.
- The comparison takes the time of day into account.
- The traffic of a reported attack does not become part of the baseline, unless someone rejects the proposal.
