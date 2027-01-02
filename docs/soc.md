# Operating Open Autonomous WAF in SOC mode

A guide for whoever installs and maintains the server: a web server with users, roles, a shared queue of alerts and a history of who did what, for a team that watches the websites of several tenants. Each user only sees their own tenants. The engine is the same as in [local mode](local-mode.md). The pages call tenants "clients". The threat model is in [SECURITY.md](../SECURITY.md#soc-mode-server), and what leaves the server is in [data-leaving-the-network.md](data-leaving-the-network.md).

It is a prototype. The server has been tested with its automated tests and with the demo, not in production.

## Try it first

```bash
oaw server --demo
```

Open `http://127.0.0.1:8765/`. The terminal prints three users with their passwords: `admin` (administrator), `ana` (analyst of the ACME tenant) and `lucia` (read-only on the Globex tenant). The tenants, the traffic and the Cloudflare account are simulated. The first load of the history takes a few seconds.

Without installing anything, [`docs/demo/index.html`](demo/index.html) is the same console in a single file, with its server replaced by code that runs in the browser. Download it (or clone the repository) and open it: GitHub shows the source, not the page. Choose a role and you get four invented clients with different WAFs, twelve services and alerts in every state. Decisions, notes, new clients and the language selector work until you reload. It makes no network request, and nothing in it is connected to any WAF or SIEM. `python tools/build_static_demo.py` rebuilds it from the sources.

## Setting it up

1. Start from [`examples/soc.toml`](../examples/soc.toml). The minimum is `mode = "soc"` and `database`.
2. Create the first administrator. The password is asked for on the keyboard and needs at least 12 characters.

   ```bash
   oaw -c soc.toml users add admin --role admin
   oaw -c soc.toml server
   ```

3. Go to `http://127.0.0.1:8765/`, open **Clients** and register one.
4. On its page, add a **connection**: where the logs come from (type, address and secret). You can test it.
5. Add a **service**: WAF, connection, domain and sensitive paths. The server loads its history in the background.
6. Create the users of the analysts in **Users**.

The server listens without encryption. Using it from other machines needs TLS: see [Deployment with TLS](#deployment-with-tls).

## Roles

| Role | Tenants it sees | What it can do |
| --- | --- | --- |
| Administrator (`admin`) | All | Everything: tenants, connections, services, notifications, users, the audit log of administration, and deciding |
| Analyst (`analyst`) | The ones assigned | See their alerts and status, approve, close, assign, take notes, record known actors and announce deployments |
| Read-only (`read-only`) | The ones assigned | See their alerts, status and history |

Everyone can change their own password.

**Dual approval.** In the services that require it, whoever approves an alert cannot be the one who creates the rule in the WAF: it takes two people with permission to decide. It is on when visitors notice the action (*managed challenge* or block). On a server it can only be turned off in the configuration file ([see below](#settings-that-only-the-server-file-has)). The wizard of local mode turns it off, because identities are not verified there.

### Threat intelligence

The **Threat intelligence** page (administrators) has two things: address lists for the whole installation, and the services each client uses with its own key.

#### Address lists

Tick the lists, choose the hour of the daily download and save. What is new downloads right away; **Download now** asks again. The ASN database is about 11 MB a day; with every list on, reading them needs some 250 MB of memory for a few seconds. Lists are compared **on your server**: no address of the traffic leaves, and an alert keeps only totals.

| List | What it is | Source and terms |
| --- | --- | --- |
| Known crawlers | Published ranges of Google, Bing, Apple, DuckDuckGo, OpenAI, Anthropic, Perplexity and Ahrefs | Each operator's own file |
| Monitoring services | Probes of UptimeRobot and Pingdom | Each operator's own list |
| Security gateways (SSE/SASE) | Zscaler, Netskope, Cisco Umbrella, Palo Alto, Fortinet, Forcepoint, Check Point, Cato, iboss, Menlo and Skyhigh | Zscaler's [published ranges](https://config.zscaler.com/zscaler.net/cenr), and the networks of each vendor in the [ASN database](https://iptoasn.com/) (public domain) |
| iCloud Private Relay | Exits of Apple's relay | [Apple's list](https://developer.apple.com/icloud/prepare-your-network-for-icloud-private-relay/) |
| Cloud and hosting | AWS, Google Cloud, Microsoft and Azure, Oracle, Alibaba, Tencent, IBM, DigitalOcean, Akamai Linode, Vultr, OVHcloud, Hetzner, Scaleway and Contabo | [ASN database](https://iptoasn.com/) (public domain) |
| IPsum, level 3 | Addresses on three or more public blocklists | [stamparm/ipsum](https://github.com/stamparm/ipsum) |
| Spamhaus DROP | Networks Spamhaus advises to drop (IPv4 and IPv6) | [Spamhaus terms](https://www.spamhaus.org/drop/terms/). At most one download a day |
| Tor exit nodes | Current exits of the Tor network | [Tor Project](https://check.torproject.org/torbulkexitlist) |

Check that the terms of each list allow your use. None of them is shipped with OAW.

Each alert gets a class, shown in the queue and under "Source and requests":

- **Known bots**: half of its requests or more come from known crawler ranges. Look twice before approving a rule: it could stop a search engine.
- **Reported addresses**: a quarter or more come from IPsum or DROP.
- **Tor**: a quarter or more come from Tor exit nodes.
- **Security gateway**: half or more come from a corporate security gateway. Behind one address there can be many legitimate employees, so a rule may affect all of them. The alert names the vendor.
- **Private relay**: half or more come from iCloud Private Relay. Real people share those addresses.
- **Data centre**: half or more come from a cloud or hosting provider. People seldom browse from a server, but your own integrations and some VPNs do.
- No label: less than that. It does not mean the traffic is legitimate.

When several apply, the first of this list wins.

**Who owns an address** is looked up on your server, in a database downloaded once a day, not by asking an online service about each address. It says which network an address belongs to, not which product sent the request: a vendor's network also carries its own offices, and services that leave through another provider's cloud show up as that cloud. Cloudflare WARP cannot be told apart from the rest of Cloudflare, so it is not labelled.

The class writes no rule, approves nothing and blocks nothing. It is set when the alert is raised, so older alerts have none. The daily hour is in UTC and the page shows it on your clock too. If a download fails, the previous copy is kept, the page says which source failed and it is tried again after an hour.

SemrushBot has no published list of addresses that we found ([#76](https://github.com/psiquis/open-autonomous-waf/issues/76)). "Your own known ranges" takes networks you trust, such as your monitoring.

#### Services with the client's key

| Service | What the alert says | Notes |
| --- | --- | --- |
| AbuseIPDB | Addresses reported, and how many with 75 % confidence or more | IPv4 and IPv6 |
| VirusTotal | Addresses some engine flags as malicious, and how many with five engines or more | Use a **premium** key: the [public API](https://docs.virustotal.com/reference/public-vs-premium-api) is not allowed in commercial services and is limited to 4 queries a minute |
| GreyNoise | Addresses that scan the whole internet, known harmless services and malicious ones | Community API, IPv4 only, with a small daily limit. An address it has never seen is a normal answer. Check its terms for your use |

Each client can have **its own API key** for a threat intelligence service, so that an alert says how many of its busiest addresses are already known for abuse. The services are [AbuseIPDB](https://www.abuseipdb.com/), [VirusTotal](https://www.virustotal.com/) and [GreyNoise](https://www.greynoise.io/). OAW ships no key: the client gets the account and the licence it needs, and answers for the terms of the service.

On the Threat intelligence page, or on the client's page, an administrator opens **Threat intelligence**, ticks the service, pastes the key and saves. **Test** asks about one public address with that key. The key is stored with the other secrets, is never shown again, and is deleted with "Delete the saved key" or when the client is removed.

What happens on an alert:

- After the alert is stored and notified, the server asks about the **20 public addresses that sent the most requests**. Private and reserved addresses are never sent.
- The alert keeps **only totals**: how many were asked, how many have reports, how many with a confidence of 75 or more, and the share of requests those sent. They are shown under "Source and requests". The addresses are not stored.
- Answers are remembered in memory for six hours, per client, to spare its daily allowance.
- If the service rejects the key, the allowance is used up or it does not answer within ten seconds, the alert says so and stays as it was.

It is context for whoever decides. It writes no rule and approves nothing, and an address without reports is not a legitimate one. It needs a log source that carries the client address. The totals are not part of the notifications yet.

### Access profiles

A profile is a named set of clients with one role, **analyst** or **read-only**. Create it once (for example "Banking" with five clients) and give it to as many people as you like, in the console (**Users → Access profiles**) or with `oaw profiles`.

A user's access is one of three: **administrator**, **one or more profiles**, or **clients chosen by hand** (with a single role).

With several profiles, a person can be analyst of some clients and read-only on others. **For one client there is only one role**: a combination that would give two is refused, whether it comes from giving profiles to a user or from changing a profile, and the message names the user, the client and the two profiles. The same client with the same role in two profiles is fine.

| Example | Result |
| --- | --- |
| "Banking" (analyst: A, B) + "Audit" (read-only: C) | Decides on A and B, only reads C |
| "Banking" (analyst: A, B) + "Night shift" (analyst: B, D) | Decides on A, B and D |
| "Banking" (analyst: A, B) + "Audit" (read-only: B) | Refused: two roles on B |

- Changing a profile changes everyone who has it, from their next request; open sessions and API tokens follow too.
- Being an administrator is never given by a profile: it is set person by person and asks for your password.
- A profile in use cannot be removed: the console lists the users who have it.
- Taking every profile away from someone with mixed roles asks which single role and clients they keep.
- Purging a client also takes it out of every profile.
- Giving someone a profile, and changing one that people have, is audited and told to the global channels.

"Assign" only lists people who have that tenant assigned. An administrator sees all tenants, but can only be assigned alerts of the ones they look after.

## Parts and files

One process (`oaw server`) serves the web and watches in a thread. Everything that has to be kept is next to the configuration:

| File | What it is |
| --- | --- |
| `oaw.toml` (or the one given with `-c`) | General configuration. Changes need a restart |
| The database (`database`) and its `-wal` and `-shm` | Inventory, users, history, alerts and audit log |
| `secrets.env` | Secrets of connections and notifications. Permissions 600 |
| `ca/` | Certificates of the internal CAs of your SIEMs, if needed |

The folder of the configuration has to be writable by the process: it writes `secrets.env` there.

Do not run `oaw run --loop` on the same database while the server is running. The server already watches.

## Deployment with TLS

The server listens **without encryption**. Outside `127.0.0.1` it does not start without one of these two.

With a reverse proxy that does the TLS (recommended; examples for [Caddy](../examples/Caddyfile) and [nginx](../examples/nginx/oaw.conf)):

```bash
oaw -c soc.toml server --listen 127.0.0.1:8765 --behind-proxy --name soc.example.com
```

The proxy has to keep the `Host` header, add `X-Forwarded-For` with the address of the client as its last entry, and be the only thing that reaches the port. `--name` is the name it is reached by; it can be repeated.

With your own certificate, without a proxy:

```bash
oaw -c soc.toml server --listen 0.0.0.0:8765 --cert soc.pem --key soc.key --name soc.example.com
```

### With Docker Compose

`compose.yaml` has the `server` service and an example Caddy ([`examples/Caddyfile`](../examples/Caddyfile)). The server and the proxy share an internal network, and the port of the server is not published. The composition has been started end to end once, on 1 January 2027 (Docker 29.10.2, Compose 5.8.1), with `tls internal` in the Caddyfile and the ports published on the loopback address: build, first user, login through the proxy, backup and restore. It has not been tried with a public certificate.

```bash
cp examples/soc.toml soc.toml                  # adjust what you want
export OAW_NAME=soc.example.com          # or put it in .env
docker compose --profile soc build
docker compose --profile soc run --rm server users add admin --role admin
docker compose --profile soc up -d server proxy
```

`soc.toml` has to exist before starting and uid 10001 has to be able to read it. The database and `secrets.env` stay in the `soc-data` volume. The server is limited to 2 GB of memory (`OAW_MEMORY` changes it) and 512 threads and processes.

## Variables and secrets

The secret of each connection is stored in `secrets.env` under the name `OAW_SECRET_<TENANT>_<CONNECTION>`, in upper case and with `_` instead of `-`. The connection `splunk-pro` of the tenant `my-bank` uses `OAW_SECRET_MY_BANK_SPLUNK_PRO`. Notifications use `OAW_SECRET_<TENANT>_NOTIFICATION_<TYPE>_URL` and, if signed, `..._SIGNATURE`.

- An environment variable with the same name takes precedence over the file. The web cannot change it.
- The secrets of the server (`[llm]`, `[models]`, `[[notifications]]`, `[cloudflare]`) go in environment variables or in the same file.
- If the group or others can read `secrets.env`, Open Autonomous WAF refuses to read it.

## Users and tenants from the command line

```bash
oaw -c soc.toml users add ana --role analyst --tenants acme,globex
oaw -c soc.toml users password ana     # changes the password and closes their sessions
oaw -c soc.toml users disable ana
oaw -c soc.toml users list
oaw -c soc.toml profiles add "Banking" --role analyst --tenants acme,globex
oaw -c soc.toml profiles change "Banking" --tenants acme,globex,initech   # reaches everyone who has it
oaw -c soc.toml profiles list
oaw -c soc.toml users add luis --profile "Banking"
oaw -c soc.toml users add eva --profile "Banking" --profile "Audit"
oaw -c soc.toml users profile ana "Banking" "Audit"   # sets the whole list
oaw -c soc.toml users profile ana --none              # keeps what she has now, if it is a single role
oaw -c soc.toml tenants add acme --name ACME
oaw -c soc.toml tenants disable acme
oaw -c soc.toml tenants purge acme --yes   # erases everything of that client; cannot be undone
```

Connections and services are registered in the web. `disable` deletes nothing of the history or the audit log; disabling a tenant also deletes the secrets nothing uses any more. The old name `remove` still works. `purge` also erases history, alerts, audit entries and inventory; it refuses while rules of that client are in a WAF unless `--force` is given. It does not reach copies already made: backups, forwarded audit entries, notifications and logs.

Passwords need at least 12 characters, and are refused if they are one short piece repeated or contain the user name.

## Second factor and API tokens

Both are set by each user for their own account, under **My account** in the console. An administrator cannot turn either on for somebody else.

**Second factor (TOTP).** Optional: nothing forces it, and the list of users does not show who has it. Turning it on shows the secret and an `otpauth://` link for an authenticator app, asks for a code and the password, and gives ten single-use recovery codes. Turning it on or off closes the other sessions of the user, and turning it on also revokes their API tokens. A user who lost the device and the recovery codes is helped from the command line:

```bash
oaw -c soc.toml users totp-reset ana     # turns the factor off and closes their sessions
```

What it protects and what it does not is in [SECURITY.md](../SECURITY.md#what-it-does-not-protect-and-what-is-assumed).

**API tokens.** For a SOAR, n8n or a script: `Authorization: Bearer oaw_...`. A token is shown once, expires (90 days by default, 365 at most), and is `read` or `decide`. It acts as its owner, so client scope and dual approval apply unchanged, and it never administers. It never creates or withdraws a rule in a WAF: it approves, and a person creates the rule. With a second factor on, creating one asks for a code. Changing the password of a user revokes their tokens. The routes, limits and examples are in [api.md](api.md).

```bash
oaw -c soc.toml users tokens ana               # id, scope, state, expiry, last use
oaw -c soc.toml users token-revoke 1a2b3c4d5e6f
```

Give each integration its own user, with only the clients it serves, and its own token with the smallest scope that works.

## Settings that only the server file has

```toml
public_url = "https://oaw.example"   # notifications link to the alert

[permissions."acme/shop"]                  # or "acme/*"
allow_visitor_impact = true                # create actions visitors notice
allow_block = true                         # create blocking actions
dual_approval = false                      # one person approves and creates

[cloudflare]
allow_apply = true
description_names = false                  # true: rule descriptions name who approved
```

## Registering connections

On the page of the client, step 2. The identifier takes lowercase letters, digits and hyphens.

A connection is tried when it is saved, if there is something to try it with, and shows **Verified**, **Not verified** or **Failing**. That is the result of the last test, not continuous monitoring.

| Type | Address | Secret | Also |
| --- | --- | --- | --- |
| Cloudflare | Not needed | API token. To read: `Zone > Zone > Read` and `Zone > Analytics > Read`. To create rules: also `Zone > Zone WAF > Edit` | |
| Splunk | That of the management API, for example `https://splunk.example.com:8089` | Token | |
| Cortex XSIAM | `https://api-….paloaltonetworks.com` | API key | Identifier and type of the key |
| OpenSearch, Wazuh Indexer or Elasticsearch | For example `https://opensearch.example.com:9200` | Password or API key. Optional | User, if it is with a password |

- Use read-only accounts in the SIEM.
- If the SIEM uses an internal CA, copy its certificate into `ca/` and type only the file name in "Advanced options".
- Unencrypted `http` is only accepted towards the machine itself, or by ticking the box on a trusted network.
- Changing the address or the way of connecting means typing the secret again.
- Turning rule creation on, and changing the domain, the deployment target or, with creation on, the connection, asks for your password again. The domain has to be visible with the Cloudflare connection of that client and cannot be registered for another one.
- **Test** makes a real request. For a SIEM it needs to know the query: use **Test reading** when registering the service.

### Services

Step 3 chooses the WAF, the connection, the domain, the sensitive paths and how often it is analyzed. With a SIEM, also the index or dataset and the query. Check that the field names in the query are yours. With Wazuh, point to an index with the full access logs: alerts only hold part of the traffic.

**Where to apply the rule.** Each service has optional fields that say where its rules go in that WAF (see [Deploy to](configuration.md#deploy-to-where-each-rule-goes)). They are printed with every proposal. Only their format is checked. The required ones have to be filled in before a rule can be approved: whoever is on duty at night should not have to find out which web ACL or policy a client uses.

"Field format" chooses the template of names the query is written with:

| Template | State |
| --- | --- |
| Cloudflare Logpush (`http_requests`) | Names of the product |
| Akamai DataStream 2, AWS ALB (Athena), CloudFront, Azure Front Door, F5 XC | **Not verified against the product: check the field names** |
| Normalized names | For those who rename in the SIEM |

The templates do not have every field (ASN, JA4 or the action of the WAF are often missing): the page says which required ones are missing, and the others are left unused. AWS WAF logs do not carry the response status, so there is no template for them. In XSIAM, remove `SecurityAction` from the query if your ingestion does not export it.

The history is requested in six-hour chunks from OpenSearch and, from Splunk, only if the query contains `{step}` (the one the page generates does). Cloudflare analytics is also read in longer stretches. XSIAM is read window by window.

To create rules in Cloudflare while reading the logs from a SIEM, choose a Cloudflare connection in "Cloudflare connection used to create rules" and find the domain. Exceptions are typed in the form, one per line (`asn=64500 path=/api/health`). The settings of the engine and the conditions are not there: they are sent through the API (`POST /api/tenants/ID/services`) with the same keys as in the file of local mode. That is an administration route: it needs the session of an administrator, not an API token, and it is not in the [API reference](api.md), which lists what tokens can call.

On the page, each service also has **Known actors** (see [How it decides](how-it-works.md#what-does-not-count)) and **Deployments**: while an announced one lasts, changes of client version raise no rule. Only one can be open per service.

### Notifications

Email can share one mail server for the whole installation, set under **Mail server** or in `[mail_server]`: see [Notifications](notifications.md#one-mail-server-for-the-whole-platform).

In step 4, per tenant: Teams, Slack or webhook, in the language of the client (English or Spanish). A webhook can be signed (`X-OAW-Date` and `X-OAW-Signature`, HMAC-SHA256 with your key). The global channels go in `[[notifications]]` of the configuration and receive the alerts of all tenants. They also receive, in English, the notices about the server: a service that fails, falls behind or comes back (at most one an hour per service), users added or whose role changes, known actors, deployments and changes of sensitive settings.

The types of channel, including email (with templates, copies and several per client, and an optional mail server in Compose), and the events each one receives are in [notifications.md](notifications.md). What a webhook channel sends, how to check its signature and how failures are retried is in [webhook.md](webhook.md), for whoever connects a SOAR or an automation tool.

The brief of each alert is written in the language of the client and is not translated afterwards. How it is written, and the models that can take part, are in [models.md](models.md).

## Working with several clients

The switcher in the header chooses a client or all of them and applies to the queue, the metrics, the audit log and the client pages. It is part of the address (`#queue?client=acme`), so it survives a reload and can be sent to a colleague, who sees it only if that client is theirs. **Overview** gives one row per client: pending alerts by priority, the oldest one, services watched or failing, rules in a WAF and last activity.

The console is in English and Spanish (header, or `?lang=es`). The command line is in English. The brief of an alert is in the language of its client.

## Backups

```bash
oaw -c soc.toml backup /backups/oaw-$(date +%F).db
```

It is a consistent copy with the server running. The folder has to exist: `oaw backup` does not create it. It does **not** include `secrets.env`, the configuration or `ca/`: copy them separately and protect them.

With Compose: `docker compose --profile soc run --rm server backup /var/lib/oaw/backup.db` and take the file out with `docker compose --profile soc cp server:/var/lib/oaw/backup.db .`. To restore it, stop the services and put it back with the owner the server runs as (the volume is `<project>_soc-data`, see `docker volume ls`; the image is `<project>-server`):

```bash
docker compose --profile soc stop server proxy
docker run --rm --user 0 -v <project>_soc-data:/data -v "$PWD":/in:ro --entrypoint sh <project>-server -c \
  'rm -f /data/oaw.db-wal /data/oaw.db-shm && cp /in/backup.db /data/oaw.db && chown 10001:10001 /data/oaw.db && chmod 600 /data/oaw.db'
docker compose --profile soc up -d server proxy
```

To restore:

1. Stop the server.
2. Put the copy where the database was and delete the old `-wal` and `-shm` files.
3. Put back `secrets.env` (permissions 600), the configuration and `ca/` if the machine is new. Without `secrets.env` the connections and channels have no secret and fail until each one is typed again.
4. Start the server and run `oaw -c soc.toml audit-verify` and `oaw -c soc.toml check`.
5. Run `oaw -c soc.toml unknown-rules` after the first cycle (a minute) and decide on what it lists.

A backup opens in the version that made it or in a later one, not in an earlier one.

### Rules the restored database does not know

A backup knows nothing of what happened after it was made. Every rule created since then is still in the WAF, with the mark of this installation, and has no alert in the restored database. The same happens to a copy of the database pointed at the same zones, such as a test server made from a production backup: it has the same installation mark as the original.

**Up to 0.10.0 the first cycle deleted those rules from the WAF.** Now a rule with the mark of the installation and no alert behind it is never deleted on its own. It is left in place, recorded in the audit log of administration (`rule_unknown`), told once through the global channels, and counted for administrators in `GET /api/health` (`unknown_rules`) and in `oaw health`.

```bash
oaw -c soc.toml unknown-rules                                         # what the last cycle found
oaw -c soc.toml unknown-rules --remove ID --person NAME --yes         # delete one from the WAF, on purpose
```

`--person` has to be an administrator in SOC mode, and the removal is audited (`rule_unknown_removed`). Without `--yes` nothing is done. What to do with each rule:

- **It is protection you want to keep for now:** leave it. Nothing withdraws it when its term ends, because the term was in the alert that the restore lost. Remove it by hand, here or in the WAF, when it is no longer needed. Once it is gone from the WAF it disappears from the list.
- **It should not be there:** remove it with the command above.
- **The database is a copy and the rules belong to the original server:** do not remove anything, and do not leave two servers with the same mark writing in the same zones. Give the copy its own zones or no permission to apply.

A rule whose alert *is* in the database is treated as always: withdrawn when its term is over or when a person closes the alert, also if that happened while the server was stopped.

## Retention

- Aggregated traffic is deleted after the largest `baseline_days` of the active services, plus one day. If no service is active, it is not deleted.
- `retention_days` (400 by default, between 30 and 3650) applies to the audit log of administration and to alerts without activity in that time, with their decisions, notes and delivery records. An alert whose rule is still in the WAF is not deleted.
- The watcher does the deletion in every cycle. The database file does not shrink on its own.

If you need to keep more, raise the value or export first:

```bash
oaw -c soc.toml export --since 2027-01-01 [--tenant acme] > decisions.jsonl
```

## Deciding on an alert

The first thing on an alert that has a rule is the **recommendation**:

- **The level the engine recommends and why**, when it stored one: *observe* (create the rule so that it only records), *challenge* (a check a person passes) or *block*. Only *block* says the evidence is strong: in the evaluation, *observe* and *challenge* rules did not differ in how often they were harmful, so both read as limited evidence. It is advice. Nothing is preselected: the action is the one set for the service until a person picks another.
- **The effect** of the rule chosen: how much of the attack it covers, how much of the past traffic it matched and the upper bound for normal traffic.
- **What can be chosen.** The rule, among those the engine measured for this alert (the proposed one and, when it stored them, a narrower and a wider one), and the action, among those the WAF of the service offers. An action that blocks is offered only if the service has `allow_block`. The rule shown below changes with the choice: it is the compiled rule that would be approved. An alert raised before the engine stored alternatives has one rule, and only the action can be chosen.
- **Warnings.** The rule reaches a shared egress network; the action chosen has more impact than the one recommended; the rule chosen is not the one the brief and the reviewers describe.
- **What approving does**: who creates the rule, whether another person has to, and when it is removed.
- **Decided before for this client.** Up to five earlier alerts of the same client, and only of that client, that look like this one: the same pattern on the same service, the same fingerprint and network on any of its services, or the same rule. Each with how it ended, who closed it and the reason given.

**Shared egress networks.** Some networks lend their addresses to unrelated people: today the table holds AS13335 (Cloudflare WARP and Gateway, iCloud Private Relay), AS36183 and AS54113 (iCloud Private Relay). A rule that names one, or that the engine found to come almost entirely from one, is approved only after ticking a box that says so, next to the button. The card gives the share of what that network sent before that the rule would have matched, when the engine measured it (for the proposed rule; for another rule it says that it was not measured). The server refuses the approval without the confirmation whatever the client, and an API token cannot give it.

What was chosen and confirmed is written in the audit entry of the approval and shown in the history. From then on it is the rule of the alert: the one compiled, downloaded, reported in the CSV, sent in events and created in the WAF. If the configuration of the service changes so that the approval no longer describes what would be created, the alert goes back to pending and the choice is made again.

## What is audited

- On each alert: approving (with the rule and the action chosen, and the confirmation of a shared network), rejecting, closing as legitimate or handled elsewhere, expiring, creating and withdrawing the rule (also by hand), assigning and unassigning. With user, date and reason. Notes, with their author.
- In administration: additions, changes and removals of tenants, connections, services, users and access profiles, password changes, known actors and deployments. Logins, logouts, failed logins and requests refused for lack of permission, each with the IP address. At most 30 refusals an hour are audited per address, counting a whole IPv6 /64 as one address, and at most 600 an hour in all for failed logins and tokens, which anybody can cause: beyond that they are only in the log, which says so. Rules found in a WAF without an alert, and their removal (`rule_unknown`, `rule_unknown_removed`). Downloads and copies of rules and of the report (with a limit per user). Of the second factor: its set-up started, turned on and off, a recovery code used, and a right password followed by a wrong code (`second_factor_failed`, at most 30 an hour per user). Of API tokens: created and revoked (`token_add`, `token_revoke`), and what a token writes carries its id in the `data` column (JSON), which is the one to trust: the plain `detail` text ends in `token=<id>` too, but a person can type that text into a reason. What is done from the command line is signed as `console`.
- Not audited: viewing or testing a connection. Copying the text of a rule by hand from the screen leaves no trace.
- Each entry carries the hash of the one before. `oaw -c soc.toml audit-verify` reports entries edited or removed by hand. It does not stop somebody who rewrites the whole chain: for that, forward the log outside.

To keep a copy outside the server:

```toml
[audit]
syslog = "tcp://siem.example.com:514"   # or udp://
webhook_env = "AUDIT_WEBHOOK"           # variable holding the URL
signature_env = "AUDIT_SIGNATURE"       # optional
```

Syslog goes **without TLS**: use it only on a trusted network. The first delivery sends everything stored. Whatever cannot be delivered is retried from where it stopped.

## Upgrading

Make a backup, stop the server, install the new version and start it: the database migrates on its own. Then run `oaw -c soc.toml check`. A migrated database does not open in the older version, so going back means restoring that backup. The notes of each version are in [upgrading.md](upgrading.md).

## Monitoring the server

Two different questions, with two different answers. Mixing them is what makes a container look broken while it is working.

**Is the process alive?** This is for whatever restarts things: the container healthcheck, systemd, an orchestrator.

- `oaw -c soc.toml health --live` ends with 0 if the process that watches has shown progress in the last 15 minutes, whatever the state of each service. Reading a window, finishing a service or completing a pass all count, so a server that spends an hour loading the history of a new client is alive throughout. It reads a mark that the process leaves in the database every 30 seconds at most.
- `oaw -c soc.toml health --live --url http://127.0.0.1:8765` asks the server itself instead: 0 if it answers and its watcher is advancing. It checks the web server too, which the first form does not.
- The image and `compose.yaml` use these two (every minute, three failures in a row, two minutes of grace on starting). A client that is loading its history, a SIEM that is down or a service with a missing secret no longer turn the container "unhealthy". Up to 0.10.0 they did, for as long as the load lasted.

**Is every client being watched?** This is for monitoring and for people.

- `GET /api/health`. Without a console session it answers only `ok` and `watcher`, also when the request carries an API token: the route never looks at an `Authorization` header, so a monitor with an old one keeps getting its answer. With a session it adds `max_lag_minutes`, `services_ok`, `services_with_error`, `stuck_notifications`, `rules_pending_withdrawal`, `pass_in_progress`, `last_pass_seconds_ago`, `last_progress_seconds_ago` and `services`, with the status of each one you can see. An administrator also gets `unknown_rules` (see [Backups](#rules-the-restored-database-does-not-know)). The request has to carry an accepted `Host`.
  - It answers **503** if the watcher or the notification thread are not running, or if the watcher has shown no progress for more than 900 seconds. Otherwise it answers 200. A pass may last longer than that while several clients load history: what counts is progress, and `last_pass_seconds_ago` tells how long ago a whole pass ended.
  - `ok` is false, with 200, if some service fails or is behind (also one that has no data yet), if a notification has been undelivered for more than 15 minutes or if a rule is left to withdraw. Watch both the status code and the field.
  - Without a session the figures behind `ok` are computed at most every 5 seconds.
- `oaw -c soc.toml health`: one line per service, and it ends with an error if some service is behind, failing or has no data yet. Use it in monitoring, not as a container healthcheck.
- `--log-json` to take the log to the SIEM. Failures nobody expected are logged at ERROR with the kind of exception and where it happened. The text of the exception is added only when SQLite or the operating system wrote it (`database is locked`, `database or disk is full`, `ENOSPC, No space left on device`): any other text may carry a secret or an address with its token and stays out.

Things the server tells whoever runs it, once each, through the global channels:

- A service stops being watched, falls behind or is back.
- A rule stayed in the WAF more than 15 minutes after its term was over, and for how long. Rules past their term are withdrawn first thing on starting and on every pass, before any history is loaded.
- Alerts were left without notifying because their service is no longer configured. Each of those alerts says so in its history and stays in the console. Up to 0.10.0 they waited for ever and kept `ok` false until retention deleted them. The notice that a rule has expired is still sent for a service that has been removed.
- A rule was found in a WAF without an alert behind it.

## When something fails

| Symptom | What to look at |
| --- | --- |
| It does not start: "is not a local address" | `--behind-proxy`, or `--cert` and `--key`, is missing |
| 403 "address not allowed" | The name in the browser is not in `--name`, or the proxy changes `Host` |
| "Too many attempts" at login | After 5 failures each try from that address for that user has to wait, twice as long each time, up to 15 minutes. From another address the right password gets in. An administrator can clear it in **Users** |
| The session closes by itself | 60 minutes without activity (`idle_minutes`) or 12 hours since logging in |
| All logins are slow | `--behind-proxy` is missing and everyone arrives with the IP of the proxy, which piles up everybody's failures |
| Service in "Error" | The client page shows the reason to the administrator; the detail is in the log. Test the connection and the query |
| Service "Behind" | The SIEM does not deliver the complete window, or the cycle cannot keep up. Raise `delay_minutes` if logs arrive late |
| "No data yet" or no rules | History is missing: by default it needs 6 of 7 days |
| Three failures loading the history | It watches with what there is and keeps retrying, further and further apart (at most every hour). It shows in the health |
| Outdated history | The way paths or User-Agents are grouped has changed. Press "Reload history" on the page |
| Alert "window not analyzed because of its volume" | A window has failed 5 times: it may be a volumetric attack. Look at the WAF and the SIEM |
| "Connecting to ... is not allowed" when saving or testing | It is an internal destination: add it to `[network] allowed` |
| Notifications do not arrive | The client page says which channel fails. It is retried with growing waits |
| The container is "unhealthy" | Its healthcheck is `oaw health` without `--live` (images up to 0.10.0, or your own compose file): change it as in `compose.yaml` |
| The rule is still in Cloudflare | The server was stopped or Cloudflare failed. It is retried first thing on starting and in every cycle. If the alert says "It could not be withdrawn: do it by hand", follow the steps below |
| The server has been stopped | It analyzes at most the last day. On starting it loads the earlier gap as history, without alerts |

### Withdrawing a rule by hand

Cloudflare rules have no expiry of their own: while Open Autonomous WAF is stopped, nothing withdraws them.

1. In the Cloudflare dashboard, open the domain and go to **Security > Security rules** and look under custom rules (in older dashboards, **Security > WAF > Custom rules**). Menus change between versions.
2. Find the rule by its description, which starts with `OAW <alert identifier>`. Its reference in the API is `oaw_<identifier>`.
3. Delete it.

OAW looks for it on the next retry and, if it is no longer there, considers it withdrawn. Meanwhile the health counts it in `rules_pending_withdrawal`.

Each description also carries `[inst:…]`, which identifies the installation that created it. OAW does not delete the rules of another installation: it only warns in the log. It does not delete either a rule with its own mark that has no alert in the database: see [Rules the restored database does not know](#rules-the-restored-database-does-not-know).

Rules created by a version before 0.9.0 have another reference and are not recognised: withdraw them before upgrading, or delete them by hand.

## Known limits

- One process. It watches up to `workers` services at once (4). If all threads are waiting for a slow SIEM, the rest wait for the next pass. How many services it can take has not been measured.
- SQLite on local disk. No high availability or distribution across nodes.
- No SSO (SAML or OIDC) in this version: OpenID Connect is on the [roadmap](../ROADMAP.md). The second factor (TOTP) is optional and each user turns it on for themselves from "My account": it cannot be made mandatory, the list of users does not show who has it, and recovery codes are renewed only by turning it off and on. Its secret is kept unencrypted in the database. A lost device is solved with a recovery code or with `oaw users totp-reset NAME`. See [SECURITY.md](../SECURITY.md).
- API tokens have two scopes and no narrowing to some clients of their owner: use a user that sees only those clients. There is no `/api/v1` prefix nor an OpenAPI document yet; the reference is [api.md](api.md).
- The search box of the queue only searches the page that is shown.
- Direct writing only in Cloudflare.
- Connections, services and users cannot be permanently deleted one by one; a whole client can (`tenants purge`).
- The limits of the engine are in [testing-and-limits.md](testing-and-limits.md#known-limits).

## What it does not detect

Result of `oaw evaluate` in 0.7.0, section `extended`, 20 repetitions per case, without tuning any threshold for these cases. The configured known actors are the network of the integration, the crawler and the DAST.

| Case | Without known actors | With known actors |
| --- | --- | --- |
| Legitimate: monthly B2B integration from a cloud, 35% of 404 | **Proposes a rule**, 20 of 20 | No alert |
| Legitimate: hired DAST | **Proposes a rule**, 20 of 20 | No alert |
| Legitimate: new version of the app with a 401 loop | **Proposes a rule**, 20 of 20 | **Proposes a rule**, 20 of 20 |
| Legitimate: Bingbot on removed URLs | Alert without a rule, 20 of 20 | No alert |
| Legitimate: Googlebot on removed URLs | Alert without a rule, 20 of 20 | Same |
| Legitimate: browser update while a static file answers 404 | Alert without a rule, 20 of 20 | Same |
| Legitimate: one company network with expired passwords | Alert without a rule, 20 of 20 (with a volume signal in 15) | Same |
| Attack: L7 flood with real browsers | Volume alert, no rule, 20 of 20 | Same |
| Attack: credential stuffing that answers 200 or 302 | Volume alert, no rule, 20 of 20 | Same |
| Attack: scraping the API with the fingerprint of the app | **Not detected**, 20 of 20 | Same |
| Attack: scanner with a rotating fingerprint | **Not detected**, 20 of 20 | Same |

- Against the 401 loop of a new version, what helps is announcing the deployment: the alert still fires, but without a rule.
- The volume alert against credential stuffing depends on the size of the site: it is the sensitive path or the total that has to multiply. In a review, on a site of about 450 requests per window, it was raised 0 times out of 8.
- Volume detection has been measured with a synthetic history for the same time of day, all of the same size. With the irregular traffic of a real site it will fire differently.
- A source without JA4 proposes no rule against a single network with many addresses and a common browser, which also leaves some real attacks with an alert and no rule.
- There is no per-client rate limit and no per-session analysis, so whatever is spread over many fingerprints without changing the proportions goes unnoticed.

## Performance

Measured with `tools/benchmark.py` on a 2-CPU machine, with synthetic data and simulated sources. "Before" is the approach of 0.3.1 reproduced by the script, not an installed 0.3.1. These figures were taken with 0.4.0 and have not been measured again.

| What | Before | 0.4.0 |
| --- | --- | --- |
| 28-day baseline (458,482 detail rows, 281,259 hourly) | 0.45 s | 0.28 s |
| Loading 3 days of history, source of 50 ms per query | 432 queries, 26.0 s | 12 queries, 0.8 s |
| One pass of 8 services, source of 1 s | 8.1 s | 2.1 s |

The gain in the baseline depends on how much the traffic repeats among the windows of an hour. The aggregates take disk space on top of the detail.
