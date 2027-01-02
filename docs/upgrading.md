# Upgrading

Patch releases (0.9.x) change no database schema. A minor release may migrate it, once.

## Every upgrade

1. Make a backup: `oaw -c soc.toml backup /backups/oaw-$(date +%F).db` (the folder has to exist). It does not include `secrets.env`, the configuration or `ca/`: copy them too.
2. Stop the server (or the `run --loop` process), install the new version and start it. The database migrates on its own.
3. Check with `oaw -c soc.toml check`.

**Going back.** A database that a newer version has migrated does not open in the older one: it refuses with "the database is from another version". To go back, stop, reinstall the older version and restore the backup of step 1 (see [Backups](soc.md#backups)).

## To 0.14.0

**The database migrates on its own to schema 15** (access profiles). Back it up first: once migrated it does not open in 0.13.0. Nothing changes for existing users until you give one a profile.

## To 0.13.0

The database schema does not change (13).

- Email settings written in each channel keep working. To set the server once instead, see [One mail server for the whole platform](notifications.md#one-mail-server-for-the-whole-platform).
- `oaw users remove` and `oaw tenants remove` are now `disable`; `remove` keeps working.
- If you copied the `oaw` service of `compose.yaml` into your own file and want the `mail` service, add the `egress` network to it.

## To 0.12.0

The database schema does not change (13).

- **A rule that reaches a shared egress network is approved only with an explicit confirmation**, and an API token cannot give it. If an integration approved such rules, a person now has to. The details are in the [changelog](../CHANGELOG.md#0120).

## To 0.11.0

**The database migrates on its own to schema 13** (the outbox of events, and what each window was sampled from and how clustered in clients it was). Back it up first: once migrated it does not open in 0.10.0, and going back needs that copy. The history already stored counts as not sampled.

- Channels receive what they received. The new events (`alert.reviewed`, `alert.approved`, `alert.closed`, `rule.applied`, `rule.withdrawn`) are sent only to channels that ask for them: see [notifications.md](notifications.md).
- Webhook bodies gain `delivery`, `how` and `by`, and requests the `X-OAW-Delivery` header. The schema number stays 1: a receiver that rejects unknown fields has to accept them.
- In the server file, `allow_http` of a channel has to be `true` or `false`.

- **`GET /api/health` without a session answers only `ok` and `watcher`.** The figures (`max_lag_minutes`, `services_ok`, `services_with_error`, `stuck_notifications`, `rules_pending_withdrawal`) now need a console session; an API token is not looked at on this route, valid or not. A monitor that only looks at the status code and `ok` needs no change.
- **Container healthcheck.** The image checks liveness with `oaw health --live`, and `compose.yaml` gives `server` its own check with `--url`. If you copied the healthcheck into your own compose file or orchestrator, change it: plain `oaw health` fails while a client loads its history, which is what made containers "unhealthy". See [Monitoring the server](soc.md#monitoring-the-server).
- **A rule in a WAF with the mark of the installation and no alert in the database is no longer deleted on its own.** It is reported instead, and removed with `oaw unknown-rules --remove ID --person NAME --yes`. This matters after restoring a backup: see [Backups](soc.md#rules-the-restored-database-does-not-know). `tenants purge --force` leaves such rules behind too, and they are now listed there rather than cleaned up.
- Alerts of a service that is no longer configured are not notified: they say so in their history and whoever runs the server gets one notice. The notice that a rule has expired is still sent.
- New indexes are added to the database the first time the new version opens it, with no change of schema number. On a large database that first start takes a few seconds longer.

## To 0.10.0

- **The database migrates on its own to schema 11** (second factor columns, recovery codes and API tokens). Back it up first: once migrated it does not open in 0.9.x.
- Nothing changes for a user who does nothing: the second factor is off until each user turns it on, and there are no tokens until somebody creates one.
- **Changing a password, or turning the second factor on, revokes the API tokens of that user.** Create the tokens of your integrations again after either.
- A request that carries both a session cookie and a bearer token is now refused with `400`.
- Webhook receivers written before the contract keep working: `schema`, `event`, `tenant`, `priority` and `expires` are new fields, and nothing was removed. See [webhook.md](webhook.md#changes).

## To 0.9.1

Nothing to do: no schema change, no renamed setting. The hint printed with a proposal on the command line now carries `--person` and `--reason`; a script that read that line has to follow it.

## To 0.9.0

It renames the package, the environment variables, the HTTP headers, the default files and the prefix of the rules, and keeps no aliases: read "Breaking" in the [changelog](../CHANGELOG.md).

1. Withdraw the rules that are in place before stopping the old version. Rules created by an earlier version have another reference and are not recognised as its own afterwards.
2. Install it in a new virtual environment and rename your configuration, database and variables.
3. Starting with a new database is the simplest. If you keep yours, everything keeps working with the secrets it has, under their previous names.

To give the secret of a connection its current name, edit the connection and type the secret again: it is stored under the new name and the old one is removed from `secrets.env`, unless a rule still in a WAF was created with it. Changing anything else leaves the secret alone. Do not remove the connection to add it again: its identifier stays taken. For a notification address, remove the channel, save, and add it again. Until then, a secret with a previous name is not hidden in error texts. `tenants purge` erases the ones the client is using.

Scripts that change the models through the API (`/api/models/connections`, `/api/models/agents`) now have to send `current_password`. Everyone has to log in again: the session cookies were renamed.

## From 0.6.0 to 0.7.0

The database goes to schema 8; back it up first. Read "Before upgrading" in the [changelog](../CHANGELOG.md): permissions that move to the server file, required deployment fields and `max_events`. Then look for the warnings about permissions in the log of the first start. Scripts that call the API to approve need a `reason`.

## From 0.5.0 to 0.6.0

Nothing to convert. Fill in the deployment target of each service when you can. Scripts that read the CSV report by column position get six new columns at the end.

## From 0.4.0 or earlier

There is no conversion: start with a new configuration and a new database.
