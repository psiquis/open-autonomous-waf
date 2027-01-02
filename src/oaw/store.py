"""SQLite persistence: aggregated history, proposals and audit log.

No IP addresses or User-Agent strings are stored. The history holds counts per combination of fields; each alert
also keeps a few sample paths, without anything that looks like a secret.
In SOC mode it also holds the inventory and the users. Never secrets: only the name of their variable.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import secrets
import sqlite3
import tempfile
import threading
import time
from collections.abc import Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import numpy as np

from oaw import migrations
from oaw.errors import NotFoundError, OAWError
from oaw.messages import Message, item, msg
from oaw.model import Rule, Traffic

SCHEMA = 15
HOUR = 3_600
DAY = 86_400
WAIT = 30  # seconds to wait for another connection to release the database
PENDING, APPROVED, REJECTED, EXPIRED = "pending", "approved", "rejected", "expired"
LEGITIMATE = "legitimate"  # it was not an attack
HANDLED_ELSEWHERE = "handled_elsewhere"  # it was an attack and it was dealt with outside OAW
STATUSES = (PENDING, APPROVED, REJECTED, EXPIRED, LEGITIMATE, HANDLED_ELSEWHERE)
FOREVER = 2**62
# What happens to an alert after it was told, for the channels that ask for it. Each is written in the transaction of
# the change it tells, and waits in ``outbox`` until every channel that wants it has it.
OUTBOX_TTL = 7 * DAY  # an event nobody could deliver in this long is dropped, with a notice
UNREADABLE = "unreadable"  # window that could not be read in full
SORT_ORDERS = {
    "priority": "priority, window_start DESC, created DESC, id",
    "recent": "window_start DESC, created DESC, id",
    "age": "window_start, created, id",
}

# Everything has IF NOT EXISTS: it works both for a new database and to complete one from any earlier schema
_DDL = """
CREATE TABLE IF NOT EXISTS windows (
  service TEXT NOT NULL, start INTEGER NOT NULL, total INTEGER NOT NULL, decision TEXT NOT NULL,
  grouping TEXT NOT NULL DEFAULT '', e5xx INTEGER NOT NULL DEFAULT 0, mitigated INTEGER NOT NULL DEFAULT 0,
  volume INTEGER NOT NULL DEFAULT 0, minutes INTEGER NOT NULL DEFAULT 0,
  sampled INTEGER NOT NULL DEFAULT 0, clustering REAL NOT NULL DEFAULT 0,
  PRIMARY KEY (service, start)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS traffic (
  service TEXT NOT NULL, start INTEGER NOT NULL, ja4 TEXT NOT NULL, asn INTEGER NOT NULL,
  ua TEXT NOT NULL, method TEXT NOT NULL, path TEXT NOT NULL, n INTEGER NOT NULL,
  e4xx INTEGER NOT NULL, probing INTEGER NOT NULL, static_hits INTEGER NOT NULL,
  PRIMARY KEY (service, start, ja4, asn, ua, method, path)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS traffic_hourly (
  service TEXT NOT NULL, hour INTEGER NOT NULL, ja4 TEXT NOT NULL, asn INTEGER NOT NULL,
  ua TEXT NOT NULL, method TEXT NOT NULL, path TEXT NOT NULL, n INTEGER NOT NULL,
  e4xx INTEGER NOT NULL, probing INTEGER NOT NULL, static_hits INTEGER NOT NULL,
  PRIMARY KEY (service, hour, ja4, asn, ua, method, path)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS actors (
  id TEXT PRIMARY KEY, service TEXT NOT NULL, asn INTEGER NOT NULL, ua TEXT NOT NULL, note TEXT NOT NULL,
  expires INTEGER, person TEXT NOT NULL, created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS proposals (
  id TEXT PRIMARY KEY, service TEXT NOT NULL, window_start INTEGER NOT NULL, created INTEGER NOT NULL,
  last_seen INTEGER NOT NULL, times INTEGER NOT NULL DEFAULT 1, decision TEXT NOT NULL, signature TEXT NOT NULL,
  rule TEXT, data TEXT NOT NULL, status TEXT NOT NULL, expires INTEGER, notified INTEGER NOT NULL DEFAULT 0,
  applied TEXT, tenant TEXT NOT NULL DEFAULT 'local', assignee TEXT, priority INTEGER NOT NULL DEFAULT 2,
  reminded INTEGER, reminders INTEGER NOT NULL DEFAULT 0, campaign TEXT NOT NULL DEFAULT '', approval TEXT,
  brief TEXT, panel TEXT, panel_until INTEGER);
CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT, proposal TEXT NOT NULL, date INTEGER NOT NULL,
  person TEXT NOT NULL, action TEXT NOT NULL, reason TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '',
  prev TEXT NOT NULL DEFAULT '', hash TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS deployments (
  service TEXT NOT NULL, since INTEGER NOT NULL, until INTEGER NOT NULL, person TEXT NOT NULL, reason TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS tenants (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, contact TEXT NOT NULL, active INTEGER NOT NULL,
  use_llm INTEGER NOT NULL, notifications TEXT NOT NULL, created INTEGER NOT NULL, language TEXT NOT NULL DEFAULT 'en');
CREATE TABLE IF NOT EXISTS connections (
  tenant TEXT NOT NULL, id TEXT NOT NULL, type TEXT NOT NULL, data TEXT NOT NULL, secret_env TEXT NOT NULL,
  active INTEGER NOT NULL DEFAULT 1, PRIMARY KEY (tenant, id));
CREATE TABLE IF NOT EXISTS model_connections (
  id TEXT PRIMARY KEY, data TEXT NOT NULL, secret_env TEXT NOT NULL, created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS agents (role TEXT PRIMARY KEY, connection TEXT NOT NULL, model TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS services (
  tenant TEXT NOT NULL, id TEXT NOT NULL, config TEXT NOT NULL, active INTEGER NOT NULL, created INTEGER NOT NULL,
  PRIMARY KEY (tenant, id));
CREATE TABLE IF NOT EXISTS users (
  name TEXT PRIMARY KEY, password_hash TEXT NOT NULL, role TEXT NOT NULL, tenants TEXT NOT NULL, active INTEGER NOT NULL,
  created INTEGER NOT NULL, failures INTEGER NOT NULL DEFAULT 0, locked_until INTEGER NOT NULL DEFAULT 0,
  last_failure INTEGER NOT NULL DEFAULT 0, totp_secret TEXT, totp_pending TEXT, totp_last INTEGER NOT NULL DEFAULT -1,
  profiles TEXT NOT NULL DEFAULT '[]', readonly TEXT NOT NULL DEFAULT '[]');
CREATE TABLE IF NOT EXISTS profiles (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, role TEXT NOT NULL, tenants TEXT NOT NULL, created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS recovery_codes (
  user TEXT NOT NULL, code_hash TEXT NOT NULL, PRIMARY KEY (user, code_hash));
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY, user TEXT NOT NULL, created INTEGER NOT NULL, expires INTEGER NOT NULL,
  last_seen INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS api_tokens (
  id TEXT PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE, user TEXT NOT NULL, name TEXT NOT NULL, scope TEXT NOT NULL,
  created INTEGER NOT NULL, expires INTEGER NOT NULL, last_used INTEGER, last_ip TEXT NOT NULL DEFAULT '',
  revoked INTEGER);
CREATE TABLE IF NOT EXISTS notes (
  id INTEGER PRIMARY KEY AUTOINCREMENT, proposal TEXT NOT NULL, date INTEGER NOT NULL, user TEXT NOT NULL,
  text TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS admin_audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT, date INTEGER NOT NULL, user TEXT NOT NULL, action TEXT NOT NULL,
  object TEXT NOT NULL, detail TEXT NOT NULL, data TEXT NOT NULL DEFAULT '', prev TEXT NOT NULL DEFAULT '',
  hash TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS notices (
  id INTEGER PRIMARY KEY AUTOINCREMENT, date INTEGER NOT NULL, tenant TEXT NOT NULL, message TEXT NOT NULL,
  sent INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS deliveries (
  proposal TEXT NOT NULL, channel TEXT NOT NULL, PRIMARY KEY (proposal, channel));
CREATE TABLE IF NOT EXISTS notification_failures (
  tenant TEXT NOT NULL, channel TEXT NOT NULL, date INTEGER NOT NULL, error TEXT NOT NULL,
  times INTEGER NOT NULL DEFAULT 1, PRIMARY KEY (tenant, channel));
CREATE TABLE IF NOT EXISTS outbox (
  id INTEGER PRIMARY KEY AUTOINCREMENT, uid TEXT NOT NULL, created INTEGER NOT NULL, tenant TEXT NOT NULL,
  proposal TEXT NOT NULL, event TEXT NOT NULL, data TEXT NOT NULL DEFAULT '{}', channel TEXT NOT NULL DEFAULT '',
  attempts INTEGER NOT NULL DEFAULT 0, next_attempt INTEGER NOT NULL DEFAULT 0, last_error TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS window_attempts (
  service TEXT NOT NULL, start INTEGER NOT NULL, n INTEGER NOT NULL, PRIMARY KEY (service, start))
"""
# every inventory change bumps a counter: that way the server knows when to reread it without comparing it all
_TRIGGERS = tuple(
    f"CREATE TRIGGER IF NOT EXISTS inventory_{table}_{operation.lower()} AFTER {operation} ON {table} BEGIN "  # noqa: S608
    "UPDATE settings SET value = value + 1 WHERE key = 'inventory'; END"
    for table in ("tenants", "connections", "services", "model_connections", "agents")  # fixed names
    for operation in ("INSERT", "UPDATE", "DELETE")
)
_INDEXES = """
CREATE INDEX IF NOT EXISTS proposals_status ON proposals (service, status);
CREATE INDEX IF NOT EXISTS proposals_tenant ON proposals (tenant, status);
CREATE INDEX IF NOT EXISTS audit_proposal ON audit (proposal);
CREATE INDEX IF NOT EXISTS notes_proposal ON notes (proposal);
CREATE INDEX IF NOT EXISTS proposals_campaign ON proposals (campaign, window_start);
CREATE INDEX IF NOT EXISTS actors_service ON actors (service);
CREATE INDEX IF NOT EXISTS api_tokens_user ON api_tokens (user);
CREATE INDEX IF NOT EXISTS outbox_channel ON outbox (channel, id);
CREATE INDEX IF NOT EXISTS proposals_unnotified ON proposals (created) WHERE notified=0;
CREATE INDEX IF NOT EXISTS proposals_in_waf ON proposals (tenant, status) WHERE applied IS NOT NULL;
CREATE INDEX IF NOT EXISTS proposals_term ON proposals (expires) WHERE status='approved';
CREATE INDEX IF NOT EXISTS proposals_activity ON proposals (tenant, last_seen);
CREATE INDEX IF NOT EXISTS audit_activity ON audit (proposal, date)
"""
# The last five were added without a new schema number: a database already on this schema gets them the first time
# this process opens it. The partial ones only serve queries that spell their condition out as a literal.
_LATE_INDEXES = ("proposals_unnotified", "proposals_in_waf", "proposals_term", "proposals_activity", "audit_activity")
_indexed: set[str] = set()  # databases this process has already completed
_indexed_guard = threading.Lock()

log = logging.getLogger("oaw")


def _in_clause(column: str, values: Iterable[str]) -> tuple[str, list[str]]:
    """``column IN (?,...)``. An empty list lets nothing through."""
    entries = list(values)
    return f"{column} IN ({','.join('?' * len(entries))})", entries


def _close_permissions(path: Path) -> None:
    """A database that already existed may be readable by others: it holds sessions, the audit log and addresses."""
    for p in (path, path.with_name(path.name + "-wal"), path.with_name(path.name + "-shm")):
        try:
            if p.stat().st_mode & 0o077:
                p.chmod(0o600)
                log.warning("%s could be read by others: its permissions are now 600", p)
        except FileNotFoundError:
            pass
        except OSError as e:
            log.warning("%s can be read by others and could not be closed: %s", p, e)


# what of each audit row is covered by its hash
_CHAINED = {
    "audit": ("proposal", "date", "person", "action", "reason", "detail"),
    "admin_audit": ("date", "user", "action", "object", "detail", "data"),
}
_PURGE_RECORD = "log_trimmed"
MAX_VALUE = 300  # of each value in the detail of an audit entry


def row_hash(table: str, row: Mapping[str, Any], prev: str) -> str:
    text = json.dumps([table, prev, *[row[c] for c in _CHAINED[table]]], ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


def _plain_detail(data: Mapping[str, Any]) -> str:
    """ "key=value, ..." for people. A value that could be taken for more keys is quoted."""
    out = []
    for k, v in data.items():
        text = v if isinstance(v, str) else json.dumps(v, ensure_ascii=False, separators=(",", ":"))
        if any(c in text for c in (",", "=", "\n", "\r", '"')):
            text = json.dumps(text, ensure_ascii=False)
        out.append(f"{k}={text}")
    return ", ".join(out)


def _trim(v: Any) -> Any:
    if isinstance(v, str):
        return v if len(v) <= MAX_VALUE else v[:MAX_VALUE] + "..."
    if isinstance(v, Mapping):
        return {k: _trim(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [_trim(x) for x in v[:50]]
    return v


class Store:
    def __init__(self, path: str | Path, *, shareable: bool = False):
        if str(path) != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
            # created with closed permissions: it holds rules and the names of the approvers. Only when it does
            # not exist: closing any other descriptor of a database this process already has open drops every
            # POSIX lock the process holds on it, and then another process deletes the WAL under this one
            try:
                os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600))
            except FileExistsError:
                pass
            _close_permissions(Path(path))
        # "shareable": several threads use it, but never two at once (guaranteed by whoever lends it)
        self.db = sqlite3.connect(path, timeout=WAIT, isolation_level=None, check_same_thread=not shareable)
        # the id of the API token a request came with, while it is served: every audit entry written meanwhile
        # carries it, whoever writes it, so no handler has to remember
        self.via_token = ""
        try:
            self.db.row_factory = sqlite3.Row
            self._set_wal()
            self.db.execute("PRAGMA synchronous=NORMAL")
            # no transaction unless needed: it is the first thing every connection does
            if self._version() != SCHEMA:
                with self.transaction():
                    self._migrate()
            else:
                self._complete_indexes(str(path))
        except BaseException:
            self.db.close()
            raise

    def _set_wal(self) -> None:
        """Switching a database to WAL needs it whole and SQLite does not apply its wait there: we have to retry.

        Without this, two connections opening a new database at once fail with "database is locked".
        """
        limit = time.monotonic() + WAIT
        while True:
            try:
                self.db.execute("PRAGMA journal_mode=WAL")
                return
            except sqlite3.OperationalError as e:
                if "locked" not in str(e) or time.monotonic() > limit:
                    raise
                time.sleep(0.05)

    def _complete_indexes(self, path: str) -> None:
        """Indexes that arrived after the schema number: looked at once per process and database, created if missing."""
        with _indexed_guard:
            if path in _indexed:
                return
            if path != ":memory:":
                _indexed.add(path)
        q = "SELECT count(*) FROM sqlite_master WHERE type='index' AND name IN (?,?,?,?,?)"
        if self.db.execute(q, _LATE_INDEXES).fetchone()[0] < len(_LATE_INDEXES):
            with self.transaction():
                self._execute(_INDEXES)

    def _version(self) -> int:
        return int(self.db.execute("PRAGMA user_version").fetchone()[0])

    def _migrate(self) -> None:
        version = self._version()
        if version == SCHEMA:
            return
        if version and not migrations.OLDEST <= version < SCHEMA:
            raise OAWError(f"the database is from another version (schema {version}, expected {SCHEMA})")
        self._execute(_DDL)
        if version:
            migrations.upgrade_data(self.db, version)
        self._execute(_INDEXES)
        self.db.execute("INSERT OR IGNORE INTO settings VALUES ('inventory', 0)")
        self.db.execute("INSERT OR IGNORE INTO settings VALUES ('instance', ?)", (secrets.token_hex(4),))
        for trigger in _TRIGGERS:  # they contain «;»: they do not go through «_execute»
            self.db.execute(trigger)
        self.db.execute(f"PRAGMA user_version={SCHEMA}")

    def _execute(self, ddl: str) -> None:
        for order in ddl.split(";"):
            if order.strip():
                self.db.execute(order)

    def copy_to(self, destination: str | Path) -> None:
        """Consistent hot backup. The destination only appears once it is complete."""
        destination = Path(destination)
        origin = self.db.execute("PRAGMA database_list").fetchone()["file"]
        if origin and destination.exists() and destination.samefile(origin):
            raise OAWError("the backup destination is the database itself")
        if not destination.parent.is_dir():  # a typo in the path must not go unnoticed
            raise OAWError(f"cannot back up to {destination}: the folder {destination.parent} does not exist")
        temp = None
        try:
            fd, temp = tempfile.mkstemp(dir=destination.parent, prefix=".backup-")  # born with 600 permissions
            os.close(fd)
            other = sqlite3.connect(temp)
            try:
                self.db.backup(other)
            finally:
                other.close()
            os.replace(temp, destination)
        except (OSError, sqlite3.Error) as e:
            if temp:
                Path(temp).unlink(missing_ok=True)
            raise OAWError(f"cannot back up to {destination}: {e}") from e

    def close(self) -> None:
        self.db.close()

    @contextmanager
    def transaction(self) -> Iterator[None]:
        """Can be nested: the outermost one decides, so a change and its audit entry go together."""
        if self.db.in_transaction:
            yield
            return
        self.db.execute("BEGIN IMMEDIATE")
        try:
            yield
        except BaseException:
            self.db.execute("ROLLBACK")
            raise
        self.db.execute("COMMIT")

    # --- overview ------------------------------------------------------------------

    def overview(self, tenants: Iterable[str] | None) -> dict[str, dict[str, Any]]:
        """Per tenant: pending alerts by priority, the oldest one, rules in a WAF and the last activity."""
        cond, args = ("1=1", []) if tenants is None else _in_clause("tenant", tenants)
        out: dict[str, dict[str, Any]] = {}

        def row(tenant: str) -> dict[str, Any]:
            empty = {
                "pending": {"1": 0, "2": 0, "3": 0},
                "oldest_pending": None,
                "live_rules": 0,
                "last_activity": None,
            }
            return out.setdefault(tenant, empty)

        q = (
            "SELECT tenant, priority, COUNT(*) AS n, MIN(created) AS oldest FROM proposals"  # noqa: S608
            f" WHERE status=? AND {cond} GROUP BY tenant, priority"
        )
        for f in self.db.execute(q, (PENDING, *args)):
            x = row(f["tenant"])
            x["pending"][str(f["priority"])] = f["n"]
            x["oldest_pending"] = min(x["oldest_pending"] or f["oldest"], f["oldest"])
        for p in self.with_applied():
            if (tenants is None or p["tenant"] in args) and not p["applied"].get("pending"):
                row(p["tenant"])["live_rules"] += 1
        # each half reads only its index: "proposals_activity" for the alerts, "audit_activity" for what was done
        q = (
            f"SELECT tenant, MAX(t) AS t FROM (SELECT tenant, last_seen AS t FROM proposals WHERE {cond}"  # noqa: S608
            " UNION ALL SELECT p.tenant, a.date FROM proposals p JOIN audit a ON a.proposal=p.id"
            f" WHERE {cond.replace('tenant', 'p.tenant')}) GROUP BY tenant"
        )
        for f in self.db.execute(q, (*args, *args)):
            row(f["tenant"])["last_activity"] = f["t"]
        return out

    # --- settings ------------------------------------------------------------------

    def setting(self, key: str) -> str:
        row = self.db.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
        return str(row[0]) if row else ""

    def instance(self) -> str:
        """Tells this installation apart from another one writing rules in the same WAF zone."""
        return self.setting("instance")

    # --- history -------------------------------------------------------------------

    def save_window(
        self,
        service: str,
        start: int,
        t: Traffic,
        decision: str,
        grouping: str = "",
        *,
        e5xx: int = 0,
        mitigated: int = 0,
        volume: bool = False,
        minutes: int = 0,
        clustering: float = 0.0,
    ) -> None:
        """Must be called inside a transaction, together with the proposal it produces.

        ``grouping`` identifies how the paths and User-Agents of this window were grouped. ``volume``
        marks it as out of the ordinary, so that it is not used as a reference for later ones. ``minutes`` is its
        length: windows of different lengths are not compared by volume. If the window is a sample scaled back up
        (``t.sample_interval``), how many requests were really observed is kept, and ``clustering`` with it: the
        requests of the client of an average request (0 if the addresses are not known). The baseline needs both
        to say how much its counts are worth.
        """
        sampled = round(t.total / t.sample_interval) if t.sample_interval > 1 else 0
        self.db.execute(
            "INSERT INTO windows (service,start,total,decision,grouping,e5xx,mitigated,volume,minutes,sampled,"
            "clustering) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (service, start, t.total, decision, grouping, e5xx, mitigated, int(volume), minutes, sampled, clustering),
        )
        rows = t.rows()
        self.db.executemany("INSERT INTO traffic VALUES (?,?,?,?,?,?,?,?,?,?,?)", ((service, start, *f) for f in rows))
        hour = start // HOUR * HOUR
        self.db.executemany(
            "INSERT INTO traffic_hourly VALUES (?,?,?,?,?,?,?,?,?,?,?)"
            " ON CONFLICT (service, hour, ja4, asn, ua, method, path) DO UPDATE SET n=n+excluded.n,"
            " e4xx=e4xx+excluded.e4xx, probing=probing+excluded.probing, static_hits=static_hits+excluded.static_hits",
            ((service, hour, *f) for f in rows),
        )

    def _rebuild_hour(self, service: str, start: int) -> None:
        hour = start // HOUR * HOUR
        self.db.execute("DELETE FROM traffic_hourly WHERE service=? AND hour=?", (service, hour))
        self.db.execute(
            "INSERT INTO traffic_hourly SELECT service, ?, ja4, asn, ua, method, path, sum(n), sum(e4xx), sum(probing),"
            " sum(static_hits) FROM traffic WHERE service=? AND start>=? AND start<? GROUP BY ja4,asn,ua,method,path",
            (hour, service, hour, hour + HOUR),
        )

    def replace_window(
        self, service: str, start: int, t: Traffic, grouping: str, *, e5xx: int = 0, mitigated: int = 0
    ) -> None:
        """Saves again an already processed window, without losing what was decided."""
        with self.transaction():
            row = self.db.execute(
                "SELECT decision, volume, minutes, clustering FROM windows WHERE service=? AND start=?",
                (service, start),
            ).fetchone()
            self.db.execute("DELETE FROM windows WHERE service=? AND start=?", (service, start))
            self.db.execute("DELETE FROM traffic WHERE service=? AND start=?", (service, start))
            self._rebuild_hour(service, start)
            decision, volume, minutes, clustering = tuple(row) if row else ("history", 0, 0, 0.0)
            self.save_window(
                service, start, t, decision, grouping, e5xx=e5xx, mitigated=mitigated, volume=bool(volume),
                minutes=minutes, clustering=clustering,
            )  # fmt: skip

    def origin(self, service: str, since: int, until: int) -> tuple[int, int, int]:
        """Requests, 5xx responses and requests stopped by the WAF between two moments."""
        q = (
            "SELECT coalesce(sum(total),0), coalesce(sum(e5xx),0), coalesce(sum(mitigated),0) FROM windows"
            " WHERE service=? AND start>=? AND start<?"
        )
        f = self.db.execute(q, (service, since, until)).fetchone()
        return int(f[0]), int(f[1]), int(f[2])

    def stamp_grouping(self, service: str, grouping: str, minutes: int = 0) -> None:
        """Windows of earlier schemas do not say how they were grouped or how long they are: the current
        settings are assumed."""
        self.db.execute("UPDATE windows SET grouping=? WHERE service=? AND grouping=''", (grouping, service))
        self.db.execute("UPDATE windows SET minutes=? WHERE service=? AND minutes=0", (minutes, service))

    def window_minutes(self, service: str, start: int) -> int:
        row = self.db.execute("SELECT minutes FROM windows WHERE service=? AND start=?", (service, start)).fetchone()
        return int(row[0]) if row else 0

    def groupings(self, service: str, since: int, until: int) -> set[str]:
        q = "SELECT DISTINCT grouping FROM windows WHERE service=? AND start>=? AND start<? AND grouping<>''"
        return {f[0] for f in self.db.execute(q, (service, since, until))}

    def stale_windows(self, service: str, since: int, until: int, grouping: str) -> list[int]:
        """Windows grouped with another configuration, from newest to oldest."""
        q = "SELECT start FROM windows WHERE service=? AND start>=? AND start<? AND grouping NOT IN ('', ?)"
        return [f[0] for f in self.db.execute(q + " ORDER BY start DESC", (service, since, until, grouping))]

    def covered(self, service: str, since: int, until: int, minutes: int) -> set[int]:
        """Starts of the windows of ``minutes`` between two moments that overlap something already stored,
        whatever length it was stored with."""
        step, out = minutes * 60, set[int]()
        q = "SELECT start, minutes FROM windows WHERE service=? AND start>? AND start<?"
        for start, length in self.db.execute(q, (service, since - DAY, until)):
            end = start + (length or minutes) * 60
            out.update(range(start // step * step, end, step))
        return out

    def stored_until(self, service: str, minutes: int) -> int | None:
        """The end of the newest window stored. One from before lengths were recorded counts as ``minutes``."""
        q = "SELECT start, minutes FROM windows WHERE service=? ORDER BY start DESC LIMIT 1"
        row = self.db.execute(q, (service,)).fetchone()
        return None if row is None else int(row[0]) + (int(row[1]) or minutes) * 60

    def read_nothing(self, service: str) -> bool:
        """Whether the newest window had not one record: more often a wrong query than a silent site."""
        q = "SELECT total, decision FROM windows WHERE service=? ORDER BY start DESC LIMIT 1"
        row = self.db.execute(q, (service,)).fetchone()
        return row is not None and row["total"] == 0 and row["decision"] != UNREADABLE

    def analyzed_seconds(self, service: str, since: int, until: int, minutes: int) -> int:
        """Time covered by windows with data: those written off as unreadable are no use as history."""
        q = (
            "SELECT coalesce(sum(CASE WHEN minutes=0 THEN ? ELSE minutes END), 0) FROM windows"
            " WHERE service=? AND start>=? AND start<? AND decision<>?"
        )
        return 60 * int(self.db.execute(q, (minutes, service, since, until, UNREADABLE)).fetchone()[0])

    def processed(self, service: str, since: int, until: int) -> set[int]:
        q = "SELECT start FROM windows WHERE service=? AND start>=? AND start<?"
        return {r[0] for r in self.db.execute(q, (service, since, until))}

    def analyzed(self, service: str, since: int, until: int) -> int:
        """Windows with data: those written off as unreadable are no use as history."""
        q = "SELECT count(*) FROM windows WHERE service=? AND start>=? AND start<? AND decision<>?"
        return int(self.db.execute(q, (service, since, until, UNREADABLE)).fetchone()[0])

    def window_total(self, service: str, start: int) -> int:
        row = self.db.execute("SELECT total FROM windows WHERE service=? AND start=?", (service, start))
        return int((row.fetchone() or [0])[0])

    def fail_window(self, service: str, start: int) -> int:
        """Counts a failed attempt to read a window and returns how many there have been."""
        with self.transaction():
            self.db.execute(
                "INSERT INTO window_attempts VALUES (?,?,1) ON CONFLICT (service, start) DO UPDATE SET n=n+1",
                (service, start),
            )
            q = "SELECT n FROM window_attempts WHERE service=? AND start=?"
            return int(self.db.execute(q, (service, start)).fetchone()[0])

    def last_decisions(self, service: str, how_many: int) -> list[tuple[int, int, str]]:
        """Start, requests and decision of the most recent windows, in order."""
        q = "SELECT start, total, decision FROM windows WHERE service=? ORDER BY start DESC LIMIT ?"
        return [(f[0], f[1], f[2]) for f in reversed(self.db.execute(q, (service, how_many)).fetchall())]

    def first_window(self, service: str) -> int | None:
        row = self.db.execute("SELECT min(start) FROM windows WHERE service=?", (service,)).fetchone()
        return row[0] if row[0] is None else int(row[0])

    def last_window(self, service: str) -> int | None:
        row = self.db.execute("SELECT max(start) FROM windows WHERE service=?", (service,)).fetchone()
        return row[0] if row[0] is None else int(row[0])

    def _set_aside_rules(self, service: str) -> list[tuple[str, int, int]]:
        """Rules whose traffic is not baseline, from which window and until when.

        A pending rule has no end. An approved one stops when its term does; one dealt with outside
        OAW, a day after it was last seen. Without that limit the same traffic, legitimate months
        later, would still look like something never seen.
        """
        q = (
            "SELECT rule, window_start, last_seen, status, expires FROM proposals WHERE service=?"
            " AND rule IS NOT NULL AND status IN (?,?,?,?)"
        )
        out = []
        for f in self.db.execute(q, (service, PENDING, APPROVED, EXPIRED, HANDLED_ELSEWHERE)):
            if f["status"] == PENDING:
                until = FOREVER
            elif f["status"] == HANDLED_ELSEWHERE or f["expires"] is None:
                until = f["last_seen"] + DAY
            else:
                until = f["expires"]
            out.append((f["rule"], f["window_start"], until))
        return out

    def _exclude_rules(self, service: str, extra: Iterable[Rule] = ()) -> str:
        """SQL condition that leaves out the traffic of the rules of ``_set_aside_rules`` (not only the live ones:
        also the pending, expired and handled elsewhere), and of ``extra`` at any moment.

        It is done with a function and not with one expression per rule: with a few hundred rules, SQLite
        rejects the tree. Rules are grouped by the fields they compare by equality.
        """
        live_rules = [
            (Rule.of(json.loads(text)), since, until) for text, since, until in self._set_aside_rules(service)
        ]
        live_rules += [(rule, 0, FOREVER) for rule in extra]
        index_name: dict[tuple[str, ...], dict[tuple[Any, ...], list[tuple[int, int, str | None, str | None]]]] = {}
        for found, since, until in live_rules:
            rule = found.as_dict()
            exact_fields = tuple(c for c in ("ja4", "asn", "method") if c in rule)
            token = f"|{rule['ua']}|" if "ua" in rule else None
            prefix = str(rule["path"]) if "path" in rule else None
            values = tuple(rule[c] for c in exact_fields)
            index_name.setdefault(exact_fields, {}).setdefault(values, []).append((since, until, token, prefix))
        if not index_name:
            return ""

        def excluded(start: int, ja4: str, asn: int, ua: str, method: str, path: str) -> int:
            row = {"ja4": ja4, "asn": asn, "method": method}
            for field_names, rules in index_name.items():
                for since, until, token, prefix in rules.get(tuple(row[c] for c in field_names), ()):
                    hit_match = (token is None or token in ua) and (prefix is None or path.startswith(prefix))
                    if hit_match and since <= start < until:
                        return 1
            return 0

        self.db.create_function("excluded_by_rule", 6, excluded)
        return " AND NOT excluded_by_rule(start, ja4, asn, ua, method, path)"

    def baseline(
        self, service: str, start: int, days: int, min_weekday_days: int = 14, holdout_days: int = 0
    ) -> Traffic:
        """History before the window, without the traffic of proposals nobody has rejected.

        If it were not left out, a long attack would end up being part of what is normal. When a person
        rejects the proposal, that traffic counts as legitimate again. Each row carries what belongs to
        the same hour, to even days and, if there are enough days, to the same weekday. With ``holdout_days``,
        also what belongs to those most recent days, which the engine keeps apart to check the rule it chooses
        (whole hours fall on one side or the other by their start). The table says too how its counts were
        sampled and how clustered in clients its windows were, as far as the windows recorded it.

        Whole hours come already added up from ``traffic_hourly``. The per-window detail is only read for
        hours cut by the ends or by the start of a rule, and for those around this time of day.
        """
        since = start - days * DAY
        where = self._exclude_rules(service)
        q = "SELECT count(DISTINCT start / 86400) FROM windows WHERE service=? AND start>=? AND start<?"
        days_available = int(self.db.execute(q, (service, since, start)).fetchone()[0])

        first = -(-since // HOUR) * HOUR  # first whole hour of the interval
        last = max(first, start // HOUR * HOUR)
        limits = {t for _, since_, until in self._set_aside_rules(service) for t in (since_, until) if t != FOREVER}
        split_hours = {t // HOUR * HOUR for t in limits if t % HOUR}
        split_hours = {h for h in split_hours if first <= h < last}
        chunks = [(since, min(first, start)), (max(last, since), start), *((h, h + HOUR) for h in split_hours)]

        rows: dict[tuple[Any, ...], list[int]] = {}

        def add_up(query: str, args: tuple[Any, ...], columns: tuple[int, ...]) -> None:
            for f in self.db.execute(query, args):
                totals = rows.setdefault(tuple(f[:5]), [0, 0, 0, 0, 0, 0, 0, 0])
                for i, v in zip(columns, f[5:], strict=True):
                    totals[i] += v

        # "where" is a fixed text: values go as parameters or inside the function
        def counts(moment: str) -> str:
            return (
                "sum(n), sum(e4xx), sum(probing), sum(static_hits),"
                f" sum(CASE WHEN ({moment} / 86400) % 2 = 0 THEN n ELSE 0 END),"
                f" sum(CASE WHEN (? / 86400 - {moment} / 86400) % 7 = 0 THEN n ELSE 0 END),"
                f" sum(CASE WHEN {moment} >= ? THEN n ELSE 0 END)"
            )

        recent = start - holdout_days * DAY
        all_of = (0, 1, 2, 3, 5, 6, 7)
        without = f" AND hour NOT IN ({','.join('?' * len(split_hours))})" if split_hours else ""
        exclude_by_hour = where.replace("excluded_by_rule(start", "excluded_by_rule(hour")
        add_up(
            f"SELECT ja4, asn, ua, method, path, {counts('hour')} FROM traffic_hourly"  # noqa: S608
            f" WHERE service=? AND hour>=? AND hour<?{without}{exclude_by_hour} GROUP BY 1,2,3,4,5",
            (start, recent, service, first, last, *split_hours),
            all_of,
        )
        for a, b in chunks:
            if a >= b:
                continue
            add_up(
                f"SELECT ja4, asn, ua, method, path, {counts('start')} FROM traffic"  # noqa: S608
                f" WHERE service=? AND start>=? AND start<?{where} GROUP BY 1,2,3,4,5",
                (start, recent, service, a, b),
                all_of,
            )
        same_hour, args = self._same_hour(service, start, since, start, 0, where)
        add_up(f"SELECT ja4, asn, ua, method, path, sum(n) FROM ({same_hour}) GROUP BY 1,2,3,4,5", args, (4,))  # noqa: S608

        # only counts what has traffic in the interval
        entries = [(k, v) for k, v in rows.items() if v[0]]
        base = Traffic.from_rows([(*k, *v[:5]) for k, v in entries])
        base.n_even = np.array([v[5] for _, v in entries], dtype=np.int64)
        if days_available >= min_weekday_days:
            base.n_weekday = np.array([v[6] for _, v in entries], dtype=np.int64)
        if holdout_days > 0:
            base.n_holdout = np.array([v[7] for _, v in entries], dtype=np.int64)
        q = (
            "SELECT coalesce(sum(CASE WHEN sampled>0 THEN total END), 0), coalesce(sum(sampled), 0),"
            " coalesce(sum(CASE WHEN clustering>0 THEN total END), 0), coalesce(sum(clustering * total), 0)"
            " FROM windows WHERE service=? AND start>=? AND start<?"
        )
        scaled, observed, with_clients, weighted = self.db.execute(q, (service, since, start)).fetchone()
        base.sample_interval = max(1.0, scaled / observed) if observed else 1.0
        base.clustering = weighted / with_clients if with_clients else 0.0
        return base

    @staticmethod
    def _same_hour(
        service: str, start: int, since: int, until: int, first_day: int, where: str
    ) -> tuple[str, tuple[Any, ...]]:
        """Query for the windows falling one hour or less from this one, day by day."""
        parts, args = [], []
        for k in range(first_day, (start - since) // DAY + 1):
            center = start - k * DAY
            a, b = max(since, center - HOUR), min(until, center + HOUR + 1)
            if a < b:
                parts.append(
                    "SELECT start, ja4, asn, ua, method, path, n, e4xx FROM traffic"  # noqa: S608
                    f" WHERE service=? AND start>=? AND start<?{where}"
                )
                args += [service, a, b]
        if not parts:
            parts, args = ["SELECT start, ja4, asn, ua, method, path, n, e4xx FROM traffic WHERE 0"], []
        return " UNION ALL ".join(parts), tuple(args)

    def previous_volume(
        self,
        service: str,
        start: int,
        days: int,
        paths: Iterable[str],
        *,
        minutes: int = 0,
        leave_out: Iterable[Rule] = (),
    ) -> tuple[list[int], dict[str, list[int]], dict[str, list[int]]]:
        """Requests in the windows at the same time on previous days: in total, and per path the requests
        and 4xx errors. It leaves out those already out of the ordinary, the unreadable ones and those
        with no records at all: a SIEM outage would make the usual traffic look like a spike.

        Only windows of ``minutes`` count. ``leave_out`` is traffic the window being judged does not count
        either. A path covers what starts with it, as in the window and in the rules.
        """
        since = start - days * DAY
        windows: dict[int, int] = {}
        for k in range(1, days + 1):
            center = start - k * DAY
            q = (
                "SELECT start, total FROM windows WHERE service=? AND start>=? AND start<=?"
                " AND volume=0 AND total>0 AND decision<>? AND (?=0 OR minutes IN (0,?))"
            )
            args_w = (service, max(since, center - HOUR), center + HOUR, UNREADABLE, minutes, minutes)
            windows |= {f[0]: f[1] for f in self.db.execute(q, args_w)}
        left_out = list(leave_out)
        if left_out:  # what was stored counts it: take it out of each total
            where = self._matching(left_out)
            inner, args = self._same_hour(service, start, since, start, 1, "")
            q = f"SELECT start, sum(n) FROM ({inner}) WHERE {where} GROUP BY 1"  # noqa: S608
            for t, n in self.db.execute(q, args):
                if t in windows:
                    windows[t] -= n
        paths = list(paths)
        requests = {r: dict.fromkeys(windows, 0) for r in paths}
        failures = {r: dict.fromkeys(windows, 0) for r in paths}
        if paths:
            where = self._matching(left_out)
            inner, args = self._same_hour(service, start, since, start, 1, "")
            for path in paths:
                q = (
                    f"SELECT start, sum(n), sum(e4xx) FROM ({inner}) WHERE substr(path, 1, ?)=?"  # noqa: S608
                    f"{f' AND NOT ({where})' if where else ''} GROUP BY 1"
                )
                for t, n, e in self.db.execute(q, (*args, len(path), path)):
                    if t in windows:
                        requests[path][t], failures[path][t] = n, e
        return (
            list(windows.values()),
            {r: list(v.values()) for r, v in requests.items()},
            {r: list(v.values()) for r, v in failures.items()},
        )

    def _matching(self, rules: list[Rule]) -> str:
        """SQL condition matching the traffic of these rules; empty if there are none."""
        if not rules:
            return ""
        parsed = [r.as_dict() for r in rules]

        def matched(ja4: str, asn: int, ua: str, method: str, path: str) -> int:
            row = {"ja4": ja4, "asn": asn, "method": method}
            return int(
                any(
                    all(
                        f"|{v}|" in ua if k == "ua" else path.startswith(str(v)) if k == "path" else row[k] == v
                        for k, v in r.items()
                    )
                    for r in parsed
                )
            )

        self.db.create_function("matched_by_rule", 5, matched)
        return "matched_by_rule(ja4, asn, ua, method, path)"

    def first_seen(self, service: str, conditions: Mapping[str, str | int]) -> int | None:
        """The first hour of history in which something matching those conditions was seen."""
        q, args = "SELECT min(hour) FROM traffic_hourly WHERE service=?", list[Any]([service])
        for field_name, value in conditions.items():
            if field_name not in ("ja4", "asn", "ua", "method", "path"):
                raise ValueError(field_name)
            if field_name == "ua":
                q += " AND instr(ua, ?) > 0"
                args.append(f"|{value}|")
            elif field_name == "path":
                q += " AND substr(path, 1, ?) = ?"
                args += [len(str(value)), value]
            else:
                q += f" AND {field_name}=?"
                args.append(value)
        row = self.db.execute(q, args).fetchone()
        return None if row[0] is None else int(row[0])

    def purge(self, before_ts: int) -> None:
        """What is left over even if the service is no longer configured."""
        self.db.execute("DELETE FROM traffic WHERE start<?", (before_ts,))
        self.db.execute("DELETE FROM windows WHERE start<?", (before_ts,))
        self.db.execute("DELETE FROM traffic_hourly WHERE hour<=?", (before_ts - HOUR,))
        self.db.execute("DELETE FROM window_attempts WHERE start<?", (before_ts,))
        self.db.execute("DELETE FROM deployments WHERE until<?", (before_ts,))
        self.db.execute("DELETE FROM actors WHERE expires IS NOT NULL AND expires<?", (before_ts,))

    def purge_service(self, service: str, before_ts: int) -> None:
        """Each service keeps its own history: one does not decide how much another keeps."""
        for table in ("traffic", "windows", "window_attempts"):
            self.db.execute(f"DELETE FROM {table} WHERE service=? AND start<?", (service, before_ts))  # noqa: S608
        self.db.execute("DELETE FROM traffic_hourly WHERE service=? AND hour<=?", (service, before_ts - HOUR))

    def purge_old(self, before_ts: int, now: int) -> None:
        """Retention of what grows without bound: audit log, long-closed alerts and whatever hangs from them.

        An alert is kept whole while something of it (detection, decision or note) is recent, or while
        its rule is still in the WAF. The database cannot lose track of a rule that is in place.
        """
        with self.transaction():
            self.db.execute(
                "DELETE FROM proposals WHERE created<? AND last_seen<? AND applied IS NULL"
                " AND id NOT IN (SELECT proposal FROM audit WHERE date>=?)"
                " AND id NOT IN (SELECT proposal FROM notes WHERE date>=?)",
                (before_ts, before_ts, before_ts, before_ts),
            )
            self.remove_audit("audit", "proposal NOT IN (SELECT id FROM proposals)", (), "retention")
            for order in (
                "DELETE FROM notes WHERE proposal NOT IN (SELECT id FROM proposals)",
                "DELETE FROM deliveries WHERE proposal NOT IN (SELECT id FROM proposals)"
                " AND proposal NOT LIKE 'notice:%'",
                "DELETE FROM outbox WHERE proposal NOT IN (SELECT id FROM proposals)",
            ):
                self.db.execute(order)
            self.remove_audit("admin_audit", "date<? AND action<>?", (before_ts, _PURGE_RECORD), "retention")
            old = "SELECT 'notice:' || id FROM notices WHERE date<?"
            self.db.execute(f"DELETE FROM deliveries WHERE proposal IN ({old})", (before_ts,))  # noqa: S608
            self.db.execute("DELETE FROM notices WHERE date<?", (before_ts,))
            self.db.execute("DELETE FROM notification_failures WHERE date<?", (before_ts,))
            self.db.execute("DELETE FROM sessions WHERE expires<=?", (now,))

    # --- proposals -----------------------------------------------------------------

    def create_proposal(
        self,
        service: str,
        window: int,
        decision: str,
        signature: str,
        rule: Rule | None,
        data: dict[str, Any],
        *,
        tenant: str = "local",
        priority: int = 2,
        campaign: str = "",
        brief: Mapping[str, Any] | None = None,
        panel: Mapping[str, Any] | None = None,
    ) -> str:
        """With a ``panel`` still running, the alert is not notified until it ends or its time is over."""
        pid, now = secrets.token_hex(4), int(time.time())
        self.db.execute(
            "INSERT INTO proposals (id,service,window_start,created,last_seen,decision,signature,rule,data,status,tenant,"
            "priority,reminded,campaign,brief,panel,panel_until) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (pid, service, window, now, window, decision, signature, json.dumps(rule.as_dict()) if rule else None,
             json.dumps(data, ensure_ascii=False), PENDING, tenant, priority, window, campaign,
             json.dumps(brief, ensure_ascii=False) if brief else None,
             json.dumps(panel, ensure_ascii=False) if panel else None, (panel or {}).get("deadline")),
        )  # fmt: skip
        return pid

    def add_intel(self, pid: str, found: list[dict[str, Any]]) -> None:
        """Totals of the threat intelligence services, on an alert that already exists."""
        self._add_data(pid, {"intel": found})

    def add_feeds(self, pid: str, found: dict[str, Any]) -> None:
        """Totals against the downloaded lists and the class they give the alert."""
        self._add_data(pid, {"feeds": found})

    def _add_data(self, pid: str, more: dict[str, Any]) -> None:
        with self.transaction():
            row = self.db.execute("SELECT data FROM proposals WHERE id=?", (pid,)).fetchone()
            if row:
                data = json.loads(row["data"]) | more
                self.db.execute("UPDATE proposals SET data=? WHERE id=?", (json.dumps(data, ensure_ascii=False), pid))

    def save_review(
        self, pid: str, brief: Mapping[str, Any], panel: Mapping[str, Any], priority: int, reason: str = ""
    ) -> None:
        """What the panel said, once it ends. What people have decided meanwhile stays as it is."""
        with self.transaction():
            self.db.execute(
                "UPDATE proposals SET brief=?, panel=?, panel_until=NULL,"
                " priority=CASE WHEN status=? THEN ? ELSE priority END WHERE id=?",
                (json.dumps(brief, ensure_ascii=False), json.dumps(panel, ensure_ascii=False), PENDING, priority, pid),
            )
            if reason:
                self.note_event(pid, "oaw", "reviewed", reason)
            # the alert waits for its panel, but only so long: if it went out without it, this is news
            q = (
                "SELECT status FROM proposals p WHERE id=? AND status IN (?,?)"
                " AND (notified=1 OR EXISTS (SELECT 1 FROM deliveries d WHERE d.proposal=p.id))"
            )
            told = self.db.execute(q, (pid, PENDING, APPROVED)).fetchone()
            if told and panel.get("state") == "done":
                self.add_event(pid, "alert.reviewed", {"status": told["status"]})

    def reviews(self, tenants: Iterable[str] | None = None, since: int = 0) -> list[tuple[dict[str, Any], str]]:
        """The panel of each alert and the last decision a person took on it, or "" if none."""
        where, args = self._where(None, None, tenants)
        finals = (APPROVED, REJECTED, LEGITIMATE, HANDLED_ELSEWHERE)
        q = (
            "SELECT p.panel, coalesce((SELECT action FROM audit a WHERE a.proposal=p.id AND action IN (?,?,?,?)"  # noqa: S608
            f" ORDER BY a.id DESC LIMIT 1), '') FROM (SELECT * FROM proposals{where} AND created>=?"
            " AND panel IS NOT NULL) p"
        )
        return [(json.loads(f[0]), f[1]) for f in self.db.execute(q, (*finals, *args, since))]

    @staticmethod
    def _where(
        service: str | None, status: str | None, tenants: Iterable[str] | None, priority: int | None = None
    ) -> tuple[str, list[Any]]:
        q, args = " WHERE 1=1", []
        for column, value in (("service", service), ("status", status), ("priority", priority)):
            if value:
                q += f" AND {column}=?"
                args.append(value)
        if tenants is not None:
            cond, values = _in_clause("tenant", tenants)
            q, args = f"{q} AND {cond}", [*args, *values]
        return q, args

    def proposals(
        self, service: str | None = None, status: str | None = None, *, tenants: Iterable[str] | None = None
    ) -> list[dict[str, Any]]:
        """``tenants=None`` does not filter by tenant; an empty list returns nothing."""
        where, args = self._where(service, status, tenants)
        q = f"SELECT * FROM proposals{where} ORDER BY created DESC, id"  # noqa: S608
        return [self._proposal(f) for f in self.db.execute(q, args)]

    def proposal_queue(
        self,
        status: str | None,
        priority: int | None,
        tenants: Iterable[str] | None,
        limit: int,
        offset: int = 0,
        *,
        assignee: str | None = None,
        order: str = "priority",
        manual_overdue: bool = False,
    ) -> tuple[int, list[dict[str, Any]]]:
        """One page of the queue and how many there are in total. ``assignee`` is "" for nobody's."""
        where, args = self._where(None, status, tenants, priority)
        if assignee == "":
            where += " AND assignee IS NULL"
        elif assignee is not None:
            where, args = where + " AND assignee=?", [*args, assignee]
        if manual_overdue:  # put by hand, past their term and nobody has said they are gone
            where += " AND applied IS NOT NULL AND instr(applied, '\"manual\": true') > 0 AND status='expired'"
        total = int(self.db.execute(f"SELECT count(*) FROM proposals{where}", args).fetchone()[0])  # noqa: S608
        q = f"SELECT * FROM proposals{where} ORDER BY {SORT_ORDERS[order]} LIMIT ? OFFSET ?"  # noqa: S608
        return total, [self._proposal(f) for f in self.db.execute(q, (*args, limit, offset))]

    def count_pending(self, tenants: Iterable[str] | None = None) -> int:
        where, args = self._where(None, PENDING, tenants)
        return int(self.db.execute(f"SELECT count(*) FROM proposals{where}", args).fetchone()[0])  # noqa: S608

    def same_campaign(
        self, proposal: Mapping[str, Any], tenants: Iterable[str] | None = None, margin: int = HOUR
    ) -> int:
        """On how many other services there is an alert with the same fingerprint and network around the same time."""
        if not proposal["campaign"]:
            return 0
        q = "SELECT count(DISTINCT service) FROM proposals WHERE campaign=? AND window_start BETWEEN ? AND ? AND service<>?"
        args = [
            proposal["campaign"],
            proposal["window_start"] - margin,
            proposal["window_start"] + margin,
            proposal["service"],
        ]
        if tenants is not None:
            cond, values = _in_clause("tenant", tenants)
            q, args = f"{q} AND {cond}", [*args, *values]
        return int(self.db.execute(q, args).fetchone()[0])

    def similar_decided(self, proposal: Mapping[str, Any], limit: int = 5, scan: int = 300) -> list[dict[str, Any]]:
        """Earlier alerts of the same tenant that look like this one and are no longer waiting, each with how it
        ended. Only the tenant of the alert is read: what was decided for one client is never
        shown on the alert of another. Of the last ``scan`` that are closed, the closest kind first.

        ``same_pattern``: the same service and signature, the attack as the engine tells two windows apart.
        ``same_campaign``: the same fingerprint and network, on any service of the tenant. ``same_rule``: the
        same proposed rule, or the same client fingerprint in it.
        """
        q = (
            "SELECT * FROM proposals WHERE tenant=? AND id<>? AND status<>? AND created<=?"
            " ORDER BY created DESC, id LIMIT ?"
        )
        mine = proposal.get("proposed_rule") or proposal["rule"]
        ja4 = mine.as_dict().get("ja4") if mine else None
        out: list[dict[str, Any]] = []
        for row in self.db.execute(q, (proposal["tenant"], proposal["id"], PENDING, proposal["created"], scan)):
            theirs = json.loads(row["rule"]) if row["rule"] else None
            if row["service"] == proposal["service"] and row["signature"] == proposal["signature"]:
                how = "same_pattern"
            elif proposal["campaign"] and row["campaign"] == proposal["campaign"]:
                how = "same_campaign"
            elif mine and theirs and (theirs == mine.as_dict() or (ja4 and theirs.get("ja4") == ja4)):
                how = "same_rule"
            else:
                continue
            out.append({**self._proposal(row), "similarity": how})
        # the closest kind first and, within each, the most recent: what is read first is what tells most
        order = ("same_pattern", "same_campaign", "same_rule")
        return sorted(out, key=lambda x: order.index(x["similarity"]))[:limit]

    def proposal(self, pid: str, tenants: Iterable[str] | None = None) -> dict[str, Any]:
        """One from a tenant that is not allowed gives the same error as one that does not exist."""
        q, args = "SELECT * FROM proposals WHERE id=?", [pid]
        if tenants is not None:
            cond, values = _in_clause("tenant", tenants)
            q, args = f"{q} AND {cond}", [pid, *values]
        row = self.db.execute(q, args).fetchone()
        if row is None:
            raise NotFoundError(msg("proposal_missing", id=pid))
        return self._proposal(row)

    @staticmethod
    def _proposal(row: sqlite3.Row) -> dict[str, Any]:
        p = dict(row)
        p["rule"] = Rule.of(json.loads(p["rule"])) if p["rule"] else None
        p["data"] = json.loads(p["data"])
        chosen = (p["data"].get("choice") or {}).get("rule")
        if chosen and p["rule"]:  # approved as another of the rules measured: that one is the rule from here on
            p["proposed_rule"], p["rule"] = p["rule"], Rule.of(chosen)
        for key in ("applied", "brief", "panel"):
            p[key] = json.loads(p[key]) if p[key] else None
        return p

    def active_rules(self, service: str, moment: int) -> list[dict[str, Any]]:
        """Pending rules, or approved and still in force at ``moment``. Not expired ones: if the attack
        comes back, people must be told again."""
        q = (
            "SELECT * FROM proposals WHERE service=? AND rule IS NOT NULL"
            " AND (status=? OR (status=? AND expires>?)) ORDER BY created, id"
        )
        return [self._proposal(f) for f in self.db.execute(q, (service, PENDING, APPROVED, moment))]

    def duplicate(self, service: str, signature: str, since: int, moment: int) -> str | None:
        """A matching recent alert. A rule that has already expired silences nothing."""
        q = (
            "SELECT id FROM proposals WHERE service=? AND signature=? AND last_seen>=? AND status<>?"
            " AND (status<>? OR expires>?) ORDER BY last_seen DESC LIMIT 1"
        )
        row = self.db.execute(q, (service, signature, since, EXPIRED, APPROVED, moment)).fetchone()
        return row[0] if row else None

    def remind(self, pid: str, window: int, every: int) -> bool:
        """If a pending alert keeps happening and nobody has looked at it for ``every`` seconds, notify again."""
        with self.transaction():
            q = (
                "UPDATE proposals SET reminded=?, reminders=reminders+1, notified=0"
                " WHERE id=? AND status=? AND ? - coalesce(reminded, window_start) >= ?"
            )
            if not self.db.execute(q, (window, pid, PENDING, window, every)).rowcount:
                return False
            self.db.execute("DELETE FROM deliveries WHERE proposal=?", (pid,))
            self.note_event(pid, "oaw", "reminder", msg("history_still_pending"))
        return True

    def pending_without_rule(self, service: str, since: int) -> str | None:
        q = (
            "SELECT id FROM proposals WHERE service=? AND decision='alert_without_rule' AND status=?"
            " AND window_start>=? ORDER BY created DESC LIMIT 1"
        )
        row = self.db.execute(q, (service, PENDING, since)).fetchone()
        return row[0] if row else None

    def raise_priority(self, pid: str, priority: int) -> bool:
        q = "UPDATE proposals SET priority=? WHERE id=? AND priority>?"
        return bool(self.db.execute(q, (priority, pid, priority)).rowcount)

    def remind_withdrawals(self, now: int) -> list[str]:
        """Rules put by hand that are past their term and still marked as in place: told again once a day."""
        out = []
        with self.transaction():
            q = "SELECT * FROM proposals WHERE applied IS NOT NULL AND status=?"
            for f in self.db.execute(q, (EXPIRED,)).fetchall():
                where = json.loads(f["applied"])
                last = where.get("reminded") or f["expires"] or now
                if not where.get("manual") or now - last < DAY:
                    continue
                self.set_applied(f["id"], {**where, "reminded": now})
                self.db.execute("UPDATE proposals SET notified=0, reminders=reminders+1 WHERE id=?", (f["id"],))
                self.db.execute("DELETE FROM deliveries WHERE proposal=?", (f["id"],))
                self.note_event(f["id"], "oaw", "reminder", msg("history_withdraw_reminder"))
                out.append(f["id"])
        return out

    def seen_again(self, pid: str, window: int) -> None:
        self.db.execute("UPDATE proposals SET times=times+1, last_seen=max(last_seen,?) WHERE id=?", (window, pid))

    def review(
        self,
        pid: str,
        status: str,
        person: str,
        reason: str,
        expires: int | None = None,
        *,
        approval: Mapping[str, Any] | None = None,
        detail: Mapping[str, Any] | None = None,
    ) -> None:
        if not person.strip():
            raise OAWError("the person reviewing the proposal must be given")
        with self.transaction():
            p = self.proposal(pid)
            if status == APPROVED and not p["rule"]:
                raise OAWError(msg("no_rule_to_approve"))
            close = status in (REJECTED, LEGITIMATE, HANDLED_ELSEWHERE)
            if p["status"] != PENDING and not (close and p["status"] in (APPROVED, EXPIRED)):
                raise OAWError(f"proposal {pid} is already {p['status']}", public=msg("already_decided"))
            self.db.execute("UPDATE proposals SET status=?, expires=? WHERE id=?", (status, expires, pid))
            if status == APPROVED:  # what was seen when it was approved: only that may be created
                text = json.dumps(dict(approval), ensure_ascii=False) if approval else None
                self.db.execute("UPDATE proposals SET approval=? WHERE id=?", (text, pid))
                detail = {**(detail or {}), **({"approved": dict(approval)} if approval else {})}
            if status in (REJECTED, LEGITIMATE):  # it was normal traffic: it counts as reference again
                self.db.execute(
                    "UPDATE windows SET volume=0 WHERE service=? AND start>=? AND start<=?",
                    (p["service"], p["window_start"], p["last_seen"]),
                )
            self.note_event(
                pid, person.strip(), status, reason if isinstance(reason, Message) else reason.strip(), detail
            )
            if status == APPROVED:
                self.add_event(pid, "alert.approved", {"status": status, "expires": expires})
            elif close:
                known = isinstance(reason, Message) and reason.code == "history_known_actor"
                self.add_event(pid, "alert.closed", {"status": status, "how": "known_actor" if known else status})

    def note_event(
        self, pid: str, person: str, action: str, reason: str, detail: Mapping[str, Any] | None = None
    ) -> None:
        data = dict(detail or {})
        if isinstance(reason, Message):  # the code survives the round trip: the interface translates it
            data |= {"code": reason.code, "params": reason.params}
        if self.via_token:
            data["token"] = self.via_token
        self._append("audit", {
            "proposal": pid, "date": int(time.time()), "person": person, "action": action, "reason": str(reason),
            "detail": json.dumps(data, ensure_ascii=False) if data else "",
        })  # fmt: skip

    def _append(self, table: str, row: Mapping[str, Any]) -> None:
        """Each entry carries the hash of the one before: editing or removing one by hand shows."""
        with self.transaction():
            last = self.db.execute(f"SELECT hash FROM {table} ORDER BY id DESC LIMIT 1").fetchone()  # noqa: S608
            prev = last[0] if last else self.setting(f"chain_end:{table}")
            columns = [*_CHAINED[table], "prev", "hash"]
            values = [row[c] for c in _CHAINED[table]]
            self.db.execute(
                f"INSERT INTO {table} ({','.join(columns)}) VALUES ({','.join('?' * len(columns))})",  # noqa: S608
                (*values, prev, row_hash(table, row, prev)),
            )

    def remove_audit(self, table: str, where: str, args: Sequence[Any], why: str) -> int:
        """Deletes audit entries leaving a record of their hashes, so that what remains can still be checked."""
        with self.transaction():
            q = f"SELECT id, prev, hash FROM {table} WHERE {where}"  # noqa: S608
            gone = [(f["id"], f["prev"], f["hash"]) for f in self.db.execute(q, tuple(args))]
            if not gone:
                return 0
            newest = self.db.execute(f"SELECT id, hash FROM {table} ORDER BY id DESC LIMIT 1").fetchone()  # noqa: S608
            self.db.execute(f"DELETE FROM {table} WHERE {where}", tuple(args))  # noqa: S608
            if newest and newest["id"] == gone[-1][0]:
                self.set_setting(f"chain_end:{table}", newest["hash"])
            removed = {h: prev for _, prev, h in gone if h}
            self.audit_admin("oaw", _PURGE_RECORD, f"log:{table}", {"why": why, "entries": len(gone)}, removed)
        return len(gone)

    def verify_audit(self) -> list[str]:
        """What does not add up in the hash chains; empty if nothing. It detects edits and deletions made
        directly on the database, not by someone who also recomputes every later hash: for that, forward the
        log to a SIEM, which keeps the hashes outside."""
        removed: dict[str, dict[str, str]] = {t: {} for t in _CHAINED}
        for f in self.db.execute("SELECT object, data FROM admin_audit WHERE action=?", (_PURGE_RECORD,)):
            table = f["object"].partition(":")[2]
            removed[table] |= json.loads(f["data"]).get("removed", {})
        out = []
        for table in _CHAINED:
            last = None
            for f in self.db.execute(f"SELECT * FROM {table} ORDER BY id"):  # noqa: S608
                if not f["hash"]:
                    if last is not None:
                        out.append(f"{table} {f['id']}: entry without a hash")
                    continue  # written before there was a chain
                if row_hash(table, f, f["prev"]) != f["hash"]:
                    out.append(f"{table} {f['id']}: the entry has been changed")
                prev, seen = f["prev"], 0
                while last is not None and prev != last and prev in removed[table] and seen <= len(removed[table]):
                    prev, seen = removed[table][prev], seen + 1
                if last is not None and prev != last:
                    out.append(f"{table} {f['id']}: entries before this one are missing")
                last = f["hash"]
        return out

    def audit(self, pid: str) -> list[dict[str, Any]]:
        return [dict(f) for f in self.db.execute("SELECT * FROM audit WHERE proposal=? ORDER BY id", (pid,))]

    def decision_history(
        self, tenants: Iterable[str] | None = None, since: int = 0, limit: int = -1, offset: int = 0
    ) -> list[dict[str, Any]]:
        """The audit log of all proposals, with their tenant and service, in order. With ``limit``, the
        requested page counting from the most recent."""
        q = "SELECT a.*, p.tenant, p.service FROM audit a JOIN proposals p ON p.id=a.proposal WHERE a.date>=?"
        args: list[Any] = [since]
        if tenants is not None:
            cond, values = _in_clause("p.tenant", tenants)
            q, args = f"{q} AND {cond}", [since, *values]
        rows = self.db.execute(q + " ORDER BY a.id DESC LIMIT ? OFFSET ?", (*args, limit, offset))
        return [dict(f) for f in rows][::-1]

    def count_history(self, tenants: Iterable[str] | None = None, since: int = 0) -> int:
        q = "SELECT count(*) FROM audit a JOIN proposals p ON p.id=a.proposal WHERE a.date>=?"
        args: list[Any] = [since]
        if tenants is not None:
            cond, values = _in_clause("p.tenant", tenants)
            q, args = f"{q} AND {cond}", [since, *values]
        return int(self.db.execute(q, args).fetchone()[0])

    def assign(self, pid: str, user: str | None, person: str) -> None:
        with self.transaction():
            self.proposal(pid)
            self.db.execute("UPDATE proposals SET assignee=? WHERE id=?", (user, pid))
            self.note_event(pid, person, "assigned" if user else "unassigned", user or "")

    def add_note(self, pid: str, user: str, text: str) -> None:
        with self.transaction():
            self.proposal(pid)
            self.db.execute(
                "INSERT INTO notes (proposal,date,user,text) VALUES (?,?,?,?)",
                (pid, int(time.time()), user, text),
            )
            if self.via_token:  # a note is its own record, but which token wrote it is only said in the audit log
                self.note_event(pid, user, "noted", "")

    def notes(self, pid: str) -> list[dict[str, Any]]:
        return [dict(f) for f in self.db.execute("SELECT * FROM notes WHERE proposal=? ORDER BY id", (pid,))]

    def expire_approved(self, now: int) -> list[str]:
        """Moves approved rules that are past their term to expired and returns their ids."""
        with self.transaction():
            # the status as a literal: that is what lets the index of approved rules be used
            q = f"SELECT id FROM proposals WHERE status='{APPROVED}' AND expires<=?"  # noqa: S608
            ids = [f[0] for f in self.db.execute(q, (now,)).fetchall()]
            for pid in ids:
                self.db.execute("UPDATE proposals SET status=?, notified=0 WHERE id=?", (EXPIRED, pid))
                self.db.execute("DELETE FROM deliveries WHERE proposal=?", (pid,))  # expiry is another notification
                self.note_event(pid, "oaw", EXPIRED, msg("history_term_over"))
        return ids

    def expire_now(self, pid: str) -> None:
        """An approved rule that has already been removed: it stays expired and nobody is told to remove it."""
        self.db.execute(
            "UPDATE proposals SET status=?, expires=?, notified=1 WHERE id=? AND status=?",
            (EXPIRED, int(time.time()), pid, APPROVED),
        )

    def set_choice(self, pid: str, choice: Mapping[str, Any] | None) -> None:
        """What the person who approves chose: another of the measured rules, an action, a confirmation. The rule
        the engine proposed stays in its column, since it is what tells the traffic of the attack from the
        baseline; the figures shown become those of the rule chosen and the ones before are kept to go back."""
        with self.transaction():
            row = self.db.execute("SELECT data FROM proposals WHERE id=?", (pid,)).fetchone()
            if row is None:
                raise NotFoundError(msg("proposal_missing", id=pid))
            data = json.loads(row["data"])
            figures = {
                "coverage": "coverage_pct",
                "collateral_upper": "collateral_pct_max",
                "collateral": "past_traffic_matched_pct",
            }
            before = (data.pop("choice", None) or {}).get("proposed")
            if before:
                data |= before
            if choice:
                new = dict(choice)
                if new.get("rule"):
                    new["proposed"] = {k: data[k] for k in figures if k in data}
                    data |= {k: new[v] / 100 for k, v in figures.items() if v in new}
                data["choice"] = new
            self.db.execute("UPDATE proposals SET data=? WHERE id=?", (json.dumps(data, ensure_ascii=False), pid))

    def invalidate(self, pid: str, person: str, reason: str) -> bool:
        """An approval that no longer describes what would be created: it has to be given again, and chosen again."""
        with self.transaction():
            q = "UPDATE proposals SET status=?, expires=NULL, approval=NULL WHERE id=? AND status=? AND applied IS NULL"
            if not self.db.execute(q, (PENDING, pid, APPROVED)).rowcount:
                return False
            self.set_choice(pid, None)
            self.note_event(pid, person, "approval_invalidated", reason)
        return True

    def approved_not_applied(self, service: str) -> list[str]:
        q = "SELECT id FROM proposals WHERE service=? AND status=? AND applied IS NULL"
        return [f[0] for f in self.db.execute(q, (service, APPROVED))]

    def expire_pending(self, before_ts: int) -> list[str]:
        """Rules nobody decided on while the attack was last seen long ago: their collateral was computed
        against a history that is no longer the current one."""
        with self.transaction():
            q = "SELECT id FROM proposals WHERE status=? AND rule IS NOT NULL AND created<? AND last_seen<?"
            ids = [f[0] for f in self.db.execute(q, (PENDING, before_ts, before_ts)).fetchall()]
            for pid in ids:
                self.db.execute("UPDATE proposals SET status=? WHERE id=?", (EXPIRED, pid))
                self.note_event(pid, "oaw", EXPIRED, msg("history_pending_too_old"))
        return ids

    # --- notices to whoever runs the server ----------------------------------------

    def add_notice(self, tenant: str, message: Mapping[str, Any]) -> None:
        self.db.execute(
            "INSERT INTO notices (date,tenant,message) VALUES (?,?,?)",
            (int(time.time()), tenant, json.dumps(dict(message), ensure_ascii=False)),
        )

    def unsent_notices(self) -> list[dict[str, Any]]:
        rows = self.db.execute("SELECT * FROM notices WHERE sent=0 ORDER BY id LIMIT 100")
        return [{**dict(f), "message": json.loads(f["message"])} for f in rows]

    def mark_notice_sent(self, ident: int) -> None:
        self.db.execute("UPDATE notices SET sent=1 WHERE id=?", (ident,))

    def set_applied(self, pid: str, where: Mapping[str, Any] | None) -> None:
        """Where the rule is, or may be, in the WAF. Writes nothing to the history."""
        text = json.dumps(dict(where), ensure_ascii=False) if where else None
        self.db.execute("UPDATE proposals SET applied=? WHERE id=?", (text, pid))

    def mark_applied(
        self,
        pid: str,
        where: Mapping[str, Any] | None,
        person: str = "oaw",
        reason: str = msg("history_in_waf"),
        *,
        detail: Mapping[str, Any] | None = None,
    ) -> None:
        """Remembers where in the WAF the rule is, or that it is gone, and who did it."""
        with self.transaction():
            before = self.db.execute("SELECT status, expires, applied FROM proposals WHERE id=?", (pid,)).fetchone()
            self.set_applied(pid, where)
            self.note_event(pid, person, "applied" if where else "withdrawn", reason, detail)
            if before:  # who put it, OAW or a person by hand, is who takes it away: said of the rule, not of a name
                manual = (where or json.loads(before["applied"] or "{}")).get("manual")
                state = {"status": before["status"], "expires": before["expires"], "by": "person" if manual else "oaw"}
                self.add_event(pid, "rule.applied" if where else "rule.withdrawn", state)

    # --- events for the channels that ask for them ---------------------------------

    def add_event(self, pid: str, event: str, data: Mapping[str, Any]) -> None:
        """Written with the change it tells, in its transaction: both happen or neither does. It has no channel yet:
        whoever sends decides which ones want it (``route_event``)."""
        f = self.db.execute("SELECT tenant FROM proposals WHERE id=?", (pid,)).fetchone()
        if f is None:
            return
        self.db.execute(
            "INSERT INTO outbox (uid,created,tenant,proposal,event,data) VALUES (?,?,?,?,?,?)",
            (
                secrets.token_hex(8),
                int(time.time()),
                f["tenant"],
                pid,
                event,
                json.dumps(dict(data), ensure_ascii=False),
            ),
        )

    def unrouted_events(self) -> list[dict[str, Any]]:
        return [dict(f) for f in self.db.execute("SELECT * FROM outbox WHERE channel='' ORDER BY id LIMIT 500")]

    def route_event(self, ident: int, channels: Iterable[str]) -> None:
        """One row per channel that wants the event, in place of the one without a channel. Nobody wants it: gone."""
        with self.transaction():
            f = self.db.execute("SELECT * FROM outbox WHERE id=? AND channel=''", (ident,)).fetchone()
            if f is None:
                return
            self.db.execute("DELETE FROM outbox WHERE id=?", (ident,))
            for channel in channels:
                self.db.execute(
                    "INSERT INTO outbox (uid,created,tenant,proposal,event,data,channel) VALUES (?,?,?,?,?,?,?)",
                    (f["uid"], f["created"], f["tenant"], f["proposal"], f["event"], f["data"], channel),
                )

    def due_events(self, now: int) -> list[dict[str, Any]]:
        """What has a channel, oldest first: the order in which things happened is the order they are told in."""
        # a share for each channel of each client: one that is down, with thousands waiting, cannot fill the batch
        q = (
            "SELECT id,uid,created,tenant,proposal,event,data,channel,attempts,next_attempt,last_error FROM"
            " (SELECT *, row_number() OVER (PARTITION BY tenant, channel ORDER BY id) AS pos FROM outbox"
            " WHERE channel<>'') WHERE pos<=100 ORDER BY id"
        )
        return [{**dict(f), "data": json.loads(f["data"]), "due": f["next_attempt"] <= now} for f in self.db.execute(q)]

    def event_failed(self, ident: int, error: str, now: int) -> None:
        """The same wait as a channel that fails: at once the first time, then doubling from a minute to an hour."""
        kept = item(error)
        text = json.dumps({**kept, "message": kept["message"][:300]}, ensure_ascii=False)
        self.db.execute(
            "UPDATE outbox SET attempts=attempts+1, last_error=?,"
            " next_attempt=CASE WHEN attempts=0 THEN 0 ELSE ? + min(3600, 60 * (1 << min(10, attempts - 1))) END"
            " WHERE id=?",
            (text, now, ident),
        )

    def remove_event(self, ident: int) -> None:
        self.db.execute("DELETE FROM outbox WHERE id=?", (ident,))

    def drop_old_events(self, before_ts: int) -> list[dict[str, Any]]:
        """Events too old to be worth telling. Returned, never dropped in silence: whoever calls says so."""
        with self.transaction():
            q = "SELECT tenant, channel, count(*) AS n FROM outbox WHERE created<? GROUP BY tenant, channel"
            gone = [dict(f) for f in self.db.execute(q, (before_ts,))]
            self.db.execute("DELETE FROM outbox WHERE created<?", (before_ts,))
        return gone

    def with_applied(self) -> list[dict[str, Any]]:
        """Everything that has, or may have, a rule in the WAF."""
        return [self._proposal(f) for f in self.db.execute("SELECT * FROM proposals WHERE applied IS NOT NULL")]

    def to_withdraw(self) -> list[dict[str, Any]]:
        """Rules still in the WAF that should not be there."""
        q = "SELECT * FROM proposals WHERE applied IS NOT NULL AND status IN (?,?,?,?)"
        args = (EXPIRED, REJECTED, LEGITIMATE, HANDLED_ELSEWHERE)
        return [self._proposal(f) for f in self.db.execute(q, args)]

    def unnotified(self) -> list[dict[str, Any]]:
        """Those of a panel that is still reading them wait until it ends, or until its time is over."""
        q = "SELECT * FROM proposals WHERE notified=0 AND coalesce(panel_until, 0)<? ORDER BY created"
        return [self._proposal(f) for f in self.db.execute(q, (int(time.time()),))]

    def stuck(self, before_ts: int) -> int:
        """Notifications that have gone too long without being delivered."""
        q = (
            "SELECT count(*) FROM proposals WHERE notified=0 AND status NOT IN (?,?,?)"
            " AND max(created, coalesce(expires, 0))<?"
        )
        alerts = int(self.db.execute(q, (REJECTED, LEGITIMATE, HANDLED_ELSEWHERE, before_ts)).fetchone()[0])
        # an event counts once a channel is owed it: until it is routed it may be one nobody asks for
        q = "SELECT count(*) FROM outbox WHERE channel<>'' AND created<?"
        return alerts + int(self.db.execute(q, (before_ts,)).fetchone()[0])

    def health_counts(self, before_ts: int) -> tuple[int, int]:
        """Stuck notifications and rules left to withdraw, for the health: each read from its own small index,
        without decoding a proposal."""
        q = "SELECT count(*) FROM proposals WHERE applied IS NOT NULL AND status IN (?,?,?,?)"
        left = self.db.execute(q, (EXPIRED, REJECTED, LEGITIMATE, HANDLED_ELSEWHERE)).fetchone()[0]
        return self.stuck(before_ts), int(left)

    def activity_stamp(self) -> tuple[int, int]:
        """Changes whenever an alert is created or something is written in a history. Two index ends: nothing
        cheaper can be asked before repeating a summary."""
        a, b = self.db.execute("SELECT (SELECT max(id) FROM audit), (SELECT max(rowid) FROM proposals)").fetchone()
        return int(a or 0), int(b or 0)

    def mark_notified(self, pid: str) -> None:
        self.db.execute("UPDATE proposals SET notified=1 WHERE id=?", (pid,))

    def delivered(self, pid: str) -> set[str]:
        return {f[0] for f in self.db.execute("SELECT channel FROM deliveries WHERE proposal=?", (pid,))}

    def mark_delivered(self, pid: str, channel: str) -> None:
        self.db.execute("INSERT OR IGNORE INTO deliveries VALUES (?,?)", (pid, channel))

    def record_notification_failure(self, tenant: str, channel: str, error: str) -> None:
        q = (
            "INSERT INTO notification_failures (tenant,channel,date,error,times) VALUES (?,?,?,?,1)"
            " ON CONFLICT (tenant, channel) DO UPDATE SET date=excluded.date, error=excluded.error, times=times+1"
        )
        kept = item(error)
        kept["message"] = kept["message"][:300]
        self.db.execute(q, (tenant, channel, int(time.time()), json.dumps(kept, ensure_ascii=False)))

    def backing_off(self, tenant: str, channel: str, now: int) -> bool:
        """The first failure is retried on the next pass; after that, with a wait doubling each time up to an hour."""
        q = "SELECT date, times FROM notification_failures WHERE tenant=? AND channel=?"
        f = self.db.execute(q, (tenant, channel)).fetchone()
        return bool(f) and f["times"] > 1 and now < f["date"] + min(3_600, 60 * 2 ** min(10, f["times"] - 2))

    def forget_backoffs(self) -> None:
        """After the notification settings change, whatever was failing is tried again right away."""
        self.db.execute("UPDATE notification_failures SET times=1 WHERE times>1")
        self.db.execute("UPDATE outbox SET next_attempt=0 WHERE next_attempt>0")

    def clear_notification_failure(self, tenant: str, channel: str) -> None:
        self.db.execute("DELETE FROM notification_failures WHERE tenant=? AND channel=?", (tenant, channel))

    def notification_failures(self, tenant: str) -> list[dict[str, Any]]:
        q = "SELECT * FROM notification_failures WHERE tenant=? ORDER BY channel"
        out = []
        for f in self.db.execute(q, (tenant,)):
            x = dict(f)
            if x["error"].startswith("{"):
                kept = json.loads(x["error"])
                x |= {"error": kept["message"], "code": kept["code"], "params": kept["params"]}
            out.append(x)
        return out

    # --- administration audit log --------------------------------------------------

    def audit_admin(
        self,
        user: str,
        action: str,
        obj: str,
        detail: str | Mapping[str, Any] = "",
        removed: Mapping[str, str] | None = None,
    ) -> None:
        """Additions, changes and removals. ``detail`` must not carry secrets. A mapping is also kept as
        JSON, with each value trimmed on its own so that a long one does not push the others out."""
        data: dict[str, Any] = {}
        if not isinstance(detail, str):
            data = {k: _trim(v) for k, v in detail.items()}
            detail = _plain_detail(data)
        if removed is not None:
            data["removed"] = dict(removed)
        if self.via_token:  # same columns as always: the hash chain does not change shape
            data["token"] = self.via_token
            detail = f"{detail[:7_900]}, token={self.via_token}" if detail else f"token={self.via_token}"
        self._append("admin_audit", {
            "date": int(time.time()), "user": user, "action": action, "object": obj, "detail": detail[:8_000],
            "data": json.dumps(data, ensure_ascii=False) if data else "",
        })  # fmt: skip

    @staticmethod
    def _admin_where(since: int, tenant: str) -> tuple[str, list[Any]]:
        q, args = " FROM admin_audit WHERE date>=?", list[Any]([since])
        if tenant:  # what belongs to the tenant and to its connections and services
            start = f"{tenant}/"
            q += " AND (object=? OR substr(object, instr(object, ':') + 1, ?) = ?)"
            args += [f"tenant:{tenant}", len(start), start]
        return q, args

    def admin_audit(self, since: int = 0, tenant: str = "", limit: int = -1, offset: int = 0) -> list[dict[str, Any]]:
        where, args = self._admin_where(since, tenant)
        q = f"SELECT *{where} ORDER BY id DESC LIMIT ? OFFSET ?"
        return [dict(f) for f in self.db.execute(q, (*args, limit, offset))][::-1]

    def count_admin_audit(self, since: int = 0, tenant: str = "") -> int:
        where, args = self._admin_where(since, tenant)
        return int(self.db.execute(f"SELECT count(*){where}", args).fetchone()[0])

    # --- deployments ---------------------------------------------------------------

    def open_deployment(self, service: str, since: int, until: int, person: str, reason: str) -> None:
        self.db.execute("INSERT INTO deployments VALUES (?,?,?,?,?)", (service, since, until, person, reason))

    def in_deployment(self, service: str, since: int, until: int) -> bool:
        q = "SELECT 1 FROM deployments WHERE service=? AND since<? AND until>? LIMIT 1"
        return self.db.execute(q, (service, until, since)).fetchone() is not None

    def deployments(self, service: str, now: int) -> list[dict[str, Any]]:
        """Those still open."""
        q = (
            "SELECT rowid AS id, since, until, person, reason FROM deployments WHERE service=? AND until>?"
            " ORDER BY since"
        )
        return [dict(f) for f in self.db.execute(q, (service, now))]

    def close_deployment(self, service: str, ident: int, now: int) -> None:
        q = "UPDATE deployments SET until=? WHERE rowid=? AND service=? AND until>?"
        if not self.db.execute(q, (now, ident, service, now)).rowcount:
            raise NotFoundError(msg("deployment_missing"))

    # --- known actors --------------------------------------------------------------

    def add_actor(self, service: str, asn: int, ua: str, note: str, expires: int | None, person: str) -> str:
        ident = secrets.token_hex(4)
        self.db.execute(
            "INSERT INTO actors VALUES (?,?,?,?,?,?,?,?)",
            (ident, service, asn, ua, note, expires, person, int(time.time())),
        )
        return ident

    def actors(self, service: str, moment: int = 0) -> list[dict[str, Any]]:
        """Those of the service that have not expired at ``moment``."""
        q = "SELECT * FROM actors WHERE service=? AND (expires IS NULL OR expires>?) ORDER BY created, id"
        return [dict(f) for f in self.db.execute(q, (service, moment))]

    def remove_actor(self, service: str, ident: str) -> dict[str, Any]:
        with self.transaction():
            f = self.db.execute("SELECT * FROM actors WHERE id=? AND service=?", (ident, service)).fetchone()
            if f is None:
                raise NotFoundError(msg("actor_missing"))
            self.db.execute("DELETE FROM actors WHERE id=?", (ident,))
        return dict(f)

    # --- metrics -------------------------------------------------------------------

    def count_statuses(self, tenants: Iterable[str] | None, since: int) -> list[tuple[str, str, int]]:
        where, args = self._where(None, None, tenants)
        q = f"SELECT tenant, status, count(*) FROM proposals{where} AND created>=? GROUP BY 1,2"  # noqa: S608
        return [(f[0], f[1], f[2]) for f in self.db.execute(q, (*args, since))]

    def decisions(self, tenants: Iterable[str] | None, since: int) -> list[dict[str, Any]]:
        """Each alert created since then, with the first decision taken on it."""
        where, args = self._where(None, None, tenants)
        q = (
            "SELECT p.*, a.date AS decided_at, a.person AS who, a.reason AS decision_reason FROM"  # noqa: S608
            f" (SELECT * FROM proposals{where} AND created>=?) p LEFT JOIN audit a ON a.id ="
            " (SELECT min(id) FROM audit WHERE proposal=p.id AND action IN (?,?,?,?))"
            " ORDER BY p.created, p.id"
        )
        finals = (APPROVED, REJECTED, LEGITIMATE, HANDLED_ELSEWHERE)
        return [self._proposal(f) for f in self.db.execute(q, (*args, since, *finals))]

    def count_rules(self, tenants: Iterable[str] | None, since: int) -> list[tuple[str, str, int]]:
        """Rules created in and withdrawn from the WAF, per tenant."""
        q = (
            "SELECT p.tenant, a.action, count(*) FROM audit a JOIN proposals p ON p.id=a.proposal"
            " WHERE a.date>=? AND a.action IN ('applied','withdrawn')"
        )
        args: list[Any] = [since]
        if tenants is not None:
            cond, values = _in_clause("p.tenant", tenants)
            q, args = f"{q} AND {cond}", [since, *values]
        return [(f[0], f[1], f[2]) for f in self.db.execute(q + " GROUP BY 1,2", args)]

    # --- audit forwarding ----------------------------------------------------------

    def unforwarded(self, table: str, since_id: int, limit: int) -> list[dict[str, Any]]:
        queries = {
            "admin_audit": "SELECT * FROM admin_audit WHERE id>? ORDER BY id LIMIT ?",
            "audit": (
                "SELECT a.*, p.tenant, p.service FROM audit a LEFT JOIN proposals p ON p.id=a.proposal"
                " WHERE a.id>? ORDER BY a.id LIMIT ?"
            ),
        }
        return [dict(f) for f in self.db.execute(queries[table], (since_id, limit))]

    def beat(self, now: int | None = None) -> None:
        """The process that watches says it is advancing. ``oaw health --live`` reads it from another process."""
        self.set_setting("heartbeat", str(now or int(time.time())))

    def last_beat(self) -> int | None:
        value = self.setting("heartbeat")
        return int(value) if value.isdigit() else None

    def settings_like(self, prefix: str) -> dict[str, str]:
        """The settings whose key starts with ``prefix``."""
        q = "SELECT key, value FROM settings WHERE key>=? AND key<? ORDER BY key"
        return {f[0]: str(f[1]) for f in self.db.execute(q, (prefix, prefix + "\uffff"))}

    def remove_setting(self, key: str) -> None:
        self.db.execute("DELETE FROM settings WHERE key=?", (key,))

    def set_setting(self, key: str, value: str) -> None:
        self.db.execute(
            "INSERT INTO settings VALUES (?,?) ON CONFLICT (key) DO UPDATE SET value=excluded.value", (key, value)
        )
