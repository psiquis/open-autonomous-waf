from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import pytest

from oaw.auth import Auth
from oaw.cli import _load_at_once, main
from oaw.config import Config, parse_config, read_secrets
from oaw.demo_account import DemoAccount
from oaw.errors import ConfigError, ForbiddenError, NotFoundError, OAWError
from oaw.inventory import Inventory, secret_name, soc_config, write_secret
from oaw.model import Rule
from oaw.service import Core, priority
from oaw.simulator import PATHS, SENSITIVE, window
from oaw.store import PENDING, Store
from tests.conftest import END

PASSWORD = "a really long password"


def test_isolation_in_the_store(tmp_path: Path) -> None:
    a = Store(tmp_path / "c.db")
    of_a = a.create_proposal("a/web", 600, "x", "f", None, {}, tenant="a")
    of_b = a.create_proposal("b/web", 600, "x", "f", None, {}, tenant="b", priority=1)
    a.note_event(of_a, "ana", "approved", "")
    a.note_event(of_b, "bea", "approved", "")
    assert [p["id"] for p in a.proposals(tenants=["a"])] == [of_a]
    assert a.proposals("b/web", tenants=["a"]) == [] and a.proposals(status=PENDING, tenants=[]) == []
    assert len(a.proposals()) == 2 and len(a.proposals(tenants=("a", "b"))) == 2
    assert [x["tenant"] for x in a.decision_history(["a"])] == ["a"] and a.decision_history([]) == []
    assert len(a.decision_history()) == 2 and a.decision_history(since=int(time.time()) + 10) == []
    with pytest.raises(NotFoundError) as foreign:
        a.proposal(of_b, ["a"])
    with pytest.raises(NotFoundError) as nothing:
        a.proposal("nothing", ["a"])
    assert str(foreign.value).replace(of_b, "X") == str(nothing.value).replace("nothing", "X")
    for tenants in (["a' OR '1'='1"], []):
        with pytest.raises(NotFoundError):
            a.proposal(of_b, tenants)


@pytest.fixture
def inv(tmp_path: Path) -> Inventory:
    return Inventory(Store(tmp_path / "s.db"))


def file_path(inv: Inventory, tenant: str, path: Path, sid: str = "web", **more: Any) -> None:
    inv.add_connection(tenant, "logs", "file", {"path": str(path)})
    target = {"account_id": "123456789012", "web_acl": "acl", "scope": "REGIONAL", "region": "eu-west-1"}
    inv.add_service(tenant, sid, {
        **({} if "waf" in more else {"target": target}),
        "connection": "logs", "waf": "aws", "delay_minutes": 0, "paths": PATHS, "sensitive_paths": SENSITIVE, **more,
    })  # fmt: skip


def base(tmp_path: Path, **more: Any) -> Config:
    network = {"allowed": ["127.0.0.1"]}  # the test servers are local
    return parse_config({"mode": "soc", "database": str(tmp_path / "s.db"), "network": network, **more})


def test_mode_in_configuration() -> None:
    assert parse_config({"mode": "soc"}).soc
    with pytest.raises(ConfigError, match="at least one service"):
        parse_config({})
    with pytest.raises(ConfigError, match="database"):
        parse_config({"mode": "soc", "services": {"x": {}}})
    with pytest.raises(ConfigError, match="mode"):
        parse_config({"mode": "other"})


def test_invalid_onboarding(inv: Inventory, tmp_path: Path) -> None:
    for bad_value in ("local", "A", "a/b", "-a", "a" * 41, ""):
        with pytest.raises(ConfigError):
            inv.add_tenant(bad_value, "x")
    with pytest.raises(ConfigError, match="name"):
        inv.add_tenant("acme", " ")
    inv.add_tenant("acme", "ACME")
    with pytest.raises(OAWError, match="already exists"):
        inv.add_tenant("acme", "other")
    with pytest.raises(NotFoundError):
        inv.add_connection("nobody", "logs", "file", {"path": "x"})
    for kind, data, text in (
        ("ftp", {}, "type"), ("splunk", {}, "url"), ("splunk", {"url": "http://siem.example.com"}, "https"),
        ("splunk", {"url": "https://u:p@siem.example.com"}, "credentials"), ("splunk", {"url": "https://[x"}, "url"),
        ("splunk", {"url": "https://s.example", "secret_env": "ANTHROPIC_API_KEY"}, "unknown"),
        ("file", {}, "path"),
    ):  # fmt: skip
        with pytest.raises(ConfigError, match=text):
            inv.add_connection("acme", "c", kind, data)
    assert inv.connections("acme") == []


def test_a_saved_service_always_starts(inv: Inventory, tmp_path: Path) -> None:
    inv.add_tenant("acme", "ACME")
    inv.add_connection("acme", "splunk", "splunk", {"url": "https://siem.example.com"})
    ok = {"connection": "splunk", "waf": "akamai", "source": {"query": "search index=waf"}}
    for change, text in (
        ({"waf": "other"}, "waf"), ({"made_up": 1}, "unknown"), ({"connection": None}, "connection is missing"),
        ({"connection": "nothing"}, "does not exist"), ({"source": {}}, "query"), ({"source": {"query": "x"}}, "search"),
        ({"source": {"query": "search a", "url": "https://evil.example"}}, "unknown"),
        ({"source": {"query": "search a", "secret_env": "OTHER"}}, "unknown"),
        ({"waf_connection": "splunk"}, "Cloudflare"), ({"exceptions": 5}, "not valid"),
    ):  # fmt: skip
        with pytest.raises((ConfigError, NotFoundError), match=text):
            inv.add_service("acme", "web", {**ok, **change})
    assert inv.services("acme") == []
    s = inv.add_service("acme", "web", ok)
    assert (s.name, s.tenant, s.source["secret_env"]) == ("acme/web", "acme", "OAW_SECRET_ACME_SPLUNK")
    with pytest.raises(OAWError, match="already exists"):
        inv.add_service("acme", "web", ok)


def test_updates_and_soft_deletes(inv: Inventory, tmp_path: Path) -> None:
    inv.add_tenant("acme", "ACME", contact="soc@acme.example")
    file_path(inv, "acme", tmp_path / "t.jsonl")
    cfg = base(tmp_path)
    assert list(soc_config(cfg, inv.db).services) == ["acme/web"]

    with pytest.raises(ConfigError, match="remove"):
        inv.deactivate_connection("acme", "logs")  # an active service uses it
    assert inv.connection("acme", "logs")["active"]
    with pytest.raises(ConfigError):
        inv.update_service("acme", "web", {"window_minutes": 7})
    inv.update_service("acme", "web", {"window_minutes": 15, "paths": None})
    assert soc_config(cfg, inv.db).services["acme/web"].window_minutes == 15
    assert "paths" not in inv.service("acme", "web")["config"]

    inv.deactivate_tenant("acme")
    assert soc_config(cfg, inv.db).services == {}
    assert inv.tenant("acme")["contact"] == "soc@acme.example" and inv.services("acme")
    inv.update_tenant("acme", active=True, use_llm=False, name="ACME S.A.")
    assert not soc_config(cfg, inv.db).services["acme/web"].use_llm

    inv.deactivate_service("acme", "web")
    assert soc_config(cfg, inv.db).services == {}
    inv.deactivate_connection("acme", "logs")
    with pytest.raises(ConfigError, match="remove"):
        inv.update_service("acme", "web", active=True)
    inv.update_connection("acme", "logs", {"path": "/other"}, active=True)
    inv.update_service("acme", "web", active=True)
    assert soc_config(cfg, inv.db).services["acme/web"].source["path"] == "/other"


def test_broken_service_is_set_aside(inv: Inventory, tmp_path: Path) -> None:
    for c in ("acme", "globex"):
        inv.add_tenant(c, c)
        file_path(inv, c, tmp_path / "t.jsonl")
    inv.db.db.execute("UPDATE services SET config=? WHERE tenant=?", ('{"connection": "logs"}', "acme"))
    cfg = soc_config(base(tmp_path), inv.db)
    assert list(cfg.services) == ["globex/web"] and "WAF" in cfg.errors["acme/web"]


def test_secret_names_and_collisions(inv: Inventory, tmp_path: Path) -> None:
    assert secret_name("my-bank", "splunk-pro") == "OAW_SECRET_MY_BANK_SPLUNK_PRO"
    inv.add_tenant("a-b", "one")
    inv.add_tenant("a", "two")
    assert inv.add_connection("a-b", "c", "cloudflare", {}) == "OAW_SECRET_A_B_C"
    with pytest.raises(
        ConfigError, match="already used"
    ):  # it would give the same name and read the secret of the other one
        inv.add_connection("a", "b-c", "cloudflare", {})
    with pytest.raises(ConfigError, match="already used"):
        inv.update_tenant("a", notifications=[{"type": "slack", "url_env": "OAW_SECRET_A_B_C"}])
    inv.update_tenant("a", notifications=[{"type": "slack", "url_env": "OAW_SECRET_A_X"}])
    with pytest.raises(ConfigError, match="already used"):
        inv.add_connection("a", "x", "cloudflare", {})
    for notifications, text in (
        ([{"type": "slack", "url_env": "ANTHROPIC_API_KEY"}], "start with"), ([{"type": "slack"}], "url_env"),
        ([{"type": "sms"}], "type"), ("slack", "list"), ([{"type": "console", "url": "x"}], "unknown"),
    ):  # fmt: skip
        with pytest.raises(ConfigError, match=text):
            inv.update_tenant("a", notifications=notifications)
    assert inv.add_connection("a", "os", "opensearch", {"url": "https://os.example"}, with_secret=False) == ""
    assert inv.add_connection("a", "os2", "opensearch", {"url": "https://os.example"}) == "OAW_SECRET_A_OS2"


def test_write_secret(tmp_path: Path) -> None:
    path = tmp_path / "secrets.env"
    write_secret(path, "ONE", "1")
    assert path.read_text() == "ONE=1\n" and path.stat().st_mode & 0o777 == 0o600
    path.write_text("# note ONE=no\nOTHER = a=b\n\nONE=1\nONE=old")
    path.chmod(0o644)
    write_secret(path, "ONE", " 2 ")
    assert path.read_text() == "# note ONE=no\nOTHER = a=b\n\nONE=2"
    assert path.stat().st_mode & 0o777 == 0o600
    write_secret(path, "NEW", "n")
    assert path.read_text() == "# note ONE=no\nOTHER = a=b\n\nONE=2\nNEW=n\n"
    values = read_secrets(tmp_path / "oaw.toml")
    assert values["ONE"] == "2" and values["OTHER"] == "a=b"
    before = path.read_text()
    for name, value in (("X", "a\nY=1"), ("X", "a\u2028b"), ("X", "  "), ("x y", "a"), ("A=B", "a")):
        with pytest.raises(ConfigError) as e:
            write_secret(path, name, value)
        assert "Y=1" not in str(e.value)
    assert path.read_text() == before and not list(tmp_path.glob(".secrets-*"))


def test_secrets_never_reach_the_database(inv: Inventory, tmp_path: Path) -> None:
    inv.add_tenant("acme", "ACME")
    name = inv.add_connection("acme", "cf", "cloudflare", {})
    write_secret(tmp_path / "secrets.env", name, "very-secret-value")
    inv.add_service("acme", "web", {"connection": "cf", "waf": "cloudflare", "zone": "a" * 32})
    assert b"very-secret-value" not in b"".join(f.read_bytes() for f in tmp_path.glob("s.db*"))


# --- the cycle with the inventory ------------------------------------------------


def write(path: Path, rows: list[tuple[int, dict[str, Any]]]) -> None:
    path.write_text("\n".join(json.dumps({"time": t, **e}) for t, e in rows))


def set_up(
    tmp_path: Path, history_data: Any, tenants: dict[str, dict[str, Any]], *, env: Any = None, **more: Any
) -> Core:
    """Every tenant with its file: a week of history and a scanner in the window ``END``."""
    db = Store(tmp_path / "s.db")
    inv = Inventory(db)
    for c, options in tenants.items():
        inv.add_tenant(c, c, **options)
        file_path(inv, c, tmp_path / f"{c}.jsonl")
        write(tmp_path / f"{c}.jsonl", [*history_data, *((END, e) for e in window("scanner", 40))])
    core = Core(soc_config(base(tmp_path, **more), db), env or {}, store=db)
    for s in core.cfg.services.values():
        _load_at_once(core, s, END)
    return core


def test_failure_in_one_tenant_does_not_stop_another(tmp_path: Path, history_data: Any) -> None:
    c = set_up(tmp_path, history_data, {"acme": {}, "globex": {}})
    (tmp_path / "acme.jsonl").unlink()
    assert c.cycle(END + 600) == 1
    (p,) = c.db.proposals()
    assert (p["tenant"], p["service"], p["priority"]) == ("globex", "globex/web", 2)


def test_nor_does_an_unexpected_failure(tmp_path: Path, history_data: Any, monkeypatch: Any, caplog: Any) -> None:
    c = set_up(tmp_path, history_data, {"acme": {}, "globex": {}})
    original, message = c.pending, "-".join(["secret", "what", "no", "must", "logout"])

    def breaks(s: Any, now: int) -> list[int]:
        if s.tenant == "acme":
            raise TypeError(message)
        return original(s, now)

    monkeypatch.setattr(c, "pending", breaks)
    assert c.cycle(END + 600) == 1 and [p["tenant"] for p in c.db.proposals()] == ["globex"]
    assert "TypeError" in caplog.text and message not in caplog.text


def test_use_llm_disabled_does_not_call_the_model(tmp_path: Path, history_data: Any, server: Any) -> None:
    server.responds = lambda _: (200, {"message": {"content": '{"verdict":"unsure","explanation":"x"}'}})
    llm = {"type": "ollama", "model": "m", "url": server.url}
    c = set_up(tmp_path, history_data, {"acme": {"use_llm": False}}, llm=llm)
    assert c.panel and c.cycle(END + 600) == 0
    (p, *_) = c.db.proposals()
    assert server.requests == [] and p["panel"] is None and p["brief"]["source"]["kind"] == "engine"


@pytest.mark.parametrize(("rule", "verdict", "signals", "measures", "expected_one"), [
    (True, None, {"sensitive_path": True, "errors": True}, {"share_pct": 5}, 1),
    (True, "attack", {"sensitive_path": True}, {"share_pct": 25}, 1),
    (True, "unsure", {}, {"share_pct": 60}, 1), (False, None, {}, {"share_pct": 2, "pct_5xx": 8}, 1),
    (True, None, {}, {"share_pct": 15}, 2), (False, None, {"sensitive_path": True}, {"share_pct": 5}, 2),
    (False, "attack", {}, {"share_pct": 5}, 2), (False, None, {}, {"share_pct": 5}, 3),
    (True, "benign", {"sensitive_path": True, "errors": True}, {"share_pct": 90}, 3),
])  # fmt: skip
def test_priority(
    rule: bool, verdict: str | None, signals: dict[str, bool], measures: dict[str, float], expected_one: int
) -> None:
    assert priority(rule, verdict, signals, measures) == expected_one


def test_notifications_to_soc_and_tenant(tmp_path: Path, history_data: Any, server: Any, capsys: Any) -> None:
    notifications = [{"type": "webhook", "url_env": "OAW_SECRET_ACME_HOOK"}]
    c = set_up(tmp_path, history_data, {"acme": {"notifications": notifications}, "globex": {}},
              env={"OAW_SECRET_ACME_HOOK": server.url + "/acme"})  # fmt: skip
    assert c.cycle(END + 600) == 0
    assert [(p["path"], p["json"]["service"]) for p in server.requests] == [("/acme", "acme/web")]
    output = capsys.readouterr().out
    assert "[acme/web]" in output and "[globex/web]" in output


def test_broken_tenant_channel_does_not_silence_the_soc(
    tmp_path: Path, history_data: Any, capsys: Any, server: Any
) -> None:
    notifications = [{"type": "slack", "url_env": "OAW_SECRET_ACME_HOOK"}]
    c = set_up(tmp_path, history_data, {"acme": {"notifications": notifications}, "globex": {}})
    assert c.cycle(END + 600) == 1
    assert capsys.readouterr().out.count("[acme/web]") == 1
    # it stays pending only for the broken channel: the SOC does not receive it again
    assert [p["service"] for p in c.db.unnotified()] == ["acme/web"]
    assert c.notify_pending() == 1 and "[acme/web]" not in capsys.readouterr().out
    assert [f["channel"] for f in c.db.notification_failures("acme")] == ["tenant:slack:OAW_SECRET_ACME_HOOK"]

    c.reload(c.cfg, {"OAW_SECRET_ACME_HOOK": server.url})
    assert c.notify_pending() == 0 and not c.db.unnotified() and c.db.notification_failures("acme") == []
    assert len(server.requests) == 1 and "[acme/web]" not in capsys.readouterr().out


def test_decisions_with_user_and_permissions(tmp_path: Path, history_data: Any) -> None:
    c = set_up(tmp_path, history_data, {"acme": {}, "globex": {}})
    c.cycle(END + 600)
    a = Auth(c.db)
    ana = a.add_user("ana", PASSWORD, "analyst", ["acme"])
    leo = a.add_user("leo", PASSWORD, "read-only", ["acme"])
    boss = a.add_user("boss", PASSWORD, "admin")
    its_own, foreign = (c.db.proposals(tenants=[x])[0]["id"] for x in ("acme", "globex"))

    for action in (
        lambda: c.decide(ana, foreign, "reject", ""),
        lambda: c.assign(ana, foreign, ana),
        lambda: c.comment(ana, foreign, "x"),
    ):
        with pytest.raises(NotFoundError):
            action()
    with pytest.raises(ForbiddenError):
        c.decide(leo, its_own, "approve", "")
    with pytest.raises(ForbiddenError):
        c.comment(leo, its_own, "x")
    with pytest.raises(OAWError, match="cannot decide"):
        c.assign(boss, its_own, leo)
    with pytest.raises(OAWError, match="unknown"):
        c.decide(ana, its_own, "delete", "")
    with pytest.raises(OAWError, match="only works with Cloudflare"):
        c.decide(ana, its_own, "apply", "go")
    for text in (" ", "a" * 2001):
        with pytest.raises(OAWError, match="note"):
            c.comment(ana, its_own, text)

    c.assign(boss, its_own, ana)
    assert c.db.proposal(its_own)["assignee"] == "ana"
    c.assign(ana, its_own, None)
    c.comment(ana, its_own, " checked with the client ")
    assert [(n["user"], n["text"]) for n in c.db.notes(its_own)] == [("ana", "checked with the client")]
    assert c.decide(ana, its_own, "approve", "public")
    assert c.decide(boss, foreign, "reject", "it is theirs") is None
    assert [(x["person"], x["action"]) for x in c.db.audit(its_own)] == [
        ("boss", "assigned"), ("ana", "unassigned"), ("ana", "approved"),
    ]  # fmt: skip
    assert c.db.audit(foreign)[0]["person"] == "boss"


def test_cloudflare_token_per_tenant(tmp_path: Path) -> None:
    tally = DemoAccount(1_800_000_000 // 600 * 600 + 300, by_window=60)
    try:
        db = Store(tmp_path / "s.db")
        inv = Inventory(db)
        inv.add_tenant("acme", "ACME")
        inv.add_connection("acme", "logs", "file", {"path": "x"})
        inv.add_connection("acme", "cf", "cloudflare", {})
        inv.add_service("acme", "web", {
            "connection": "logs", "waf_connection": "cf", "waf": "cloudflare", "zone": "a" * 32, "allow_apply": True,
        })  # fmt: skip
        cfg = base(tmp_path, cloudflare={"url": tally.url, "allow_apply": True, "secret_env": "GLOBAL"})
        # the global one is not valid: if it were used, the account would answer 403
        c = Core(soc_config(cfg, db), {"GLOBAL": "bad", "OAW_SECRET_ACME_CF": "demo"}, store=db)
        assert c.can_apply("acme/web")
        pid = db.create_proposal("acme/web", 600, "with_rule", "f", Rule.of({"asn": 64500}), {}, tenant="acme")
        c.approve(pid, "ana", "", apply=True)
        assert len(tally.rules["a" * 32]) == 1
        assert db.proposal(pid)["applied"]["secret"] == "OAW_SECRET_ACME_CF"

        # with the tenant removed, the rule can still be withdrawn with its token
        db.review(pid, "rejected", "ana", "")
        inv.deactivate_tenant("acme")
        c.reload(soc_config(cfg, db))
        assert c.cfg.services == {} and c.cycle(1_800_000_000) == 0
        assert tally.rules["a" * 32] == []

        # without a token of its own the global one is used
        assert c.applier("cloudflare", "NOT_THERE") is c.applier("cloudflare")
    finally:
        tally.close()


def test_failed_reload_leaves_nothing_half_done(tmp_path: Path) -> None:
    c = Core(base(tmp_path), {})
    previous = c.cfg
    with pytest.raises(ConfigError):
        c.reload(base(tmp_path, notifications=[{"type": "slack", "url_env": "NO"}]))
    assert c.cfg is previous


# --- command line -----------------------------------------------------------------


@pytest.fixture
def toml(tmp_path: Path) -> list[str]:
    f = tmp_path / "c.toml"
    f.write_text(f'mode = "soc"\ndatabase = "{tmp_path}/s.db"\n')
    return ["-c", str(f)]


@pytest.mark.parametrize("verb", ["disable", "remove"])  # the old name still works
def test_cli_tenants_and_users(toml: list[str], capsys: Any, monkeypatch: Any, verb: str) -> None:
    assert main([*toml, "tenants"]) == 0 and main([*toml, "users", "list"]) == 0
    assert "There are no tenants" in capsys.readouterr().out
    assert main([*toml, "tenants", "add", "acme", "--name", "ACME", "--no-llm"]) == 0
    assert main([*toml, "tenants", "add", "local", "--name", "x"]) == 2
    assert main([*toml, "tenants", "list"]) == 0
    assert "acme  ACME  active  0 services  without model" in capsys.readouterr().out

    keys = iter([PASSWORD, PASSWORD, PASSWORD, "no coincide", "short", "short", PASSWORD, PASSWORD])
    monkeypatch.setattr("oaw.cli._read_password", lambda _: next(keys))
    new_entry = [*toml, "users", "add", "ana", "--role", "analyst", "--tenants", "acme"]
    assert main(new_entry) == 0
    assert main([*toml, "users", "password", "ana"]) == 2 and "match" in capsys.readouterr().err
    assert main([*toml, "users", "password", "ana"]) == 2 and "12" in capsys.readouterr().err
    assert main([*toml, "users", "password", "ana"]) == 0
    assert main([*toml, "users", "password", "nobody"]) == 2
    assert main([*toml, "users", verb, "ana"]) == 0 and main([*toml, "users"]) == 0
    assert "ana  analyst  tenants: acme  removed" in capsys.readouterr().out
    assert main([*toml, "tenants", verb, "acme"]) == 0 and main([*toml, "tenants"]) == 0
    assert "removed" in capsys.readouterr().out


def test_cli_soc_commands_need_soc_mode(tmp_path: Path, capsys: Any) -> None:
    f = tmp_path / "c.toml"
    f.write_text(
        f'database = "{tmp_path}/c.db"\n[services.shop]\nwaf = "aws"\n'
        f'[services.shop.source]\ntype = "file"\npath = "x"\n'
    )
    soc = tmp_path / "soc.toml"
    soc.write_text('mode = "soc"\n')
    assert main(["-c", str(soc), "panel", "--no-browser"]) == 2 and "local mode" in capsys.readouterr().err
    assert soc.read_text() == 'mode = "soc"\n'
    for order in (["tenants"], ["users"]):
        assert main(["-c", str(f), *order]) == 2
        assert "SOC mode" in capsys.readouterr().err
    # copy and export work in both modes
    assert main(["-c", str(f), "backup", str(tmp_path / "copia.db")]) == 0
    assert main(["-c", str(f), "export", "--since", "2020-01-01"]) == 0


def test_cli_commands_with_tenant_and_service(toml: list[str], tmp_path: Path, capsys: Any, monkeypatch: Any) -> None:
    now = 1_800_000_000 // 600 * 600
    monkeypatch.setattr(time, "time", lambda: now + 1.0)  # without depending on the real clock
    write(tmp_path / "t.jsonl", [(now - 600, e) for e in window("quiet", 1)])
    inv = Inventory(Store(tmp_path / "s.db"))
    inv.add_tenant("acme", "ACME")
    file_path(inv, "acme", tmp_path / "t.jsonl")
    Auth(inv.db).add_user("ana", PASSWORD, "analyst", ["acme"])
    Auth(inv.db).add_user("leo", PASSWORD, "read-only", ["acme"])
    rule = Rule.of({"asn": 64500})
    data = {"shifts": [], "signals": {}, "measurements": {}, "coverage": 1, "collateral_upper": 0, "reason": ""}
    pid = inv.db.create_proposal("acme/web", now, "with_rule", "f", rule, data, tenant="acme")

    assert main([*toml, "check"]) == 0 and "acme/web" in capsys.readouterr().out
    assert main([*toml, "run"]) == 0 and main([*toml, "health"]) == 0
    assert main([*toml, "paths", "--service", "acme/web"]) == 0
    assert main([*toml, "proposals", "--service", "acme/web"]) == 0 and pid in capsys.readouterr().out
    assert main([*toml, "show", pid, "--rule-only"]) == 0
    decide = [*toml, "approve", pid, "--reason", "ok", "--person"]
    for who in ("Ana García", "leo"):
        assert main([*decide, who]) == 2
    assert inv.db.proposal(pid)["status"] == PENDING
    deployment = [*toml, "deployment", "--service", "acme/web", "--reason", "v2", "--person"]
    assert main([*deployment, "leo"]) == 2 and main([*deployment, "ana"]) == 0
    assert main([*decide, "ana"]) == 0 and main([*toml, "report"]) == 0

    inv.db.db.execute("UPDATE services SET config='{}'")
    capsys.readouterr()
    assert main([*toml, "health"]) == 1 and "acme/web: FAIL" in capsys.readouterr().out
    assert main([*toml, "check"]) == 1 and main([*toml, "run"]) == 1


def test_loop_picks_up_additions(toml: list[str], tmp_path: Path, monkeypatch: Any) -> None:
    import signal
    import threading

    seen_items: list[list[str]] = []
    halt: list[threading.Event] = []

    class Event(threading.Event):
        def __init__(self) -> None:
            super().__init__()
            halt.append(self)

        def wait(self, timeout: float | None = None) -> bool:
            if len(seen_items) == 1:
                inv = Inventory(Store(tmp_path / "s.db"))
                inv.add_tenant("acme", "ACME")
                file_path(inv, "acme", tmp_path / "t.jsonl")
            else:
                self.set()
            return True

    monkeypatch.setattr("oaw.cli.threading.Event", Event)
    monkeypatch.setattr(signal, "signal", lambda *_: None)
    monkeypatch.setattr(Core, "cycle", lambda self, **_: seen_items.append(list(self.cfg.services)) or 0)
    assert main([*toml, "run", "--loop"]) == 0
    assert seen_items == [[], ["acme/web"]]


def test_export_and_backup(toml: list[str], tmp_path: Path, capsys: Any) -> None:
    db = Store(tmp_path / "s.db")
    a = db.create_proposal("a/web", 600, "with_rule", "f", Rule.of({"asn": 64500}), {"reason": "ñ"}, tenant="a")
    b = db.create_proposal("b/web", 600, "without_rule", "f", None, {}, tenant="b")
    db.note_event(a, "ana", "approved", "public")
    db.note_event(b, "bea", "rejected", "no")
    capsys.readouterr()

    assert main([*toml, "export", "--since", "2020-01-01", "--tenant", "a"]) == 0
    rows = [json.loads(x) for x in capsys.readouterr().out.splitlines()]
    assert [(f["type"], f["tenant"]) for f in rows] == [("proposal", "a"), ("decision", "a")]
    assert rows[0]["rule"] == {"asn": 64500} and rows[0]["data"]["reason"] == "ñ"
    assert (rows[1]["person"], rows[1]["action"], rows[1]["proposal"]) == ("ana", "approved", a)
    assert main([*toml, "export", "--since", "2020-01-01T00:00:00+02:00"]) == 0
    assert len(capsys.readouterr().out.splitlines()) == 4
    assert main([*toml, "export", "--since", "2999-01-01"]) == 0 and capsys.readouterr().out == ""
    assert main([*toml, "export", "--since", "yesterday"]) == 2

    destination = tmp_path / "copies" / "today.db"
    destination.parent.mkdir()
    for _ in range(2):  # the second replaces the first
        assert main([*toml, "backup", str(destination)]) == 0
    assert destination.stat().st_mode & 0o777 == 0o600 and not list(destination.parent.glob(".backup-*"))
    other = Store(destination)
    assert len(other.proposals()) == 2 and len(other.decision_history()) == 2
    assert main([*toml, "backup", str(tmp_path / "s.db")]) == 2
    assert main([*toml, "backup", str(tmp_path)]) == 2
    assert len(db.proposals()) == 2
