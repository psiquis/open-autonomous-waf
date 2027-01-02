# Good first issues

Small tasks, each under about an hour and with no design decision to take. The open ones are [issues with the `good first issue` label](https://github.com/psiquis/open-autonomous-waf/issues?q=is%3Aissue%20is%3Aopen%20label%3A%22good%20first%20issue%22): say there that you are taking one, so that two people do not do the same. This page keeps the record of the ones already done.

| # | Title | What to do | State |
| --- | --- | --- | --- |
| 1 | List all ten WAF ids in `examples/oaw.toml` | The comment next to `waf =` named five. Copy the ids from `oaw demo --help` | Done in 0.9.1 |
| 2 | Add help text to the global CLI options | `-c/--config` and `-v/--verbose` showed no description in `oaw --help` | Done in 0.9.1 |
| 3 | Add help text to `--person`, `--reason`, `--hours`, `--listen`, `--port`, `--since` | They were blank in `oaw approve --help`, `oaw server --help` and `oaw export --help` | Done in 0.9.1, with a test that fails on any option without help |
| 4 | Fix the hint printed after a proposal | It said `oaw approve ID or oaw reject ID`; both need `--person` and `--reason` | Done in 0.9.1 |
| 5 | Use one Cloudflare console path | `docs/soc.md` said "Security > WAF > Custom rules", the product text (`src/oaw/messages.py`) says "Security > Security rules" | Done in 0.9.1 |
| 6 | Use one example model name | `examples/soc.toml` said `qwen3:30b`, everything else `qwen4:35b-a3b` | Done in 0.9.1 |
| 7 | Add trove classifiers | `pyproject.toml` lacked Development Status, the Python versions that CI tests and Intended Audience | Done in January 2027 |
| 8 | Delete unreferenced images | Screenshots under `docs/` that no page links to | Done in 0.9.1 |
| 9 | Add an nginx example | The equivalent of `examples/Caddyfile`, following "Deployment with TLS" in `docs/soc.md` | Done in 0.9.1 (`examples/nginx/oaw.conf`), run once in January 2027 |
| 10 | Add "panel" and "console" to the glossary | `docs/GLOSSARY.md` defined neither | Done in 0.9.1 |
| 11 | Add `--json` to `oaw proposals` | Its output was text only; `oaw export` gives JSON but needs `--since` | Done in 0.13.0 by a contributor |
| 12 | Verify one rule in your WAF | Run `oaw demo --waf <id>`, paste the rule into a test policy and report with the "WAF verification" issue template. No code | Open, once per WAF |
| 13 | Verify the F5 Distributed Cloud rule | Follow [verify-a-waf.md](verify-a-waf.md#f5-distributed-cloud) in a test namespace, without attaching the policy: is `log_rule_evaluation` kept, is `challenge_action` asked for? No code | Open |
| 14 | Verify the Akamai rule and look at its Path condition | Follow [verify-a-waf.md](verify-a-waf.md#akamai-app--api-protector) on a test configuration, with no action and no activation. No code | Open |
| 15 | Verify the Imperva filter | Follow [verify-a-waf.md](verify-a-waf.md#imperva-cloud-waf) on a test site with the alert action. No code | Open |
| 16 | Find out what Azure Front Door compares in `RequestUri` | Follow [verify-a-waf.md](verify-a-waf.md#azure-front-door-the-path): two `Log` rules on a test policy and two requests. No code | Open |
| 17 | Refuse `oaw backup` into a folder that does not exist | It created the folders instead, so a typo in the path went unnoticed | Done in January 2027 by a contributor |
| 18 | Say in `docs/soc.md` not to remove a connection to add it again | One sentence. The test is written and marked `xfail` | Open |
| 19 | Remove a reviewer's reason that is one endless chain of labels | It is cut, not removed. The test is written and marked `xfail` | Open |
| 20 | Try the demo on macOS | Follow the quick start of the [README](../README.md#quick-start) and report. No code | Open |
| 21 | Try the console in Firefox and Safari | It has only been driven in Chromium. No code | Open |
| 22 | Try the quick start on Windows with WSL | Follow it as written and report. No code | Open |

## More of the same size

- Follow the [Cortex XSOAR example](../examples/integrations/xsoar/README.md) on a real XSOAR and report, above all its "What to verify" list.
- Sweep the documentation for "panel" and "console" used against the [glossary](GLOSSARY.md).

## Labels

The issue templates set their own labels: `bug`, `enhancement` or `waf`, plus `needs triage` until a maintainer has looked. The area labels are `waf`, `log-source`, `console`, `detection`, `integration` and `security`; `breaking` marks a change that needs an upgrade note. `.github/release.yml` groups the release notes by these labels.

GitHub drops, without saying so, a label that an issue template names and the repository does not have: create the label before a template names it.
