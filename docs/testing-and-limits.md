# What is tested, what is not, and known limits

Read this before trusting an alert. The short version: the engine has been measured on simulated traffic written by its own author and on one real week of one site; only Cloudflare has been tried against the real product; the review panel has been exercised once.

## What is tested and what is not

`oaw evaluate` measures the engine with simulated traffic. These are the results, with 60 repetitions per scenario. They are the same with the conditions of Cloudflare and with those of Akamai:

| Scenario | Decision |
| --- | --- |
| Scanner, agent rotating IP addresses, password reset abuse, document theft | Alert with a rule, 60 of 60 in each |
| Attacker copying the fingerprint, network and browser of your users | Alert without a rule, 60 of 60 |
| Normal traffic, marketing campaign, new version of the app | No rule proposed in 180 windows. The campaign, which triples the traffic, raises a volume alert in 30 of its 60 |

Read the table knowing how easy the simulator is: its legitimate traffic has 4 JA4 fingerprints and 5 networks, and each of those four attacks brings a fingerprint or network the visitors do not have, with 20 to 50% of the requests of the window.

The rules covered all the simulated hostile traffic and touched no legitimate traffic in the next window. **These are clean attacks in a simulator written by whoever wrote the engine. With real traffic the numbers will be worse.**

`oaw evaluate` also includes hard cases, and several turn out badly. They are in [What it does not detect](soc.md#what-it-does-not-detect).

### With realistic traffic

`oaw evaluate --realistic` runs the same engine on traffic that is harder than the simple simulator: 3,000 networks with Zipf weights, about 70 JA4 values, client sessions of very unequal size (13 requests on average, a few clients with hundreds), a daily and a weekly cycle, a job that only runs at night, background scanners in every hour, and input sampled 1 in 10 and 1 in 100 as Cloudflare analytics delivers it. Two sites: `blog` (about 300,000 requests a week, very bursty) and `shop` (about 2,000,000). A rule counts as **harmful** when it matches more than 0.1% of the legitimate traffic of the **next week**, which drifts and in which the new legitimate clients are still there. It is an assumption of what realistic means, written by whoever wrote the engine: not data. `--realistic quick` and `full` change the number of windows, and `--json` prints everything so two versions can be compared.

The engine as it was in 0.10.0 (the current one is [below](#coverage-measured-on-failures)), `oaw evaluate --realistic` (profile `standard`, seed 900000). Rule / alert without rule / volume alert / nothing, out of the windows of each scenario:

| Scenario | Site | Windows | Rule (on the attack) | Alert | Volume | Nothing | Harmful rules |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Quiet window | blog | 20 | 0 | 1 | 2 | 17 | 0 |
| Fingerprint never seen, 1 / 3 / 5 / 10% of the window | blog | 20 each | 0 / 1 (0) / 0 / 0 | 1 / 1 / 0 / 0 | 0 / 1 / 0 / 1 | 19 / 17 / 20 / 19 | 0 |
| Fingerprint never seen, 30% | blog | 20 | 3 (3) | 13 | 1 | 3 | 0 |
| Fingerprint never seen, 1 / 3 / 5 / 10% | shop | 10 each | 0 | 4 / 2 / 6 / 10 | 0 | 6 / 8 / 4 / 0 | 0 |
| Fingerprint never seen, 30% | shop | 10 | 5 (5) | 5 | 0 | 0 | 0 |
| The same at 10%, sampled 1 in 10 / 1 in 100 | shop | 10 each | 0 | 8 / 5 | 0 | 2 / 5 | 0 |
| Attacker inside the visitors' fingerprints, probing unknown paths, 10 / 30% | blog | 20 each | 0 | 1 / 1 | 1 / 4 | 18 / 15 | 0 |
| Shared exit (AS13335), 2 addresses, logs without JA4 | blog | 20 | 17 (17) | 3 | 0 | 0 | 0 (at most 0.09% of the next week) |
| The same from 60 addresses | blog | 20 | 0 | 20 | 0 | 0 | 0 |
| Baseline seeded with 0.2% of the attacker, then 10% | blog | 20 | 0 | 0 | 0 | 20 | 0 |
| Attack that grew 25% a day inside the baseline, now 10% | blog | 20 | 0 | 0 | 3 | 17 | 0 |
| 1% / 2% for a whole hour | blog | 4 each | 0 | 2 / 0 | 0 | 2 / 4 | 0 |
| New B2B job | blog | 20 | 2 | 1 | 0 | 17 | 1 |
| Contracted DAST | blog | 20 | 0 | 2 | 0 | 18 | 0 |
| New app version, clean / looping on 401 | blog | 20 each | 0 / 4 | 0 / 6 | 1 / 3 | 19 / 7 | 0 / 4 (16% of the next week) |
| Marketing campaign | blog | 20 | 0 | 0 | 10 | 10 | 0 |
| Browser update with a broken file | blog | 20 | 0 | 1 | 0 | 19 | 0 |
| New crawler | blog | 20 | 0 | 5 | 1 | 14 | 0 |

In total: a rule on the attack in 25 of 300 attack windows, the attack seen in 110. A rule against new legitimate traffic in 6 of 150 windows, 5 of them harmful. No rule in 50 quiet windows.

What the table says, without softening it:

- **A never-seen fingerprint at 10% of the window gets no rule on either site.** On the large site the alert is raised and no combination "covers" it: the engine adds up as attack every burst of a client from a rare network. On the small one a window has about 300 requests and 10% of it does not reach the 50 requests a candidate needs.
- **The worst rule it proposes is against your own app**: a new version looping on 401 gets a rule in 4 of 20 windows and that rule matches 16% of the next week.
- **An attacker with the visitors' fingerprints who probes paths that do not exist raises nothing** at 30% of the window.
- **Seeding 0.2% of a week** (about 600 requests on the small site) with a fingerprint silences the engine for that fingerprint.

#### After the honest bounds

The same traffic and the current engine. Only what changes, plus the totals:

| | 0.10.0 | Now |
| --- | --- | --- |
| Attack windows with a rule on the attack | 25 of 300 | 25 of 300 |
| Attack windows with an alert or a rule | 110 | 107 |
| New legitimate traffic: windows with a rule | 6 of 150 | 3 of 150 |
| Harmful rules | 5 | 2 |
| Quiet windows without asking how the group behaves (`quiet_bound_alone`): rules | 10 of 100 | 8 of 100 |
| New app version looping on 401: rules | 4 of 20 | 1 of 20 |
| Fingerprint never seen at 10%, sampled 1 in 100: alerts | 5 of 10 | 2 of 10 |

The two harmful rules that remain are one against the B2B job and one against the looping app. Nothing of the other bullets above has improved.

What was measured to choose the defaults (15 of the scenarios, same seed):

- **Days kept apart.** 1 day keeps the 25 rules on the attack. With 2 or 3, only 17: 8 of the 17 rules of the shared-exit case go, which were under the limit anyway. In 60 windows of the B2B job, 1 day takes the harmful rules from 3 to 2, and 2 days no further.
- **Clustering** (`cluster_cap`). Capped at 10 it removes 1 rule in 100 quiet windows. Without a cap only 5 of the 25 good rules are left. It is off.

**The shared-exit rule is narrow against the site and wide against its network.** In 17 of 20 windows the attacker behind AS13335 gets a rule that touches under 0.1% of the next week, and in the worst one it matches 92% of what that network sends legitimately that week. The brief says so and puts the rate limit first. It does not hold the rule back.

#### Coverage measured on failures

The engine counts as excess what every value exceeds, and with thousands of networks the bursts of ordinary clients add up, so an attack was rarely "half of the excess". A group that fails (more than 25% of 4xx), looks for paths the site does not have and is not sent by one network is now also measured against the **4xx in excess** of the window. Nothing else in the engine changed. Same traffic, three seeds; the third (900002, profile `full`) was run only after the choice was made:

| | Seed 900000 | Seed 900001 | Seed 900002, `full` |
| --- | --- | --- | --- |
| Attack windows with a rule on the attack, before | 25 of 300 | 15 of 300 | 45 of 821 |
| The same, now | 66 of 300 | 55 of 300 | 130 of 821 |
| New legitimate traffic: windows with a rule, before and now | 3 and 3 of 150 | 2 and 2 of 150 | 14 and 14 of 440 |
| Harmful rules, before and now | 2 and 2 | 2 and 2 | 5 and 5 |
| Attack windows with an alert or a rule, before and now | 107 and 107 | 113 and 113 | 278 and 278 |

**Every one of the new rules is in one family of scenarios**: a fingerprint never seen, used from 30 addresses on many networks, probing. On the large site it now gets a rule in 10 of 10 windows at 10% (0 before), 4 of 10 at 5%, and 7 and 2 of 10 when the input is sampled 1 in 10 and 1 in 100; on the small one, 16 of 20 at 30% (3 before). Nothing else moved: the small site at 10% or less, the attacker inside the visitors' fingerprints, the seeded baseline, the slow attacks and the attack from one network are where they were. No new attack is seen: the same alerts now carry a rule.

What was tried for this, each against seed 900000 (rule on the attack of 300 / new legitimate traffic with a rule of 150 / harmful):

| Change | Result | Kept |
| --- | --- | --- |
| None | 25 / 3 / 2 | |
| Failures in excess, any group that fails | 69 / 18 / 14 | No: rules against the new crawler, the B2B job and the DAST |
| The same, only groups not sent by one network | 66 / 3 / 2. Third seed: 130 of 821 / 13 of 440 / 6 (5 before) | No: one more harmful rule, against the app looping on 401 |
| The same, and the group has to probe | 66 / 3 / 2. Third seed: 130 / 14 / 5, as before | **Yes** |
| Failures on unknown paths only, as numerator too | 66 / 4 / 3 | No |
| Noise of each value scaled by how requests cluster in clients | 44 / 6 / 4 | No |
| Only values with 3% / 1% of the window (measured in 0.11.0) | 43 / 9 / 8 and 31 / – / 4 | No |
| Asking a second and a third group how it behaves (`focus_groups`) | with failures: 75 and 80 / 3 / 2. Alerts on new legitimate traffic: 25 to 47 and 52 of 150. Third seed, two groups: 151 of 821 / 24 of 440 / 9 | No: off by default (1) |
| Floor of 30 requests instead of 50 (`min_requests`) | with failures and three groups: 84 / 6 / 4 (80 / 3 / 2 without it) | No |
| Floor of 1% of the window instead of 3% (`min_share`, `min_effect` 0.2) | with failures and three groups: 83 / 3 / 2, and quiet windows of the large site with an alert from 5 to 9 of 30 | No |
| An hour of windows looked at together, floors 0.5% and h 0.13 | with failures and three groups: 80 / 3 / 2, no rule on the slow attacks (14 windows), quiet windows with an alert from 6 to 23 of 50 | No |
| Eight shifted values per field in the search instead of four | no change | No |

Two of these looked good on two seeds and failed on the third. Three seeds of a simulator written by whoever wrote the engine is what this rests on.

#### The advice level

An alert with a rule now says how far its evidence goes: `observe` (watch it in log mode), `challenge` (a check a person passes) or `block`. It is advice on the action, with closed reasons; a person still approves. `block` needs a group that probes or insists on a sensitive path, three signals, half of its requests failing, addresses enough for a limit per address not to be the answer, unsampled input, a rule that is not a set, and either several networks or a combination the history has seen. The three runs above, all rules proposed (those of `quiet_bound_alone` included, where nobody asks how the group behaves):

| Level | Rules | On the attack | Against new legitimate traffic | Harmful the week after |
| --- | --- | --- | --- | --- |
| `block` | 150 | 150 | 0 | 0 |
| `challenge` | 90 | 56 | 13 | 5 |
| `observe` | 85 | 45 | 6 | 5 |

- **`block` separates from the rest**: 0 harmful of 150 against 10 of 175. With 0 of 150 the rate can still be 2.5% (95%).
- **`observe` and `challenge` do not separate by harm** (5 of 85 and 5 of 90). What sets them apart is the kind of reason: `observe` is a shared exit or a group that fails without probing or insisting on a sensitive path.
- **All 150 `block` rules are of the one family above.** The limits were written knowing which rules had done harm on the first two seeds; only the third run is a check, and it is the same simulator.
- On real traffic the levels have not been measured.

#### Other rules to choose from

With the rule, the alert stores up to two others that passed the same bound and the same guards: one with one or more conditions added that matches less of the history, and one with fewer that covers at least 5 points more. They are rare: 9 of the 325 rules above had a narrower one, none a wider one, and none of the 9 was a rule on an attack. Most rules are on a combination never seen, and nothing matches less history than that.

### A real week

Between 22 and 29 December 2026 we ran the traffic of ciberseguridad.blog, read from Cloudflare analytics, through the engine: about 298,000 requests in 1,008 windows, each against its previous 7 days, with Qwen4 35B and without JA4. The classification was done afterwards, by looking at the requested paths.

| What was behind it | First pass | After fixing the 429 |
| --- | --- | --- |
| Search for secrets and admin panels (`.env`, backups, `.php`) | 24 | 26 |
| Exploration of the content manager | 8 | 13 |
| Crawlers reading articles fast | 18 | 0 |
| Others, almost all with an "unsure" verdict | 16 | 16 |
| **Total alerts** | **66** | **55** |

- **The fault it uncovered.** The engine counted as an error of the attacker the 429 with which Cloudflare was slowing the crawlers down. It is fixed, and the improvement was measured on the same data, so it is no independent proof.
- **Only 5 alerts carried a rule.** Without JA4 it is hard to separate a scanner from the rest of its network. In 42 of the 55, almost everything came from a single IP address, where a rate limit fits better. Open Autonomous WAF now says so.
- **The rules arrived late.** In the 24 hours after each proposal, the five together would have touched one request. A short scan is over before anyone approves anything. The value is in long campaigns.

### One live test

On 31 December 2026 an AI pentesting tool was pointed at the same site with OAW watching. The account, with what the review panel said when it was run afterwards, is in [A real detection](real-detection.md). It is one case.

### By kind of test

- **Tested automatically:** the OpenSearch connector against a real server, the AWS rule against the botocore schema, the Azure names against its SDK, and that the Cloudflare and AWS rules select the same requests that were replayed.
- **Tested by hand:** reading from Cloudflare with a real domain.
- **The models, measured only in an earlier form.** With Qwen4 35B on Ollama, the single explanation of 0.4.0 recognized 15 of 15 simulated attacks, at about 9 seconds per alert on a home PC, with the Spanish prompts of that version. That feature was replaced by the review panel, so the figure says nothing about the panel.
- **The review panel, exercised once.** One stored alert, three reviewers through OpenRouter, on 31 December 2026: see [A real detection](real-detection.md). How often the panel is right, how long it takes and how many sentences the check removes have not been measured. `oaw evaluate --explanations` measures your own models on the simulated scenarios.
- **The SOC console and the local panel:** `tests/soc_walkthrough.py` drives the SOC server, the local panel (both in demo mode) and the static demo in Chromium, in both languages, at 1440 and 390 px. It is run by hand, not in continuous integration.
- **Barely tested against the real product:** creating and withdrawing rules in Cloudflare. It was done once, on one zone: a `managed_challenge` rule, added after the two existing custom rules and withdrawn seconds later by closing the alert. Not seen for real: the rule matching traffic, withdrawal on expiry, the `log` action of Enterprise plans.
- **Compared with the vendors' published definitions, on 1 January 2027:** the rules for AWS, Google Cloud Armor, both Azure products, Akamai and Imperva (`tools/check_waf_schemas.py`; the table is in [Verify a rule in your WAF](verify-a-waf.md#what-was-already-checked-without-the-product)). This checks the shape of the rule, not that the product accepts it.
- **Tried once, on 1 January 2027:** the nginx example in front of the demo server, the Compose deployment end to end with Caddy's own certificate (backup and restore included) and the n8n workflow (n8n 3.7.9) receiving demo alerts.
- **Email:** the SMTP side is tested against a test server, and the Postfix container with a test mailbox as its relay, including that it holds the mail when the relay's certificate cannot be verified. **No real mail provider has been tried**, nor delivery without a relay, nor how any mail client shows the messages.
- **Not tested against the real product:** the Splunk and XSIAM connectors and the three vendor log APIs (AWS CloudWatch Logs, Azure Log Analytics, F5 Distributed Cloud), all tested against a server that imitates their API; the Teams and Slack notifications; the Cortex XSOAR example of `examples/integrations/` and the Slack and email sending of the n8n one (their signature code is run by the tests, outside those products); and applying the rules in any WAF other than the single Cloudflare test. The vendor console paths of "Deploy to" were written from product knowledge and have not been checked in those vendor consoles.
- **Not tested at all:** other browsers than Chromium, screen readers, physical phones, and the SOC console with hundreds of clients or thousands of alerts.

Start with a month in silence, without applying anything, and look at `oaw report`.

### What continuous integration runs

On every pull request, on every push to `main` and once a week (`.github/workflows/`). `python tools/ci_local.py` runs the same commands on your machine.

| Job | What it checks |
|---|---|
| `tests` | `ruff`, `mypy` and the tests in parallel (`pytest -n auto`) with at least 90% coverage, on Python 3.11, 3.12 and 3.13. The coverage report is kept as an artifact. |
| `wheel` | The wheel, installed in a clean environment outside the repository, serves the SOC console and runs the demo. |
| `opensearch` | The OpenSearch connector against a real server. |
| `image` | The image builds and runs the demo with a read-only file system, no capabilities and no network. |
| `compose` | The `server` service of `compose.yaml` starts as it is written there (user, networks, limits, read-only file system) with simulated tenants, answers `/api/health` and serves the SOC console; and an alert made from simulated traffic goes by email through the Postfix of `compose.yaml` into a test mailbox (Mailpit). The proxy is not started: it needs a public name. |
| `audit` | `pip-audit` on what the wheel installs. The development tools are not audited. |

Code scanning (CodeQL on the Python code, the JavaScript and the workflows) runs through the default setup of the repository in GitHub, not through a workflow of ours: there is no file for it in `.github/workflows/`, and adding one would conflict with that setup. `main` requires the `tests`, `wheel`, `opensearch` and `image` jobs by name, so they are not to be renamed.

The tests do not measure seconds of the wall clock: the waits after wrong passwords and the 30-second step of the second factor are tested with the clock of the program stopped, the time limits by the order in which things happen, and "it is linear" by comparing two sizes of input in processor time. They were run ten times in a row on a machine with every processor busy.

The tests marked as expected failures are gaps that are known and not closed. Each mark is strict and covers one case, so the list is exact (`pytest -rx` prints it):

- A reviewer's reason that is one endless chain of labels (`a.a.a...`) is cut to its beginning instead of being removed.
- A sentence with an address and no full stop is removed together with the sentence after it.
- A domain with its dot between backticks (``evil`.`com``) is not removed: it stays as `evil. com`.
- [soc.md](soc.md) does not say that a connection must not be removed to add it again.

## Known limits

- **What it takes to be seen.** A value has to grow enough (Cohen's h of 0.35) and reach 50 requests in the window. A fingerprint never seen needs 3% of the window, and 13% of a window of 377 requests. An attacker who reuses a value needs more: 6% of the window if it was 1% of the history, 14% if it was 10%, 32% behind the most common browser. An attacker with the visitors' own fingerprints and networks who probes paths that do not exist raises no rule at 30%, and mostly no alert.
- **Slow attacks.** Under those shares it does not see them, however long they last. Looking at an hour of windows together with lower floors was measured and gave no rule, and four times the alerts on quiet windows. A longer window (the same service twice, with `window_minutes = 10` and `360`) only helps where the floor of 50 requests is what stops it, not the share, and a 360-minute window has too few same-hour windows for the volume signal.
- **Poisoned baseline.** Whoever injects traffic with their own fingerprint during the previous week makes the rule worse or impossible.
- **Sampled data.** Cloudflare analytics are estimates. The bound is computed on the requests observed, but small groups and short attacks can be missing from the sample: fine for trying it out, not for serious decisions. Use the full log. History loaded before this version does not say how it was sampled and counts as observed.
- **Size.** Each window is loaded in memory: 500,000 records by default (`max_events`), 1,000,000 at most. Group in the query, as in the Splunk example.
- **Attacks without a rule.** Their traffic goes into the baseline, so a scanner that returns every day is harder to isolate.
- **Time of day and weekday are UTC.** "The same hour" and "the same day of the week" are computed in UTC. After a daylight saving change, a site that follows local time is compared with the neighbouring hour until the history catches up.
- **Encoded paths.** The path is compared as it is in the log. If your WAF normalizes it before evaluating, the result may differ.
- **Attacks that look like visitors, and other hard cases.** The hard cases of `oaw evaluate`, with their results, are in [What it does not detect](soc.md#what-it-does-not-detect). The limits of the server are in [the operations guide](soc.md#known-limits).
