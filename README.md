<div align="center">
  <h1> 𝓖𝓪𝔃𝓲 𝓜. 𝓚𝓮𝓶𝓪𝓵 </h1>
</div>

# loriel-detection-rules

[![ci](https://github.com/LorieL06/loriel-detection-rules/actions/workflows/ci.yml/badge.svg)](https://github.com/LorieL06/loriel-detection-rules/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Sigma](https://img.shields.io/badge/rules-Sigma-blue.svg)](https://sigmahq.io/)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK-red.svg)](https://attack.mitre.org/)

My detection-as-code repo. 27 Sigma rules I wrote for Windows, Linux and web server logs, plus
the plumbing a SOC team would want around them: schema checks, pySigma validation, a test for
every rule against real looking events, and conversion to Splunk SPL and Elastic (Lucene and
ES|QL) on every push.

The idea is simple: a detection is code. It gets reviewed, it has tests, and CI tells you when it
breaks before it reaches the SIEM.

## What's inside

```
rules/
  windows/   process_creation, process_access, registry_set, security, system
  linux/     process_creation, auditd, auth
  web/       webserver
tools/
  catalog.py      loads rule files (multi document files for correlations)
  schema.py       my own checks: required fields, uuid, tags, file name, logsource vs folder
  validation.py   runs the pySigma validators
  matcher.py      small Sigma evaluator used by the event tests
  pipelines.py    field mappings for Linux and web logs (ECS and Splunk CIM)
  backends.py     Splunk, Elastic Lucene and ES|QL targets
  coverage.py     Markdown coverage table and ATT&CK Navigator layer
  convert.py      the CLI
tests/
  events/<rule-id>/positive.json   events that must fire
  events/<rule-id>/negative.json   look alike events that must not fire
  snapshots/<backend>/             expected converted queries
```

## Rules

| Rule | Level | ATT&CK | Platform | Log source |
|---|---|---|---|---|
| Certutil Remote File Download | high | T1105 | windows | `windows/process_creation` |
| Defender Disabled Via Registry Policy | high | T1562.001, T1112 | windows | `windows/registry_set` |
| Defender Protection Disabled Via PowerShell | high | T1562.001 | windows | `windows/process_creation` |
| LSASS Memory Access With Suspicious Rights | high | T1003.001 | windows | `windows/process_access` |
| Member Added To Local Administrators Group | high | T1098 | windows | `windows/security` |
| Mshta Executing Remote Or Inline Script | high | T1218.005 | windows | `windows/process_creation` |
| Office Application Spawning Shell | high | T1566.001, T1204.002 | windows | `windows/process_creation` |
| RDP Brute Force Via Failed Logons | high | T1110.001 | windows | `windows/security` |
| Registry Hive Dump Via Reg Save | high | T1003.002 | windows | `windows/process_creation` |
| Security Audit Log Cleared | high | T1070.001 | windows | `windows/security` |
| Service Installed From Suspicious Path | high | T1543.003, T1569.002 | windows | `windows/system` |
| Volume Shadow Copy Deletion | high | T1490 | windows | `windows/process_creation` |
| Encoded PowerShell Command Line | medium | T1059.001, T1027 | windows | `windows/process_creation` |
| Local User Account Created | medium | T1136.001 | windows | `windows/security` |
| Scheduled Task Created With Suspicious Action | medium | T1053.005 | windows | `windows/process_creation` |
| LD Preload Config Modified | high | T1574.006 | linux | `linux/auditd` |
| Reverse Shell Command Patterns | high | T1059.004 | linux | `linux/process_creation` |
| Cron File Written | medium | T1053.003 | linux | `linux/auditd` |
| SSH Brute Force Via Failed Passwords | medium | T1110.001 | linux | `linux/auth` |
| Shell History Tampering | medium | T1070.003 | linux | `linux/process_creation` |
| Sudoers File Modified | medium | T1548.003 | linux | `linux/auditd` |
| User Added To Privileged Group | medium | T1098 | linux | `linux/process_creation` |
| SQL Injection Attempt In URL | high | T1190 | web | `web/webserver` |
| Webshell Command Execution Request | high | T1505.003 | web | `web/webserver` |
| Cross Site Scripting Attempt In URL | medium | T1059.007 | web | `web/webserver` |
| Path Traversal Attempt | medium | T1190 | web | `web/webserver` |
| Vulnerability Scanner User Agent | low | T1595.002 | web | `web/webserver` |

The two brute force rules are Sigma correlation rules (`event_count`): a low level base rule for a
single failed logon plus a correlation that groups by source IP over a time window.

## Quick start

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt

pytest
python -m tools.convert --backend splunk --out build/
python -m tools.convert --backend elastic --out build/
```

`build/` then holds one query file per rule and target, a `COVERAGE.md` per backend and
`attack-navigator-layer.json`, which you can open in the
[ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) to see the covered techniques.

## What the tests check

1. **Schema**: required fields, uuid4 ids that are unique across the repo, valid status and level,
   `attack.tXXXX` tags that exist in `tools/attack.py`, file name equals the title slug, logsource
   matches the folder, correlations only reference rules from the same file.
2. **pySigma**: every rule parses and passes the installed pySigma validators. The `attacktag`
   validator is skipped because it downloads ATT&CK data at runtime; the schema check covers tags
   offline instead.
3. **Conversion**: every rule converts to Splunk SPL, Elastic Lucene and ES|QL, and the output is
   compared with a snapshot in `tests/snapshots/`. A backend upgrade that changes a query shows
   up as a diff in review.
4. **Events**: each rule is evaluated against its positive and negative samples with
   `tools/matcher.py`. It supports selection maps, lists, `contains`, `startswith`, `endswith`,
   `re`, `all`, wildcards, and conditions with `and`, `or`, `not`, parentheses, `1 of` and
   `all of`. Correlations are checked with a sliding window per group.

Current run: 227 tests passing.

## Conversion examples

Output copied from `python -m tools.convert` on this repo.

`Volume Shadow Copy Deletion`, Splunk:

```
(Image="*\\vssadmin.exe" CommandLine="*delete*" CommandLine="*shadows*") OR (Image="*\\wmic.exe" CommandLine="*shadowcopy*" CommandLine="*delete*") OR (Image="*\\wbadmin.exe" CommandLine="*delete*" CommandLine="*catalog*")
```

Same rule, Elastic Lucene with the ECS Windows pipeline:

```
(process.executable:*\\vssadmin.exe AND (process.command_line:*delete* AND process.command_line:*shadows*)) OR (process.executable:*\\wmic.exe AND (process.command_line:*shadowcopy* AND process.command_line:*delete*)) OR (process.executable:*\\wbadmin.exe AND (process.command_line:*delete* AND process.command_line:*catalog*))
```

`RDP Brute Force Via Failed Logons`, Splunk (correlation):

```
source="WinEventLog:Security" EventCode=4625 (LogonType IN (3, 10)) NOT (IpAddress IN ("-", "127.0.0.1", "::1"))

| bin _time span=5m
| stats count as event_count by _time IpAddress

| search event_count >= 10
```

Same rule, Elastic ES|QL:

```
from * metadata _id, _index, _version | where to_lower(`winlog.channel`)=="security" and `event.code`=="4625" and (`winlog.event_data.LogonType` in ("3", "10")) and not (`source.ip` in ("-", "127.0.0.1", "::1"))
| eval timebucket=date_trunc(5minutes, @timestamp) | stats event_count=count() by timebucket, `source.ip`
| where event_count >= 10
```

`Webshell Command Execution Request`, Elastic Lucene with my web to ECS mapping:

```
(url.path:(*.php OR *.jsp OR *.jspx OR *.asp OR *.aspx OR *.ashx)) AND (url.query:(*cmd\=* OR *exec\=* OR *command\=* OR *shell\=*)) AND (url.query:(*whoami* OR *uname* OR *ipconfig* OR *ifconfig* OR *net%20user* OR *net\+user* OR *cat%20\/etc\/passwd* OR *\=id*))
```

## Field mapping

| Logs | Splunk | Elastic |
|---|---|---|
| Windows | `splunk_windows` pipeline from pySigma | `ecs_windows` pipeline from pySigma |
| Web server | `tools/pipelines.py` to CIM Web names (`uri_query`, `http_user_agent`, ...) | `tools/pipelines.py` to ECS (`url.query`, `user_agent.original`, ...) |
| Linux process / auth | original Sigma names | `tools/pipelines.py` to ECS (`process.command_line`, `source.ip`, ...) |
| Linux auditd | original auditd names (`type`, `name`, `nametype`) | same |

Index names, sourcetypes and data models differ per company, so treat these as a starting point.

## Adding a rule

1. Create `rules/<platform>/<logsource>/<title_slug>.yml`. Fill in title, a fresh uuid4 id,
   status, description, author, date, tags, logsource, detection, falsepositives and level.
2. Add `tests/events/<id>/positive.json` with events that should fire and `negative.json` with
   the closest benign events you can think of. Negatives are where most tuning happens.
3. Write the snapshots and run everything:

   ```bash
   UPDATE_SNAPSHOTS=1 pytest tests/test_conversion.py
   pytest
   ruff check . && ruff format --check .
   ```

4. Read the new files in `tests/snapshots/` before committing. If the query looks wrong in SPL,
   it will be wrong in production too.

## Known limits

- Splunk and ES|QL correlations use fixed time buckets (`bin _time`, `date_trunc`), while the test
  matcher uses a sliding window. Positive samples are kept inside one bucket so both agree.
- auditd rules assume watch rules with `-p wa` on the paths, otherwise reads show up too.
- The Lucene backend cannot express correlations as a query string, so those come out as
  Elasticsearch query DSL JSON.

## TR

Bu repo benim detection-as-code çalışmam. Windows, Linux ve web logları için kendi yazdığım 27
Sigma kuralı var. Her kural için şema kontrolü, pySigma doğrulaması, pozitif ve negatif örnek
olaylarla test ve Splunk SPL ile Elastic (Lucene, ES|QL) sorgularına dönüşüm CI içinde otomatik
çalışıyor. Brute force kuralları Sigma correlation (event_count) ile yazıldı.

Çalıştırmak için:

```bash
pip install -r requirements-dev.txt
pytest
python -m tools.convert --backend splunk --out build/
```

`build/` klasöründe her kuralın sorgusu, kapsama tablosu (`COVERAGE.md`) ve ATT&CK Navigator
katmanı oluşur. Yeni kural eklerken `tests/events/<id>/` altına pozitif ve negatif örnek olay
koymak zorunlu, yoksa testler geçmez.

## License

MIT, see [LICENSE](LICENSE).
