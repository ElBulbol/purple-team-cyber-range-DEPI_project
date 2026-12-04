# Appendix G: Sigma Detection Rules — Authoring and Conversion

This document is also included as Appendix G in [the project documentation PDF](docs/Purple_Team_Cyber_Range_Documentation.pdf).

## Purpose

The Purple Team Cyber Range uses Sigma as the source format for its custom detections. Sigma is a vendor-agnostic YAML format for describing the log source, matching criteria, false-positive considerations, severity and MITRE ATT&CK context for a detection. Keeping the rules in YAML makes the detection logic readable, reviewable and version controlled independently of the SIEM interface.

The 21 rules in [`detection-rules/`](detection-rules/) were authored in Sigma YAML first, then converted into the corresponding Elastic Security detection rules used by the lab. In Elastic, the rules run against Elasticsearch data streams and create alerts for the SOC workflow.

## Detection-engineering workflow

```text
Threat hypothesis and ATT&CK technique
                 |
                 v
Sigma YAML rule authored and reviewed
                 |
                 v
Field mapping verified against Elastic telemetry
                 |
                 v
Converted to an Elastic Security query or threshold rule
                 |
                 v
Rule enabled, tested with purple-team activity and tuned
                 |
                 v
Elastic alert -> Discord SOC notification
```

1. **Define the detection objective.** Identify the behaviour, ATT&CK technique, data source and acceptable false positives.
2. **Author the Sigma rule in YAML.** Record the `logsource`, `detection` selections and condition, `tags`, `falsepositives` and severity `level`.
3. **Validate the telemetry fields.** Check the needed Elastic fields in indexed events, for example `event.code`, `source.ip`, `url.original` and `process.command_line`.
4. **Convert for Elastic Security.** Translate Sigma selections and conditions into an Elastic Security query rule. For repeated activity, create a threshold rule with the appropriate grouping field, time window and count/cardinality requirement.
5. **Configure execution and enrichment.** Assign the data view, schedule, look-back period, risk score, severity and ATT&CK mapping. The deployed values are retained in the YAML header comments.
6. **Validate and tune.** Purple-team tests confirm that the intended behaviour is ingested, matched and alerted on. Tune filters and thresholds only when supported by evidence.

## Sigma YAML to Elastic Security mapping

| Sigma YAML element | Purpose in the source rule | Elastic Security equivalent |
|---|---|---|
| `logsource` | Technology and log channel expected | Target data view/index and normalized fields |
| `detection.selection` | Event fields and values that identify activity | KQL/EQL query clauses or filter conditions |
| `detection.condition` | Boolean logic joining selections and filters | Detection-rule query expression |
| `correlation` | Grouped activity, time span and count/cardinality | Threshold rule group-by, time window and threshold |
| `level` | Analyst-facing severity | Elastic severity and risk score |
| `tags` | ATT&CK and lab context | ATT&CK technique/tactic mapping and rule tags |
| `falsepositives` | Known benign explanations | Triage guidance and future tuning context |

## Example: password spraying

The password-spraying rule begins as a Sigma YAML selection for failed Windows logons. It requires an observable source IP and excludes loopback addresses:

```yaml
detection:
  selection:
    event.code: '4625'
    source.ip|exists: true
  filter_local:
    source.ip:
    - 127.0.0.1
    - ::1
  condition: selection and not filter_local
```

Its second YAML document adds Sigma correlation logic:

```yaml
correlation:
  type: value_count
  group-by:
  - source.ip
  timespan: 5m
  condition:
    gte: 5
    field: winlog.event_data.TargetUserName
```

After conversion, Elastic Security evaluates failed logons over five minutes, groups them by `source.ip` and alerts when one source targets at least five distinct usernames. This distinguishes password spraying from a small number of failures against one account.

## Rule categories in this range

The converted rules cover firewall and Suricata activity, Cowrie honeypot interactions, web scanning, Active Directory authentication and account changes, deception assets, and Windows persistence or defence-evasion activity.

- **Single-event/query rules** alert when one event meets the rule condition, such as a successful Cowrie login, use of the `svc_backup` honeytoken or a cleared Windows event log.
- **Threshold rules** alert on a pattern of related events in a five-minute window, such as a port scan, repeated SSH password guessing, web enumeration, brute force or password spraying.

Most rules execute every minute. The Suricata IPS rule executes every two minutes. The deployed Elastic configuration, including the enabled state, is recorded in each YAML file's opening comment.

## Operational notes

- The YAML files are the version-controlled source of detection logic; Elastic Security runs the converted query and threshold rules.
- Sigma conversion is not a substitute for field validation. A rule must be checked against the Elastic Common Schema (ECS) fields produced by the integrations in this range.
- A successful test must produce both telemetry and the expected alert before the rule is counted as detection coverage.
- The disabled Cowrie SSH-tunnel rule remains documented but should not be enabled until its event mapping is verified in Elastic.

## Validation

Run the following command from the repository root to validate the committed Sigma files:

```bash
sigma check detection-rules/*.yml
```

The current rule set parses with no rule or condition errors. Sigma advisory findings related to lab-specific tags, quoted numeric event IDs and ATT&CK-tag taxonomy should be reviewed before publishing the rules to a shared upstream collection.
