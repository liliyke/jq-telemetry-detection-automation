# jq Telemetry, Detection & Automation

50 `jq` recipes for security work. `jq` is the right tool whenever you have JSON logs — Suricata `eve.json`, AWS CloudTrail, Kubernetes audit, Defender XDR alerts, Sysmon's JSON exports, k8s logs, Falco. Each recipe is a one-liner or short script, with sample input and sample output.

Sections:
- **Telemetry** (1–20) — read, filter, project, group, transform JSON.
- **Detection** (21–35) — Suricata alerts, CloudTrail IAM, k8s audit, Sysmon, GuardDuty, beacon and DGA patterns.
- **Automation** (36–50) — wrap into pipelines, fan out to multiple files, ship to SIEMs, generate reports.

Tested with `jq 1.6` and `jq 1.7`.

---

## Table of contents

| # | Recipe |
|---|---|
| 1 | [Pretty-print JSON](#1-pretty-print-json) |
| 2 | [Print one field](#2-print-one-field) |
| 3 | [Print multiple fields](#3-print-multiple-fields) |
| 4 | [Filter by condition](#4-filter-by-condition) |
| 5 | [Compact output mode](#5-compact-output-mode) |
| 6 | [Read NDJSON (one JSON per line)](#6-read-ndjson-one-json-per-line) |
| 7 | [Fetch JSON from a URL](#7-fetch-json-from-a-url) |
| 8 | [Sort objects by a field](#8-sort-objects-by-a-field) |
| 9 | [Group by a field](#9-group-by-a-field) |
| 10 | [Map / transform structure](#10-map--transform-structure) |
| 11 | [Walk nested arrays](#11-walk-nested-arrays) |
| 12 | [Extract from deeply-nested objects](#12-extract-from-deeply-nested-objects) |
| 13 | [Convert JSON to TSV](#13-convert-json-to-tsv) |
| 14 | [Convert JSON to CSV](#14-convert-json-to-csv) |
| 15 | [Combine multiple JSON files](#15-combine-multiple-json-files) |
| 16 | [Slurp inputs into a single array](#16-slurp-inputs-into-a-single-array) |
| 17 | [Use shell variables with --arg](#17-use-shell-variables-with--arg) |
| 18 | [Pass JSON arg with --argjson](#18-pass-json-arg-with--argjson) |
| 19 | [Recursive descent with ..](#19-recursive-descent-with-) |
| 20 | [walk function for deep transforms](#20-walk-function-for-deep-transforms) |
| 21 | [Suricata eve.json — alerts only](#21-suricata-evejson--alerts-only) |
| 22 | [Suricata HTTP requests with status](#22-suricata-http-requests-with-status) |
| 23 | [CloudTrail — failed console logins](#23-cloudtrail--failed-console-logins) |
| 24 | [CloudTrail — IAM user creation](#24-cloudtrail--iam-user-creation) |
| 25 | [CloudTrail — sourceIPAddress top counts](#25-cloudtrail--sourceipaddress-top-counts) |
| 26 | [Kubernetes audit — secret access](#26-kubernetes-audit--secret-access) |
| 27 | [Kubernetes audit — privileged container](#27-kubernetes-audit--privileged-container) |
| 28 | [Sysmon JSON — LSASS access](#28-sysmon-json--lsass-access) |
| 29 | [Defender XDR alerts filter](#29-defender-xdr-alerts-filter) |
| 30 | [AWS GuardDuty findings filter](#30-aws-guardduty-findings-filter) |
| 31 | [Office 365 audit — mailbox forwarding](#31-office-365-audit--mailbox-forwarding) |
| 32 | [Failed SSH from journald JSON](#32-failed-ssh-from-journald-json) |
| 33 | [DNS — high-entropy subdomain candidates](#33-dns--high-entropy-subdomain-candidates) |
| 34 | [Process tree from Sysmon JSON](#34-process-tree-from-sysmon-json) |
| 35 | [Cross-event correlation](#35-cross-event-correlation) |
| 36 | [Pipeline to a webhook](#36-pipeline-to-a-webhook) |
| 37 | [Wrap in shell loop](#37-wrap-in-shell-loop) |
| 38 | [Format for Splunk HEC](#38-format-for-splunk-hec) |
| 39 | [Split JSONL into smaller files](#39-split-jsonl-into-smaller-files) |
| 40 | [Reduce / fold over inputs](#40-reduce--fold-over-inputs) |
| 41 | [Stream a huge JSON file](#41-stream-a-huge-json-file) |
| 42 | [Inputs / input for sequential reads](#42-inputs--input-for-sequential-reads) |
| 43 | [Daily summary via cron](#43-daily-summary-via-cron) |
| 44 | [jq inside Logstash filter](#44-jq-inside-logstash-filter) |
| 45 | [jq inside an awk pipeline](#45-jq-inside-an-awk-pipeline) |
| 46 | [Test a jq filter](#46-test-a-jq-filter) |
| 47 | [Update JSON in place (with a temp file)](#47-update-json-in-place-with-a-temp-file) |
| 48 | [Generate IOCs from threat-intel JSON](#48-generate-iocs-from-threat-intel-json) |
| 49 | [Pretty-print error responses](#49-pretty-print-error-responses) |
| 50 | [Composed detection + enrichment pipeline](#50-composed-detection--enrichment-pipeline) |

---

## Telemetry

### 1. Pretty-print JSON

```bash
cat event.json | jq .
```

**Sample input (`event.json`):**
```json
{"user":"jdoe","source":{"ip":"10.0.4.27"}}
```

**Sample output:**
```json
{
  "user": "jdoe",
  "source": {
    "ip": "10.0.4.27"
  }
}
```

**Tuning:** add `--tab` for tab-indentation, `--indent 4` for four-space.

---

### 2. Print one field

```bash
jq '.user' event.json
```

**Sample output:**
```
"jdoe"
```

Or quoted-string strip:

```bash
jq -r '.user' event.json
# jdoe
```

**Tuning:** `-r` (raw) is what you want 90% of the time — strips JSON quotes so the output is shell-friendly.

---

### 3. Print multiple fields

```bash
jq -r '"\(.user) \(.source.ip) \(.event.outcome)"' auth.ndjson
```

**Sample output:**
```
jdoe 10.0.4.27 success
admin 185.220.101.34 failure
```

**Tuning:** `\(expr)` is string interpolation; commas would print on separate lines.

---

### 4. Filter by condition

```bash
jq 'select(.event.outcome == "failure")' auth.ndjson
```

**Sample output:**
```json
{"user":"admin","source":{"ip":"185.220.101.34"},"event":{"outcome":"failure"}}
```

**Tuning:** combine with logical operators: `select(.event.outcome=="failure" and .source.ip != "10.0.0.1")`.

---

### 5. Compact output mode

```bash
jq -c '.user, .source.ip' auth.ndjson
```

**Sample output (one object per line):**
```
"admin"
"185.220.101.34"
```

**Tuning:** `-c` is essential for piping NDJSON between commands. Without it the multi-line output breaks downstream tools.

---

### 6. Read NDJSON (one JSON per line)

```bash
jq -c '.' < auth.ndjson | head
```

**Tuning:** jq reads NDJSON natively; no flag needed. Each line is parsed as a separate input.

---

### 7. Fetch JSON from a URL

```bash
curl -s https://api.example.com/alerts | jq '.[] | select(.severity=="high")'
```

**Tuning:** for auth, set `--header "Authorization: Bearer $TOKEN"` on curl. jq reads stdin.

---

### 8. Sort objects by a field

```bash
jq -s 'sort_by(.timestamp) | .[]' < auth.ndjson | jq -c .
```

**Tuning:** `-s` (slurp) reads all inputs into one array. Sorting requires it. For descending: `sort_by(.timestamp) | reverse`.

---

### 9. Group by a field

```bash
jq -s 'group_by(.source.ip) | map({ip: .[0].source.ip, count: length})' auth.ndjson
```

**Sample output:**
```json
[
  {"ip": "10.0.4.27", "count": 1},
  {"ip": "185.220.101.34", "count": 1}
]
```

**Tuning:** for very large inputs, slurping into memory can be expensive — see #40 for streaming group-by.

---

### 10. Map / transform structure

```bash
jq -c '{ts: ."@timestamp", who: .user, ip: .source.ip}' auth.ndjson
```

**Sample input:**
```json
{"@timestamp":"2026-05-23T09:11:09Z","user":"jdoe","source":{"ip":"10.0.4.27"}}
```

**Sample output:**
```
{"ts":"2026-05-23T09:11:09Z","who":"jdoe","ip":"10.0.4.27"}
```

**Tuning:** when projecting fields with weird characters (`@timestamp`, `kubernetes.io/...`), wrap them in quotes: `."@timestamp"`.

---

### 11. Walk nested arrays

```bash
jq -c '.records[] | select(.eventName=="ConsoleLogin")' cloudtrail.json
```

**Sample input:**
```json
{"records":[{"eventName":"CreateUser"},{"eventName":"ConsoleLogin"}]}
```

**Sample output:**
```
{"eventName":"ConsoleLogin"}
```

**Tuning:** `[]` unwraps an array. Combine with `select()` to filter.

---

### 12. Extract from deeply-nested objects

```bash
jq -r '.spec.containers[].image' pod.json
```

**Sample input:**
```json
{"spec":{"containers":[{"image":"nginx:1.25"},{"image":"redis:7"}]}}
```

**Sample output:**
```
nginx:1.25
redis:7
```

**Tuning:** use `..|.image?` to find `image` anywhere in the structure regardless of nesting.

---

### 13. Convert JSON to TSV

```bash
jq -r '[."@timestamp", .user, .source.ip] | @tsv' auth.ndjson
```

**Sample output:**
```
2026-05-23T09:11:09Z  jdoe  10.0.4.27
```

**Tuning:** `@tsv` escapes embedded tabs. Pair with `column -t -s $'\t'` for aligned display.

---

### 14. Convert JSON to CSV

```bash
jq -r '[."@timestamp", .user, .source.ip] | @csv' auth.ndjson
```

**Sample output:**
```
"2026-05-23T09:11:09Z","jdoe","10.0.4.27"
```

**Tuning:** `@csv` quotes everything, including numbers. For unquoted numbers, `@tsv` then convert with `tr '\t' ','`.

---

### 15. Combine multiple JSON files

```bash
jq -s 'add' file1.json file2.json
```

**Sample inputs:** two JSON arrays.

**Sample output:** their concatenation.

**Tuning:** `-s` slurps each file's contents into an array element; `add` reduces by `+`. Works for arrays of objects.

---

### 16. Slurp inputs into a single array

```bash
jq -s '.' < ndjson_file
```

Turns NDJSON into one JSON array.

**Sample input (`ndjson_file`):**
```
{"a":1}
{"a":2}
```

**Sample output:**
```json
[
  {"a": 1},
  {"a": 2}
]
```

**Tuning:** opposite direction: `jq -c '.[]' < array_file` turns a JSON array into NDJSON.

---

### 17. Use shell variables with --arg

```bash
USER=jdoe
jq --arg u "$USER" 'select(.user == $u)' auth.ndjson
```

**Tuning:** `--arg` always treats the value as a string. For numeric or boolean values use `--argjson`.

---

### 18. Pass JSON arg with --argjson

```bash
jq --argjson threshold 10 'select(.count > $threshold)' counts.ndjson
```

**Tuning:** `--argjson` parses the value as JSON — useful for passing complex objects: `--argjson scopes '["a","b"]'`.

---

### 19. Recursive descent with ..

```bash
jq -r '.. | objects | select(has("ip")) | .ip' cloudtrail.json
```

**Sample input:** a deeply-nested CloudTrail event with `ip` fields at multiple levels.

**Sample output:** every IP, regardless of where it appears in the structure.

**Tuning:** `..` is the recursive-descent operator. Powerful but slow on big structures — use only when you genuinely don't know the path.

---

### 20. walk function for deep transforms

```bash
jq 'walk(if type=="string" then ascii_downcase else . end)' messy.json
```

**Tuning:** `walk` applies a function to every node in the tree. Common uses: lowercase all string values, redact sensitive fields, transform timestamps.

---

## Detection

### 21. Suricata eve.json — alerts only

```bash
jq -c 'select(.event_type=="alert" and .alert.severity<=2) | {ts:.timestamp, src:.src_ip, dst:.dest_ip, sig:.alert.signature}' eve.json
```

**Sample output:**
```jsonl
{"ts":"2026-05-23T09:11:09Z","src":"10.0.4.27","dst":"8.8.8.8","sig":"ET MALWARE Suspicious DNS Query"}
```

**Tuning:** for HTTP-only hunting use `select(.event_type=="http")` and pull `.http.hostname`, `.http.url`, `.http.http_user_agent`.

---

### 22. Suricata HTTP requests with status

```bash
jq -c 'select(.event_type=="http" and .http.status >= 400) | {ts:.timestamp, src:.src_ip, host:.http.hostname, url:.http.url, status:.http.status}' eve.json
```

**Sample output:**
```jsonl
{"ts":"2026-05-23T09:11:09Z","src":"10.0.4.27","host":"victim.example.com","url":"/admin","status":401}
```

**Tuning:** combine with `select(.http.length > 1000000)` for large-response detection — common in data-exfil staging.

---

### 23. CloudTrail — failed console logins

```bash
jq -c '.Records[] | select(.eventName=="ConsoleLogin" and .errorMessage) | {ts:.eventTime, user:.userIdentity.arn, ip:.sourceIPAddress, err:.errorMessage}' cloudtrail.json
```

**Sample output:**
```jsonl
{"ts":"2026-05-23T09:11:09Z","user":"arn:aws:iam::123:user/jdoe","ip":"185.220.101.34","err":"Failed authentication"}
```

**Tuning:** group by `sourceIPAddress` to find spray sources: `... | group_by(.ip) | map({ip:.[0].ip, count:length})`.

---

### 24. CloudTrail — IAM user creation

```bash
jq -c '.Records[] | select(.eventSource=="iam.amazonaws.com" and .eventName=="CreateUser") | {ts:.eventTime, actor:.userIdentity.userName, new_user:.requestParameters.userName}' cloudtrail.json
```

**Sample output:**
```jsonl
{"ts":"2026-05-23T09:11:09Z","actor":"ci-deployer","new_user":"ci-helper-2"}
```

**Tuning:** chain with `CreateAccessKey` and `AttachUserPolicy` filters — the trio in quick succession is the persistence pattern.

---

### 25. CloudTrail — sourceIPAddress top counts

```bash
jq -s '[.[] | .Records[]?] | group_by(.sourceIPAddress) | map({ip:.[0].sourceIPAddress, count:length}) | sort_by(-.count) | .[:10]' cloudtrail-*.json
```

**Sample output:**
```json
[
  {"ip":"198.51.100.7","count":142},
  {"ip":"185.220.101.34","count":87}
]
```

**Tuning:** combine with `select(.errorMessage)` to top-N *only failures* — usually more interesting.

---

### 26. Kubernetes audit — secret access

```bash
jq -c 'select(.verb=="get" or .verb=="list") | select(.objectRef.resource=="secrets") | {ts:.stageTimestamp, user:.user.username, ns:.objectRef.namespace, name:.objectRef.name}' kube-audit.json
```

**Sample output:**
```jsonl
{"ts":"2026-05-23T09:11:09Z","user":"system:serviceaccount:default:deploy-bot","ns":"prod","name":"db-password"}
```

**Tuning:** filter by `user.username` not on your allow-list of expected service accounts.

---

### 27. Kubernetes audit — privileged container

```bash
jq -c 'select(.verb=="create" and .objectRef.resource=="pods") | select(.requestObject.spec.containers[]?.securityContext.privileged==true) | {ts:.stageTimestamp, user:.user.username, ns:.objectRef.namespace, pod:.objectRef.name}' kube-audit.json
```

**Sample output:**
```jsonl
{"ts":"2026-05-23T09:11:09Z","user":"jdoe","ns":"dev","pod":"privileged-debug"}
```

**Tuning:** add `or .securityContext.allowPrivilegeEscalation==true` for the related escalation case.

---

### 28. Sysmon JSON — LSASS access

```bash
jq -c 'select(.EventID==10) | select(.TargetImage|endswith("\\lsass.exe")) | select(.GrantedAccess | IN("0x1410","0x1010","0x1438","0x143a"))' sysmon.ndjson
```

**Sample output:**
```jsonl
{"EventID":10,"SourceImage":"C:\\Users\\public\\downloads\\update.exe","TargetImage":"C:\\Windows\\System32\\lsass.exe","GrantedAccess":"0x1410"}
```

**Tuning:** add a `select(.SourceImage | inside(["MsMpEng","MsSense","WmiPrvSE"]) | not)` to exclude benign callers.

---

### 29. Defender XDR alerts filter

```bash
jq -c '.value[] | select(.severity=="high") | {ts:.createdDateTime, title:.title, device:.deviceName, user:.relatedUser}' defender.json
```

**Tuning:** when paging through Microsoft Graph results, the response is `{"@odata.nextLink": "...", "value": [...]}`. Loop with curl + nextLink.

---

### 30. AWS GuardDuty findings filter

```bash
jq -c '.Findings[] | select(.Severity >= 7) | {ts:.UpdatedAt, type:.Type, target:.Resource.InstanceDetails.InstanceId, severity:.Severity}' guardduty.json
```

**Sample output:**
```jsonl
{"ts":"2026-05-23T09:11:09Z","type":"Recon:EC2/Portscan","target":"i-0123","severity":8}
```

**Tuning:** GuardDuty severity is 1-8.9; 7+ is HIGH. Filter on `.Type` prefix for category buckets ("CredentialAccess:", "DefenseEvasion:", etc.).

---

### 31. Office 365 audit — mailbox forwarding

```bash
jq -c 'select(.Operation=="New-InboxRule" or .Operation=="Set-InboxRule") | .Parameters | fromjson? | select(.ForwardingSmtpAddress != null) | {forward: .ForwardingSmtpAddress}' o365.ndjson
```

**Tuning:** `fromjson?` handles cases where the `Parameters` field is malformed — the `?` makes the operator silent on errors.

---

### 32. Failed SSH from journald JSON

```bash
journalctl -u sshd -o json --since "1 hour ago" | \
    jq -r 'select(.MESSAGE | test("Failed password")) | "\(.MESSAGE | capture("from (?<ip>\\S+)").ip)"' | \
    sort | uniq -c | sort -rn | head
```

**Sample output:**
```
   47 198.51.100.7
   33 185.220.101.34
```

**Tuning:** `capture()` is jq's named-group regex — much cleaner than `match` + index access.

---

### 33. DNS — high-entropy subdomain candidates

```bash
# entropy in shell; jq filters to long labels first
jq -r 'select(.qtype_name=="TXT") | .query' eve.json | \
    awk -F. '{print $1}' | \
    awk 'length>=12' | head -100
```

**Tuning:** jq doesn't have a Shannon entropy function. Either pipe through a small Python helper, or score externally and inject back.

---

### 34. Process tree from Sysmon JSON

```bash
jq -c 'select(.EventID==1) | {ts:.UtcTime, parent:.ParentImage, child:.Image, cmd:.CommandLine}' sysmon.ndjson | \
    jq -c 'select(.parent|endswith("WINWORD.EXE")) | select(.child|endswith("powershell.exe"))'
```

**Tuning:** for richer parent-child tree analysis, slurp + group by `ParentProcessGuid` instead.

---

### 35. Cross-event correlation

```bash
# Find user IDs that appear in both successful 4624 logons AND 4625 failures within the same hour
jq -s '
    group_by(.user)
    | map({
        user: .[0].user,
        successes: (map(select(.EventID==4624)) | length),
        failures:  (map(select(.EventID==4625)) | length)
    })
    | map(select(.successes > 0 and .failures > 0))
' security.ndjson
```

**Tuning:** beyond a few thousand events, slurp+group is slow — fall back to a SQL or Python pipeline.

---

## Automation

### 36. Pipeline to a webhook

```bash
jq -c '.Records[] | select(.eventName=="CreateUser")' cloudtrail.json | \
    while read -r evt; do
        curl -s -X POST "$SLACK_WEBHOOK" \
             -H "Content-Type: application/json" \
             -d "{\"text\":\"AWS IAM user created: $(echo "$evt" | jq -r .requestParameters.userName)\"}"
    done
```

**Tuning:** `read -r` preserves backslashes in JSON. Always use it.

---

### 37. Wrap in shell loop

```bash
for f in cloudtrail-*.json.gz; do
    zcat "$f" | jq -c '.Records[] | select(.eventName=="CreateUser")'
done
```

**Tuning:** for parallelism, swap to `parallel`: `parallel -j 4 'zcat {} | jq ...' ::: cloudtrail-*.json.gz`.

---

### 38. Format for Splunk HEC

```bash
jq -c '{event: ., sourcetype: "cloudtrail"}' < events.ndjson | \
    curl -s "$SPLUNK_HEC_URL" \
         -H "Authorization: Splunk $TOKEN" \
         -H "Content-Type: application/json" \
         --data-binary @-
```

**Tuning:** HEC accepts NDJSON natively — concatenated `{event: ...}\n` objects ingest as a batch.

---

### 39. Split JSONL into smaller files

```bash
split -l 10000 huge.ndjson chunk_ --additional-suffix=.ndjson
```

(Not jq, but the typical preamble. Then process each chunk with jq in parallel.)

```bash
parallel -j 8 'jq -c "select(.event.outcome==\"failure\")" {} > {}.failures' ::: chunk_*.ndjson
cat chunk_*.ndjson.failures > all_failures.ndjson
```

**Tuning:** split with `--filter='jq -c "..." > $FILE.out'` to avoid intermediate files entirely.

---

### 40. Reduce / fold over inputs

```bash
jq -s 'reduce .[] as $e ({"count":0, "users":[]}; .count += 1 | .users += [$e.user] | .users = (.users|unique))' events.ndjson
```

**Sample output:**
```json
{"count":47,"users":["admin","jdoe","root"]}
```

**Tuning:** `reduce` is the right tool when you need to maintain state across inputs without slurping everything into one array.

---

### 41. Stream a huge JSON file

```bash
jq -cn --stream 'fromstream(1|truncate_stream(inputs)) | select(.event_type=="alert")' huge_eve.json
```

**Tuning:** `--stream` parses without loading the full file. Slower per event but memory-bounded — essential for multi-GB files.

---

### 42. Inputs / input for sequential reads

```bash
jq -n 'inputs | select(.severity == "high") | .id' alerts.ndjson
```

**Tuning:** `-n` says "don't auto-read input." `inputs` then becomes available — a generator over remaining inputs. Useful for ad-hoc loops.

---

### 43. Daily summary via cron

`/etc/cron.daily/jq-summary.sh`:

```bash
#!/usr/bin/env bash
LOG=/var/log/auth.ndjson
zcat "$LOG.gz" | jq -r '
    select(.event.outcome=="failure")
    | .source.ip' | sort | uniq -c | sort -rn | head | \
mail -s "Daily auth failure summary $(date -I)" soc@yourdomain.com
```

**Tuning:** for HTML body: pipe through `pandoc` or a tiny markdown→html step before `mail`.

---

### 44. jq inside Logstash filter

```ruby
# logstash.conf
filter {
    if [type] == "cloudtrail" {
        exec {
            command => ["jq", "-c", ".Records[]?"]
            stdin => "%{[message]}"
            target => "[json_split]"
        }
    }
}
```

**Tuning:** for production Logstash, prefer the native `split` filter — `exec` adds per-event subprocess overhead.

---

### 45. jq inside an awk pipeline

```bash
awk '/Failed password/ {print "{\"event\":\"sshd_failed\",\"line\":\""$0"\"}"}' /var/log/auth.log | \
    jq -c '. + {ts: now | todate}'
```

**Tuning:** `now | todate` adds an ISO timestamp. For source-time, parse the line in awk and emit as a field.

---

### 46. Test a jq filter

```bash
echo '{"user":"jdoe","event":{"outcome":"failure"}}' | jq 'select(.event.outcome=="failure") | .user'
```

**Tuning:** for big complex filters, save them as `.jq` files and use `jq -f filter.jq`. Comments (with `#`) are supported in files.

---

### 47. Update JSON in place (with a temp file)

jq doesn't support `-i`, but you can roll your own:

```bash
jq '.alerts += [{"id":"new","severity":"high"}]' alerts.json > alerts.json.tmp && \
    mv alerts.json.tmp alerts.json
```

**Tuning:** `sponge` from `moreutils` does this in one step: `jq '...' alerts.json | sponge alerts.json`.

---

### 48. Generate IOCs from threat-intel JSON

```bash
jq -r '.indicators[] | select(.type=="ipv4-addr") | .value' threat_feed.json > bad_ips.txt
jq -r '.indicators[] | select(.type=="domain") | .value' threat_feed.json > bad_domains.txt
jq -r '.indicators[] | select(.type=="file-hash" and .hash_algorithm=="SHA-256") | .value' threat_feed.json > bad_hashes.txt
```

**Tuning:** for STIX 2.x feeds, walk `.objects[]` instead of `.indicators[]` — field names vary across providers.

---

### 49. Pretty-print error responses

```bash
curl -s -w "\n%{http_code}\n" https://api.example.com/alerts | \
    sed -E 's/^[0-9]+$//' | jq .
```

**Tuning:** when API returns plaintext on errors (e.g., 503 from a load balancer), `jq` will fail. Pre-filter with `head -c 1 | grep -q "{"` or similar.

---

### 50. Composed detection + enrichment pipeline

```bash
# Read CloudTrail, filter for IAM creates, enrich with country lookup, format for alert
zcat cloudtrail-*.json.gz | jq -c '
    .Records[]
    | select(.eventSource == "iam.amazonaws.com")
    | select(.eventName | IN("CreateUser", "CreateAccessKey", "AttachUserPolicy"))
    | {
        ts: .eventTime,
        actor: .userIdentity.arn,
        ip: .sourceIPAddress,
        event: .eventName,
        target: (.requestParameters.userName // .requestParameters.policyName)
    }
' | while read -r evt; do
    ip=$(echo "$evt" | jq -r .ip)
    country=$(curl -s "https://ipapi.co/$ip/country/")
    enriched=$(echo "$evt" | jq -c --arg c "$country" '. + {country: $c}')

    if [ "$country" != "US" ]; then
        echo "$enriched" | jq -c '{text: ("AWS IAM action from " + .country + ": " + .event + " by " + .actor)}' | \
            curl -s -X POST "$SLACK_WEBHOOK" -H "Content-Type: application/json" --data-binary @-
    fi
done
```

**Tuning:** for production, drop the curl-per-IP call (rate-limited by ipapi.co); pre-build a GeoIP CSV and use it as an inputlookup-style joiner instead.

---

## License

MIT. See [LICENSE](LICENSE).
