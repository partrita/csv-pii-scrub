# csv-pii-scrub scan report

`csv-pii-scrub` 0.2.0 — **51 findings** across **2 files** (14 records, 102 values scanned)

## Per file

| File | Kind | Records | Values | Findings |
|---|---|---:|---:|---:|
| `examples/sample_users.csv` | csv | 8 | 64 | 31 |
| `examples/sample_events.jsonl` | jsonl | 6 | 38 | 20 |

## Findings by rule

| Rule | Severity | Findings |
|---|---|---:|
| `email` | medium | 11 |
| `phone` | medium | 11 |
| `kr_rrn` | high | 6 |
| `card` | high | 5 |
| `ipv4` | low | 10 |
| `api_key` | high | 8 |

## Findings

| File | Line | Location | Rule | Masked preview |
|---|---:|---|---|---|
| `examples/sample_users.csv` | 2 | `email` | `email` | `m***@e***.com` |
| `examples/sample_users.csv` | 2 | `phone` | `phone` | `***-****-5678` |
| `examples/sample_users.csv` | 2 | `resident_id` | `kr_rrn` | `******-*******` |
| `examples/sample_users.csv` | 2 | `card` | `card` | `****-****-****-0366` |
| `examples/sample_users.csv` | 2 | `last_ip` | `ipv4` | `203.0.***.***` |
| `examples/sample_users.csv` | 3 | `email` | `email` | `j***@e***.org` |
| `examples/sample_users.csv` | 3 | `phone` | `phone` | `+** **-****-5432` |
| `examples/sample_users.csv` | 3 | `resident_id` | `kr_rrn` | `******-*******` |
| `examples/sample_users.csv` | 3 | `card` | `card` | `**** **** **** 1111` |
| `examples/sample_users.csv` | 3 | `last_ip` | `ipv4` | `198.51.***.***` |
| `examples/sample_users.csv` | 4 | `email` | `email` | `h***@m***.e***.c***.kr` |
| `examples/sample_users.csv` | 4 | `phone` | `phone` | `**-***-0199` |
| `examples/sample_users.csv` | 4 | `resident_id` | `kr_rrn` | `******-*******` |
| `examples/sample_users.csv` | 4 | `card` | `card` | `****-******-*0005` |
| `examples/sample_users.csv` | 4 | `last_ip` | `ipv4` | `10.20.***.***` |
| `examples/sample_users.csv` | 6 | `email` | `email` | `j***@e***.net` |
| `examples/sample_users.csv` | 6 | `phone` | `phone` | `***-***-4567` |
| `examples/sample_users.csv` | 6 | `last_ip` | `ipv4` | `192.0.***.***` |
| `examples/sample_users.csv` | 6 | `notes` | `phone` | `***-****-5678` |
| `examples/sample_users.csv` | 6 | `notes` | `email` | `j***@e***.net` |
| `examples/sample_users.csv` | 7 | `email` | `email` | `k***@e***.com` |
| `examples/sample_users.csv` | 7 | `phone` | `phone` | `*** **** 3333` |
| `examples/sample_users.csv` | 7 | `resident_id` | `kr_rrn` | `******-*******` |
| `examples/sample_users.csv` | 7 | `last_ip` | `ipv4` | `203.0.***.***` |
| `examples/sample_users.csv` | 7 | `notes` | `api_key` | `sk-***abcd` |
| `examples/sample_users.csv` | 7 | `notes` | `api_key` | `AKI***MPLE` |
| `examples/sample_users.csv` | 9 | `email` | `email` | `d***@e***.com` |
| `examples/sample_users.csv` | 9 | `phone` | `phone` | `***-****-6666` |
| `examples/sample_users.csv` | 9 | `resident_id` | `kr_rrn` | `******-*******` |
| `examples/sample_users.csv` | 9 | `card` | `card` | `************4444` |
| `examples/sample_users.csv` | 9 | `last_ip` | `ipv4` | `192.0.***.***` |
| `examples/sample_events.jsonl` | 1 | `user.email` | `email` | `m***@e***.com` |
| `examples/sample_events.jsonl` | 1 | `user.phone` | `phone` | `***-****-5678` |
| `examples/sample_events.jsonl` | 1 | `ip` | `ipv4` | `203.0.***.***` |
| `examples/sample_events.jsonl` | 2 | `user.email` | `email` | `j***@e***.org` |
| `examples/sample_events.jsonl` | 2 | `meta.api_key` | `api_key` | `sk-***abcd` |
| `examples/sample_events.jsonl` | 2 | `note` | `phone` | `**-***-0199` |
| `examples/sample_events.jsonl` | 2 | `ip` | `ipv4` | `198.51.***.***` |
| `examples/sample_events.jsonl` | 3 | `user.email` | `email` | `h***@m***.e***.c***.kr` |
| `examples/sample_events.jsonl` | 3 | `user.profile.resident_id` | `kr_rrn` | `******-*******` |
| `examples/sample_events.jsonl` | 3 | `user.profile.card` | `card` | `****-****-****-0366` |
| `examples/sample_events.jsonl` | 3 | `user.profile.phones[0]` | `phone` | `***-****-5432` |
| `examples/sample_events.jsonl` | 3 | `user.profile.phones[1]` | `phone` | `***-***-4567` |
| `examples/sample_events.jsonl` | 3 | `ip` | `ipv4` | `10.20.***.***` |
| `examples/sample_events.jsonl` | 4 | `actor.ip` | `ipv4` | `192.0.***.***` |
| `examples/sample_events.jsonl` | 4 | `details[0].text` | `api_key` | `AKI***MPLE` |
| `examples/sample_events.jsonl` | 4 | `details[0].text` | `api_key` | `ghp***wxyz` |
| `examples/sample_events.jsonl` | 4 | `details[0].text` | `api_key` | `xox***UvWx` |
| `examples/sample_events.jsonl` | 5 | `user.email` | `email` | `c***@e***.com` |
| `examples/sample_events.jsonl` | 5 | `meta.google_api_key` | `api_key` | `AIz***stuv` |
| `examples/sample_events.jsonl` | 5 | `meta.billing_key` | `api_key` | `sk_***7890` |

<sub>Previews are masked — raw values are never included in this report.</sub>
