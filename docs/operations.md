# Local monitoring

Open **Audit ledger** in the console to see the latest verified chain head and validator status. Four responding validators is healthy. Three can still certify new events. Fewer than three pauses new PDF releases until quorum returns. The console distinguishes a failed status request from a verified snapshot with unavailable validators.

| Path | Response |
| --- | --- |
| `/healthz` | HTTP 200 when the process is serving requests. |
| `/readyz` | HTTP 200 after a snapshot reports a read quorum. HTTP 503 when fewer than three respond or a valid snapshot cannot be fetched. |
| `/metrics` | Prometheus text exposition with the last observation from this scrape and commit request counters for the current process. |

The local console exposes the endpoints at `http://127.0.0.1:4317`. In the [container deployment](containers.md), scrape the relay on its private service address. If operating the [split-host deployment](airgap.md), allow the enclave collector to reach only the required relay listener.

```sh
curl -fsS http://127.0.0.1:4317/readyz
curl -fsS http://127.0.0.1:4317/metrics
```

![The Aegis Audit ledger showing four healthy validators and two certified records](audit-ledger.png)

## Metrics

| Metric | Meaning |
| --- | --- |
| `aegis_ledger_snapshot_success` | `1` when the scrape obtained a valid snapshot. A valid snapshot can report insufficient quorum. |
| `aegis_ledger_read_quorum` | `1` when at least three replicas respond. Missing when the snapshot fails. |
| `aegis_validator_online{validator}` | Reachability by configured validator ID. The replica height series is present for responding validators. |
| `aegis_ledger_certified_blocks` | Observed certified history length, published when read quorum is available. |
| `aegis_decryption_commit_requests_total{outcome}` | Requests certified or rejected by this service. An idempotent retry can return an existing certificate and increase the request counter without adding a new block. |

An operator can query `aegis_ledger_read_quorum == 0` for a confirmed loss of quorum or `aegis_ledger_snapshot_success == 0` when the collector reaches the exporter but the exporter cannot obtain a snapshot. Prometheus's built-in `up` series reports collector reachability to the exporter. [Prometheus exposition format](https://prometheus.io/docs/instrumenting/exposition_formats/)

The exporter omits filenames, keys, IDs of recipients or sessions, and document digests. Exposed counts and validator state still describe enclave activity. Keep the metrics listener and collector inside the enclave.

## Guided demo and operational issuers

The one-command native demo and the Compose demonstration enable the synthetic workflow. A separately provisioned issuer still supports manual distribution. Its guided demo is disabled unless the operator explicitly sets `AEGIS_GUIDED_DEMO=1` when starting that issuer console.
