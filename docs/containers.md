# Offline container deployment

The Compose stack runs a synthetic issuer console, a relay, and four validators with independent durable volumes on one workstation. It uses the official Node.js 24 LTS container image and optionally collects time series in Prometheus 3.13 LTS. The Dockerfile pins the Node image by digest and verifies the published SHA-256 of the Prometheus release archive during the build. [Docker Compose networking](https://docs.docker.com/compose/how-tos/networking/) · [Official Node image](https://hub.docker.com/_/node) · [Prometheus 3.13.6 release](https://github.com/prometheus/prometheus/releases/tag/v3.13.6)

This layout is for local evaluation. A host administrator controls its containers and all signing volumes. For independent trust domains, use the [split-host deployment](airgap.md).

## Build and transfer

Use Docker Engine 28 or later with the Docker Compose plugin. Build on a connected machine for the same CPU architecture as the air-gapped host. The optional monitoring collector supports Linux ARM64 and AMD64.

For the application alone, stage the image on the connected workstation.

```sh
docker compose build provision
docker image save -o aegis-provenance-images.tar aegis-provenance:local
sha256sum aegis-provenance-images.tar > aegis-provenance-images.tar.sha256
```

For the application and the collector, use these staging commands instead.

```sh
docker compose --profile monitoring build
docker image save -o aegis-provenance-images.tar aegis-provenance:local aegis-prometheus:local
sha256sum aegis-provenance-images.tar > aegis-provenance-images.tar.sha256
```

Transfer the Compose source checkout, image archive, and checksum on approved media. Verify the archive in the isolated environment against the staged checksum. On macOS, use `shasum -a 256` wherever the examples use `sha256sum`.

```sh
sha256sum -c aegis-provenance-images.tar.sha256
docker image load -i aegis-provenance-images.tar
docker compose up -d --wait --no-build --pull never
```

To start with the collector, run `docker compose --profile monitoring up -d --wait --no-build --pull never`. Start in a compatible Compose checkout and keep the project name stable across restarts. Each service has pull policy `never`. The startup command also disables builds, so the isolated machine uses the loaded images.

## Run and inspect

Open [the console](http://127.0.0.1:4317/) and select **Run live demo**. If the native console is already running, set `AEGIS_PORT` to a different port before starting the stack and open the corresponding loopback URL.

The console is the only port published to the host and it binds to loopback. The ledger and service networks are internal. The console's host-facing bridge has IPv4 masquerading disabled. The relay, validators, and optional Prometheus collector have no published ports. The one-shot provisioning job runs without network access. After it creates or verifies the pinned trust root, each runtime service mounts only the signing state it needs.

Query the optional collector from inside the container.

```sh
docker compose --profile monitoring exec -T prometheus \
  promtool query instant http://127.0.0.1:9090 'aegis_ledger_read_quorum'
```

The [operations guide](operations.md) describes readiness and metrics. To verify live certification, validator loss, and recovery, run the integration smoke test in a disposable project with monitoring enabled. It writes two synthetic decryption records and temporarily stops validators.

```sh
node deploy/smoke.mjs
```

Stop the stack with `docker compose --profile monitoring down` to keep its named volumes. Keep the issuer, coordinator, validator, and trust volumes together across restarts. If the trust manifest or a pinned key is missing or inconsistent, provisioning stops rather than replacing that history. Use a fresh Compose project name to create an independent test ledger.
