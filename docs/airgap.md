# Air-gapped deployment

Aegis needs a compatible Node.js runtime, a browser, local storage, and a private LAN for the split-host mode. Transfer the release archive and a trusted runtime to the enclave using approved media. The distributed deployment assumes the LAN can connect the workstations, relay, and validator hosts inside the air gap.

## One workstation

Run `node server.mjs` and visit `http://127.0.0.1:4317`. The first launch creates the synthetic authority and four validator keys under `.aegis/`. The consoles use ports `4317` and `4321` through `4324`. Set `PORT` or `AEGIS_VALIDATOR_BASE_PORT` to change those values. Stop the console with Ctrl+C to stop the managed validator processes. Keep the state directory and the same browser profile for repeat use. Use a separate empty `AEGIS_STATE` directory for a separate demo network.

The [Compose deployment](containers.md) provides a packaged single-host option with persistent role volumes and a private bridge network. Both quickstarts share a single machine and administrator. Use the following separate-host configuration where the deployment must withstand the compromise of one administrator.

## Independent validator hosts

Run provisioning with a different administrator and protected state directory for each role. The following commands are examples. Replace paths and IP addresses with enclave values.

```sh
# Issuing workstation
node scripts/network.mjs issuer /srv/aegis/issuer 'Enclave Issuing Authority'

# Coordinator host
node scripts/network.mjs key /srv/aegis/coordinator coordinator

# Run this on validator 1. Repeat on hosts 2, 3, and 4 with their own ID and label.
node scripts/network.mjs key /srv/aegis/validator validator-1=Harbor
```

Transfer only the issuer's `issuer-public.json` and each role's `public-key.json` to the provisioning station. Label the copies by role. Compose and independently distribute a copy of the trust manifest to each workstation and validator. Compare its printed network ID through the existing trusted channel.

```sh
node scripts/network.mjs manifest trust-manifest.json issuer-public.json \
  coordinator-pub.json validator-1-pub.json validator-2-pub.json \
  validator-3-pub.json validator-4-pub.json
```

On each validator host, substitute its own ID and private enclave address. Its state must use a persistent local filesystem supporting durable file sync and atomic hard links.

```sh
node ledger/validator.mjs /srv/aegis/trust-manifest.json validator-1 \
  /srv/aegis/validator 4321 10.42.0.11
```

Run exactly one active coordinator against the durable coordinator directory. Allow its traffic to the validators and allow the authorized workstation gateways to reach the relay. Use firewall allowlists and enclave-managed TLS or an authenticated private transport if the internal network is shared or untrusted. Ledger signatures provide integrity and authenticity of evidence. Transport protection provides confidentiality of metadata and protects access to the relay.

```sh
AEGIS_MANIFEST=/srv/aegis/trust-manifest.json \
AEGIS_STATE=/srv/aegis/coordinator \
AEGIS_RELAY_HOST=10.42.0.10 PORT=4320 \
AEGIS_VALIDATOR_URLS='{"validator-1":"http://10.42.0.11:4321","validator-2":"http://10.42.0.12:4321","validator-3":"http://10.42.0.13:4321","validator-4":"http://10.42.0.14:4321"}' \
node server.mjs
```

On the issuing workstation, run the loopback console with the pinned manifest, relay URL, and issuer credential path. On recipient and investigator workstations, configure the pinned manifest and relay URL. The browser on each machine opens its own loopback console.

```sh
AEGIS_MANIFEST=/srv/aegis/trust-manifest.json \
AEGIS_RELAY=http://10.42.0.10:4320 \
AEGIS_ISSUER=/srv/aegis/issuer/issuer.json \
node server.mjs
```

Keep issuer and validator private files on their original hosts. Enroll recipients in **Distribute**, export public cards, and verify recipient fingerprints before authorizing them. Transfer encrypted packages with enclave-approved media or file sharing. Open the package as the appropriate local browser identity.

## Retention and recovery

- Back up validator signing state, including durable voting locks, and retain trusted manifests and periodic verified chain-head checkpoints separately. Keep the coordinator's pending proposal with its state. Rollback of vote state or cloning a private validator role undermines protection against double signing.
- A returning validator catches up from a verified chain prefix on the next write. Keep its original private key and vote state. A geographically or administratively distinct copy of the latest certified head makes stale-history presentation detectable.
- A failed commit can be retried from the same console. The coordinator persists the outstanding proposal and completes it once quorum returns. If a browser closes before it receives the receipt, that output may be lost and the recovered proposal can still produce a ledger event. Reopen the package for a fresh session.
- For a large operational ledger, replace the prototype's full-chain exchange with authenticated checkpoints and incremental replication, and plan archival storage, key rotation, and recovery procedures before use.
