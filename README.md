<div align="center">

<img src="public/assets/aegis.svg" width="76" height="76" alt="Aegis shield">

# Aegis Provenance

**Encrypt once. Attribute each decryption. Verify offline.**

Problem statement **26237** · Ministry of Defence · Indian Navy (WESEE)

[Offline release](https://github.com/pranayh-code/aegis-provenance/releases/latest) · [Run locally](#run-locally) · [Judge walkthrough](docs/demo.md) · [Container deployment](docs/containers.md) · [Air-gap deployment](docs/airgap.md) · [Security model](SECURITY.md)

</div>

![Aegis Provenance dashboard with a completed live demo and two certified decryption events](docs/console.png)

Aegis distributes a single encrypted PDF to multiple recipients. Each opening in the managed console yields a visually identical file with a unique invisible session fingerprint. The recipient signs the event, four private validators witness the ledger, and an investigator can verify a recovered file using a portable proof and a separately trusted manifest.

## Run locally

Use **Node.js 24.8 or later** on macOS or Linux and a current Chrome, Edge, or Firefox browser. The complete runtime ships with the repository. No dependency installation, account, external certificates, or internet connection are needed.

```sh
node server.mjs
```

Open **http://127.0.0.1:4317** and select **Run live demo**. It seals one synthetic exercise brief for Asha and Dev, creates two independently signed decryption records, and verifies Dev's copy against the ledger. Open **Investigate** to export the evidence or **Audit ledger** to see the replica state. Use the same console URL on subsequent visits to retain access to the browser profile's stored identities.

```sh
node --test
```

The one-command demo launches four separate local validator processes. Use the [split-host setup](docs/airgap.md) for independent machines and administrators.

## Open-source deployment and verification

| Technology | Where it is used |
| --- | --- |
| Docker Engine and Compose | Run the issuer console, relay, and four validators on a private network with separate persistent state for each role. Import an already built image for disconnected deployment. [Container deployment](docs/containers.md) |
| Prometheus | Scrape quorum, replica health, and commit outcomes from `/metrics`. The Audit ledger view shows whether writes can continue when a validator goes offline. [Monitoring endpoints](docs/operations.md) |
| OpenSSL and Noble | Independently check that browser-produced ML-KEM-768 key wraps can be opened by OpenSSL and that OpenSSL-produced wraps open in the browser. [Interoperability checks](docs/interoperability.md) |
| qpdf and Poppler | Validate PDF structure and compare page pixels using independent tools. A qpdf rewrite demonstrates the exact-file boundary of attribution. [Interoperability checks](docs/interoperability.md) |

## Follow a document

| Phase | What Aegis does |
| --- | --- |
| Enroll | Each recipient creates local ML-KEM-768 and ML-DSA-65 key pairs. Public cards can travel through approved offline media. The issuer confirms their fingerprints using a trusted channel. |
| Distribute | Encrypt the PDF once with a random AES-256-GCM content key. For each recipient, use ML-KEM-768 and HKDF-SHA-256 to wrap that key. The offline issuer signs the authorization and the envelope digest. |
| Decrypt | The recipient decapsulates and opens the PDF in the browser. A random session ID and a second random release nonce are placed in non-rendering PDF content streams. The recipient signs the session, PDF digests and distribution ID with ML-DSA-65. |
| Commit | A coordinator proposes a hash-linked block. At least three of four independently keyed validators certify it and acknowledge durable storage before the console makes the marked PDF available. |
| Investigate | Extract the session ID and verify the PDF digest, pinned issuer authorization, recipient signature, chain linkage, and validator quorum. Export the proof for independent verification. |

The public-key algorithms are NIST's [FIPS 203 ML-KEM](https://csrc.nist.gov/pubs/fips/203/final) and [FIPS 204 ML-DSA](https://csrc.nist.gov/pubs/fips/204/final). The browser uses vendored Noble and pdf-lib code. Validators use Node's OpenSSL-backed ML-DSA and verify browser signatures across implementations.

## Verify an evidence package without the network

```sh
node scripts/verify.mjs marked.pdf attribution-proof.json pinned-trust-manifest.json
```

The manifest must come from trusted provisioning. Keep it independently of the evidence files. The command outputs the recipient key fingerprint, distribution and session IDs, workstation timestamp, signed output digest, block hash, and validator endorsements. It exits unsuccessfully if validation fails.

## Evidence and operating limits

Aegis attributes an exact marked PDF to a recorded recipient credential and decryption session. Screenshots, reprinted pages, and rewritten PDFs can lose the mark or fail the exact digest check. Where the matching PDF bytes are absent, the portable proof can still establish that the corresponding signed ledger event exists.

This is a hackathon prototype for managed workstations. A person with control of their endpoint and private decryption key can bypass the console and decrypt outside the audited path. Stronger enforcement calls for hardware-backed key custody or an attested client. The distributed history assumes at most one compromised validator, independently held keys and state, and a known trust manifest. See the [security model](SECURITY.md) for the operational assumptions and scope.

## Repository layout

- `public/` contains the offline console, browser cryptography, watermarking, and vendored assets.
- `ledger/` contains validation, persistent replica state, coordination, and independent proof verification.
- `scripts/` contains offline provisioning and evidence verification commands.
- `deploy/` contains container provisioning and local monitoring configuration.
- `docs/` contains the deployment guide and judge walkthrough.
- [Wire format and dependency rebuild](crypto/README.md) documents the signed data and vendored browser implementation.

Source is MIT-licensed. Vendored packages and fonts retain their own licenses in [third-party notices](public/lib/THIRD-PARTY-NOTICES.txt) and [frontend assets](public/assets).
