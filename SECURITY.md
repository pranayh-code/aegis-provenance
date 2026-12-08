# Security model

## Claims

- An exact recovered PDF can be matched to the ML-DSA credential that signed its decryption record. The match covers the session ID and SHA-256 digest of the marked PDF. The marker contains a separate random release nonce, so learning a session ID from the ledger alone does not let a party reconstruct another recipient's output.
- The issuer signature binds allowed recipient IDs and signing keys to a distribution and source digest. A public contact card identifies keys. The issuer's enrollment procedure is responsible for verifying who controls those keys and which name they should carry.
- Each block is hash-linked and signed by three of four pinned validators. Two quorums overlap by at least two validators, so under the one-fault assumption they share an honest validator. Honest validators persist their vote before replying and refuse to vote for a conflicting block at the same height. The console also waits for three signed durable storage confirmations.
- An exported proof verifies inclusion at its stated height against the independently provisioned trust manifest. The proof is a chain prefix, so it cannot establish its own freshness or a lack of later events. Compare recent checkpoints or query live validators for freshness.

## Assumptions and limits

- **Managed workflow.** The browser releases its generated PDF only after certification. ML-KEM gives an authorized key holder the ability to recover the content key. A modified client, stolen key, or compromised endpoint can bypass the workflow or sign misleading records. This prototype stores recipient keys in IndexedDB inside the local browser profile and stores service keys in permissions-restricted local files. A field deployment needs managed profiles, disk protection, and stronger key custody.
- **Attribution scope.** Evidence identifies the recorded credential and copy. It cannot determine who physically shared the document or distinguish duplicate instances of those same bytes. The signed timestamp comes from the workstation, while block order comes from the ledger. There is no trusted external time authority.
- **PDF scope.** Input is an unsigned, unencrypted PDF up to 16 MiB, with an output limit of the same size. The prototype rejects existing Aegis marks, signatures, and XFA forms. Its comment-only marker preserves rendering in compatible viewers. A deliberate rewrite, print-to-PDF, or screenshot can remove the marker. Even harmless changes to the bytes prevent an exact attribution.
- **Operational trust.** The demo hosts all keys under one OS account. To resist a single administrator, split the roles across independent hosts, administrators, keys, and replica storage. Two compromised validators or rollback of honest voting state exceed the trust model. The coordinator can withhold or order submissions and is a liveness dependency. It cannot certify rewrites alone. Losing quorum prevents new downloads.
- **Proof privacy.** A chain prefix exposes session metadata, enrolled names and IDs, and public keys for authorizations it contains. Share exported proofs only with authorized investigators. Keep an independently authenticated copy of the trust manifest. The gateway API is loopback-only for browsers. The LAN relay assumes separately enforced access control and protected transport where metadata confidentiality is required.

The Compose deployment gives each service a separate runtime mount and an isolated validator network, with the console published on loopback. Its host administrator still controls the entire deployment. Prometheus can collect activity counts and replica status inside the enclave. Treat both the container host and collector as trusted infrastructure.

The prototype is designed for evaluation with synthetic PDFs. Review the threat model and deployment controls before handling sensitive documents.
