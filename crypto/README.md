# Document cryptography and watermark format

The browser imports the checked-in bundle in `public/lib/vendor.mjs` to perform all PDF handling, key encapsulation, payload encryption, decryption, and recipient signing. The console's local issuer signs an authorization and an envelope digest. It receives neither plaintext PDF bytes nor recipient private keys.

## Envelope and receipt

| Layer | Format |
| --- | --- |
| Recipient credential | Separate ML-KEM-768 and ML-DSA-65 key pairs. The public ID is the SHA-256 digest of the domain-tagged name and both public keys. Confirm the public ID with its owner before issuing an envelope. |
| PDF payload | One AES-256-GCM ciphertext with a random 256-bit content key and a random 96-bit IV. The signed manifest is authenticated as additional data. |
| Recipient wrap | One ML-KEM-768 encapsulation per authorized recipient. HKDF-SHA-256 derives an AES-256-GCM wrapping key from each independent shared secret, with distribution and recipient identifiers in the derivation context. |
| Issuance authorization | The ML-DSA-65 signature binds the distribution ID and source hash to names, IDs, and recipient signing public keys. Validators can verify the authorization without accessing the encrypted envelope. |
| Envelope signature | A second, separately tagged ML-DSA-65 signature covers the SHA-256 digest of the complete envelope body, including the manifest, authorization, ciphertext and key wraps. |
| Decryption receipt | The recipient's ML-DSA-65 signature binds the source and output SHA-256 digests, the distribution ID, the session ID, the recipient ID, and the workstation's claimed event timestamp. |

Cryptographic byte values use unpadded base64url. SHA-256 digests are 64 lowercase hexadecimal characters. Random distribution and session identifiers are 32 lowercase hexadecimal characters. All authenticated JSON uses sorted object keys, array order as provided, and compact JSON encoding. A prefix and one line feed domain-separate each signed object. See [provenance.mjs](../public/lib/provenance.mjs) for the wire format and [messages.mjs](../ledger/messages.mjs) for the validator's independent interpretation.

## PDF carrier

The writer appends a content stream containing only a PDF comment to each page's content array. All pages reference the same carrier. The comment contains a 128-bit random session ID and an independent 128-bit release nonce. Neither field draws anything. The release nonce stays in the PDF and prevents an observer with the public session ID from reconstructing the signed output from the source document alone.

The investigator parses the marker, verifies the signed ledger entry, and compares the entire recovered PDF's SHA-256 digest to the signed output digest. An ordinary exact file copy verifies. Rewriting, optimizing, rasterizing, printing, screenshotting, or deliberately removing the stream can defeat extraction or change the output digest. Verification binds the exact marked bytes to the recorded credential. Anyone who holds a copy can redistribute those same bytes.

The app accepts unencrypted, unsigned PDFs up to 16 MiB and rejects dynamic XFA forms. It preserves existing visible content streams and does not sanitize a PDF's active features. Qualified render equivalence in the test suite uses identical Poppler raster output for the original synthetic PDF and two independently released copies.

## Rebuild and verify

The application needs no package installation at runtime. Rebuilding the committed dependency bundle requires the Node.js toolchain and access to the pinned packages, or a prepared local package cache.

```sh
cd crypto
npm ci
npm run build
node --test provenance.test.mjs
```

The Poppler comparison runs when `pdftoppm` is available. The tests also verify a browser-produced ML-DSA signature through Node's independent implementation. The bundle's dependency licenses are in [THIRD-PARTY-NOTICES.txt](../public/lib/THIRD-PARTY-NOTICES.txt).
