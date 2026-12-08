# Open-source interoperability checks

Aegis uses Noble for post-quantum cryptography in the browser. The tests exercise its real encrypted packages with Node.js and OpenSSL as a separate implementation. qpdf inspects PDF structure, and Poppler renders source and watermarked pages for pixel comparison. All checks run locally against generated sample PDFs. [OpenSSL ML-KEM](https://docs.openssl.org/3.5/man7/EVP_PKEY-ML-KEM/) · [qpdf](https://qpdf.readthedocs.io/en/stable/cli.html#pdf-inspection) · [Poppler](https://poppler.freedesktop.org/)

## Run the checks

With Node.js 24.8 or later available, run these commands from the repository root. Install qpdf and Poppler in the build or testing environment to enable both PDF checks. Ubuntu and Debian package them as `qpdf` and `poppler-utils`. For a separately staged qpdf binary, set `AEGIS_QPDF` to its executable path. The application operates offline without either executable.

```sh
node --test crypto/interoperability.test.mjs crypto/provenance.test.mjs
```

| Check | Expected result |
| --- | --- |
| Noble to OpenSSL | Either authorized recipient can open the same encrypted payload. Independent OpenSSL ML-KEM decapsulation, HKDF-SHA-256, and AES-256-GCM recover the exact original PDF. An unrelated private key fails authentication. |
| OpenSSL to Noble | The browser accepts an issuer-signed package with an OpenSSL-generated ML-KEM wrap. Modifying the encapsulation and re-signing the package still produces an authenticated decryption failure. |
| ML-DSA interoperability | Node.js independently verifies the browser-generated recipient receipt. |
| qpdf structural validation | The source and both watermarked copies pass `qpdf --check`. A valid qpdf rewrite preserves the lookup marker in the test but changes the bytes, so exact evidence verification rejects it. |
| Poppler render comparison | The source and both watermarked copies produce identical raster output. |

The tests encode ephemeral ML-KEM keys with the RFC 9935 `id-alg-ml-kem-768` identifier for independent OpenSSL imports. This checks key and ciphertext compatibility without changing the Aegis package format or storing credentials. [RFC 9935](https://www.rfc-editor.org/rfc/rfc9935.html) · [Node.js crypto API](https://nodejs.org/api/crypto.html#cryptoencapsulatekey-callback)

For evidence collection, keep the original bytes and verify those bytes before creating a working copy for annotation or optimization. PDF structure, visual equivalence, and signed byte identity are separate properties.
