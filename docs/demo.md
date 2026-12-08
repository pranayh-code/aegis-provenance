# Judge walkthrough

**Problem 26237 · Cryptographic Attribution and Immutable Decryption Provenance**

## Three-minute demonstration

1. **One sealed package, two recipients.** Start `node server.mjs`, open the console, and select **Run live demo**. The workspace creates distinct credentials for two synthetic operators, Asha Rao and Dev Malik. Both receive the same sealed PDF package.
2. **Two signed events.** Open **Audit ledger**. Show the two certified decryption sessions and four separately keyed validators. The block list is backed by signed replica responses, and the browser releases each PDF after successful commit.
3. **Attribute the recovered copy.** Open **Investigate**. The completed demo displays Dev's name, credential fingerprint, session ID, signed output digest, and block hash. Download his marked PDF from **Decrypt** and submit it in **Investigate** to replay the lookup on the file itself.
4. **Verify independently.** Export the proof in **Investigate** and the local trust manifest in **Audit ledger**. Use the CLI verifier with those files. Then submit the unmarked sample PDF from **Distribute**. It should produce a missing-watermark result.

![Verified attribution of the synthetic exercise PDF](investigation.png)

## What to show if asked

- **Visually identical PDFs.** Open the sample and the fingerprinted copy side by side. The mark is a PDF content stream containing only a comment. The renderer leaves it invisible. With Poppler available, render both with `pdftoppm -r 150` and compare the page output bytes.
- **Freshness per session.** Open the same package again as the same recipient. Its new session appears in the ledger and its new marked output hashes differently.
- **Quorum.** `node --test` exercises validator loss, invalid signatures, conflicting history, and offline proof validation. With three independent validators reachable, the ledger can commit. With fewer than three, the console withholds the new download.
- **Offline transfer.** Export a recipient's public card and send it to the issuer on approved media. Move the encrypted `.aegis.json` package back by the same route. Keep the private key in the recipient's original browser profile.

## Submission summary

Aegis Provenance assigns a new invisible PDF fingerprint at each successful decryption. The recipient signs the fingerprint and the exact output digest with a NIST-standardized post-quantum key. A three-of-four private validator quorum certifies the signed record. An investigator can identify the issuing session of a recovered PDF and verify the evidence without external services.
