import { readFile } from 'node:fs/promises';
import { verifyProof } from '../ledger/index.mjs';
import { verifyEvidence } from '../public/lib/provenance.mjs';

const [pdf, proofFile, trustFile] = process.argv.slice(2);

try {
  if (!pdf || !proofFile || !trustFile) throw new Error('Usage: node scripts/verify.mjs <marked.pdf> <proof.json> <pinned-trust-manifest.json>');
  const [pdfBytes, proof, pinned] = await Promise.all([pdf, proofFile, trustFile].map(file => readFile(file)));
  const { recipient, record, block } = verifyProof(JSON.parse(proof), JSON.parse(pinned));
  if (!await verifyEvidence(pdfBytes, record)) throw new Error('The PDF does not match the signed watermark and output digest');
  console.log(JSON.stringify({
    verified: true,
    networkId: block.header.chainId,
    recipient: recipient.name,
    recipientId: record.recipientId,
    sessionId: record.sessionId,
    distributionId: record.distributionId,
    workstationTime: record.issuedAt,
    outputHash: record.outputHash,
    blockHeight: block.header.height,
    blockHash: block.hash,
    validators: block.endorsements.map(endorsement => endorsement.validatorId),
  }, null, 2));
} catch (error) {
  console.error(`Verification failed. ${error.message}`);
  process.exitCode = 1;
}
