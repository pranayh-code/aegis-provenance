import {
  PDFAcroSignature,
  PDFArray,
  PDFDocument,
  PDFName,
  PDFRawStream,
  PDFStream,
  StandardFonts,
  rgb,
} from './vendor.mjs';

export const MAX_PDF_BYTES = 16 * 1024 * 1024;
const markerName = PDFName.of('AegisProvenance');
const versionName = PDFName.of('V1');
const contentsName = PDFName.of('Contents');
const encoder = new TextEncoder();
const decoder = new TextDecoder();

function watermarkComment(sessionId, releaseNonce) {
  return `\n%AEGIS-PROVENANCE-V1 ${sessionId} ${releaseNonce}\n`;
}

async function loadPdf(pdfBytes) {
  if (!(pdfBytes instanceof Uint8Array) || pdfBytes.length > MAX_PDF_BYTES) {
    throw new Error('Choose a PDF up to 16 MiB.');
  }
  if (!decoder.decode(pdfBytes.subarray(0, 1024)).includes('%PDF-')) {
    throw new Error('Choose a valid PDF document.');
  }
  let document;
  try {
    document = await PDFDocument.load(pdfBytes, { updateMetadata: false, throwOnInvalidObject: true });
    if (document.getPageCount() === 0) throw new Error('Empty PDF');
  } catch {
    throw new Error('This PDF could not be opened. Use a valid, unencrypted PDF with at least one page.');
  }
  return document;
}

function findWatermark(document) {
  const candidates = new Set();
  for (const page of document.getPages()) {
    const contents = page.node.Contents();
    const streams = contents instanceof PDFArray
      ? contents.asArray().map((reference) => document.context.lookup(reference))
      : [contents];

    for (const stream of streams) {
      if (!(stream instanceof PDFRawStream) || stream.dict.get(markerName) !== versionName) continue;
      // The carrier written by this application is short and never compressed.
      if (stream.getContentsSize() > 100) throw new Error('The PDF watermark is malformed.');
      const bytes = decoder.decode(stream.getContents());
      const match = /^\n%AEGIS-PROVENANCE-V1 ([a-f0-9]{32}) [a-f0-9]{32}\n$/.exec(bytes);
      if (!match) throw new Error('The PDF watermark is malformed.');
      candidates.add(match[0]);
    }
  }
  if (candidates.size > 1) throw new Error('The PDF contains conflicting provenance marks.');
  return candidates.values().next().value?.split(' ')[1];
}

async function distributionPdf(pdfBytes) {
  const document = await loadPdf(pdfBytes);
  if (findWatermark(document)) throw new Error('Use the original, unmarked PDF for a new distribution.');
  const form = document.catalog.getAcroForm();
  const hasSignature = form?.getAllFields().some(([field]) => field instanceof PDFAcroSignature && field.V());
  if (hasSignature || document.catalog.has(PDFName.of('Perms'))) {
    throw new Error('Use an unsigned PDF. Adding evidence to a signed PDF invalidates its existing signature.');
  }
  if (form?.dict.has(PDFName.of('XFA'))) throw new Error('Use a static PDF without XFA form data.');
  return document;
}

export async function validateDistributionPdf(pdfBytes) {
  await distributionPdf(pdfBytes);
}

export async function watermarkPdf(pdfBytes, sessionId, releaseNonce) {
  if (!/^[a-f0-9]{32}$/.test(sessionId) || !/^[a-f0-9]{32}$/.test(releaseNonce)) {
    throw new Error('Invalid PDF marking identifiers.');
  }
  const document = await distributionPdf(pdfBytes);
  const stream = document.context.stream(encoder.encode(watermarkComment(sessionId, releaseNonce)));
  stream.dict.set(markerName, versionName);
  const reference = document.context.register(stream);
  for (const page of document.getPages()) {
    const contents = page.node.get(contentsName);
    const resolved = document.context.lookup(contents);
    const existing = resolved instanceof PDFArray ? resolved.asArray()
      : resolved instanceof PDFStream ? [contents]
        : contents === undefined ? [] : null;
    if (!existing) throw new Error('The PDF contains an unsupported page content structure.');
    // Give each page its own array so a shared source array is never mutated.
    page.node.set(contentsName, document.context.obj([...existing, reference]));
  }
  const output = await document.save({ useObjectStreams: false, addDefaultPage: false, updateFieldAppearances: false });
  if (output.length > MAX_PDF_BYTES) throw new Error('The marked PDF exceeds the 16 MiB file limit.');
  return output;
}

export async function extractWatermark(pdfBytes) {
  const sessionId = findWatermark(await loadPdf(pdfBytes));
  if (!sessionId) throw new Error('No Aegis provenance watermark was found.');
  return sessionId;
}

export async function makeSamplePdf() {
  const document = await PDFDocument.create();
  document.setTitle('Breakwater Operations Brief');
  document.setSubject('Synthetic Aegis Provenance exercise document');
  document.setAuthor('Aegis Provenance');
  document.setCreationDate(new Date('2026-01-01T00:00:00.000Z'));
  document.setModificationDate(new Date('2026-01-01T00:00:00.000Z'));
  const page = document.addPage([595, 842]);
  const regular = await document.embedFont(StandardFonts.Helvetica);
  const bold = await document.embedFont(StandardFonts.HelveticaBold);
  const mono = await document.embedFont(StandardFonts.CourierBold);
  const ink = rgb(0.07, 0.12, 0.19);
  const muted = rgb(0.26, 0.35, 0.44);
  const teal = rgb(0, 0.40, 0.37);

  function text(value, x, y, options = {}) {
    page.drawText(value, { x, y, size: 12, font: regular, color: ink, ...options });
  }

  page.drawRectangle({ x: 46, y: 696, width: 503, height: 99, color: ink });
  text('AEGIS PROVENANCE / EXERCISE DOCUMENT', 63, 771, { size: 9, font: mono, color: rgb(0.56, 0.91, 0.83) });
  text('Breakwater Operations Brief', 63, 733, { size: 29, font: bold, color: rgb(1, 1, 1) });
  text('SYNTHETIC SCENARIO', 46, 658, { size: 10, font: mono, color: teal });
  text('Exercise context', 46, 624, { size: 22, font: bold });
  text('The maritime coordination team will rehearse secure document pickup,', 46, 592);
  text('recipient verification, and evidence review using this synthetic brief.', 46, 573);
  text('This exercise contains no live operational information.', 46, 554, { color: muted });
  page.drawLine({ start: { x: 46, y: 520 }, end: { x: 549, y: 520 }, thickness: 1, color: rgb(0.82, 0.89, 0.89) });
  text('Distribution checkpoints', 46, 481, { size: 19, font: bold });
  [
    '01   Issue one encrypted package to the authorized exercise group.',
    '02   Open the package independently using each recipient credential.',
    '03   Compare the copies visually and verify their separate receipts.',
  ].forEach((line, index) => text(line, 46, 446 - index * 27));
  page.drawRectangle({ x: 46, y: 289, width: 503, height: 56, color: rgb(0.89, 0.97, 0.95) });
  text('Handling', 61, 326, { font: bold, color: teal });
  text('Keep the original file format when collecting evidence.', 61, 305, { color: muted });
  text('BREAKWATER / TRAINING MATERIAL', 46, 46, { size: 9, font: mono, color: muted });
  text('01 / 01', 504, 46, { size: 9, font: mono, color: muted });
  return document.save({ useObjectStreams: false });
}
