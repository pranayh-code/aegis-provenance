import {
  createIdentity, validatePublicIdentity, encryptDistribution, verifyDistribution, decryptDistribution,
  extractWatermark, verifyEvidence, makeSamplePdf, MAX_PDF_BYTES,
} from './lib/provenance.mjs';

const $ = id => document.getElementById(id);
const maxPdf = MAX_PDF_BYTES;
const maxPackage = 32 * 1024 * 1024;
const maxProof = 12 * 1024 * 1024;
const formatDate = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' });
let storage;
let network;
let activeIdentity;
let uncommitted;
let lastMarked;
let lastProof;
let running = false;
let demoRun;
let ledgerRefresh;
let consoleReady = false;
const identities = new Map();
const contacts = new Map();
const packages = new Map();

function node(tag, text, className) {
  const element = document.createElement(tag);
  if (text !== undefined) element.textContent = text;
  if (className) element.className = className;
  return element;
}

function short(hex) {
  return typeof hex === 'string' ? `${hex.slice(0, 10)}…${hex.slice(-6)}` : '—';
}

function result(id, title, detail, error = false) {
  const element = $(id);
  if (!element) return;
  element.hidden = false;
  element.dataset.tone = error ? 'error' : 'success';
  element.replaceChildren(node('strong', title), node('p', detail));
}

function label(id, value) {
  const element = $(id);
  if (element) element.textContent = value;
}

function available(id, enabled) {
  const element = $(id);
  if (element) {
    element.hidden = !enabled;
    element.disabled = !enabled;
  }
}

function selectedFile(id) {
  return $(id)?.files?.[0];
}

async function bytes(file, limit) {
  if (!file) throw new Error('Choose a file first.');
  if (file.size > limit) throw new Error(`Choose a file under ${Math.floor(limit / 1024 / 1024)} MB.`);
  return new Uint8Array(await file.arrayBuffer());
}

async function json(file, limit) {
  try {
    return JSON.parse(new TextDecoder().decode(await bytes(file, limit)));
  } catch (error) {
    if (error instanceof SyntaxError) throw new Error('This file does not contain valid JSON.');
    throw error;
  }
}

async function api(path, data) {
  const response = await fetch(`/api${path}`, data === undefined ? {} : {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(data),
  });
  const payload = await response.json();
  if (!response.ok) throw new Error(payload.error || 'The local service did not accept the request.');
  return payload;
}

function openStorage() {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open('aegis-provenance', 1);
    request.onupgradeneeded = () => request.result.createObjectStore('workspace');
    request.onerror = () => reject(new Error('Browser storage is unavailable. Use a regular local browser profile.'));
    request.onsuccess = () => resolve(request.result);
  });
}

function transact(mode, action) {
  return new Promise((resolve, reject) => {
    const transaction = storage.transaction('workspace', mode);
    const request = action(transaction.objectStore('workspace'));
    transaction.oncomplete = () => resolve(request.result);
    transaction.onerror = () => reject(new Error('The workstation could not save or read local data.'));
    transaction.onabort = () => reject(new Error('The browser canceled the local storage operation.'));
  });
}

function save(key, value) {
  return transact('readwrite', store => store.put(value, key));
}

function download(value, name, type) {
  const data = type === 'application/json' ? JSON.stringify(value, null, 2) : value;
  const url = URL.createObjectURL(new Blob([data], { type }));
  const link = node('a');
  link.href = url;
  link.download = name.replace(/[\\/\x00-\x1f]/g, '-');
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function renderIdentities() {
  const select = $('current-identity');
  if (select) {
    const options = [new Option('Select local identity', '')];
    for (const { publicIdentity } of identities.values()) options.push(new Option(publicIdentity.name, publicIdentity.id));
    select.replaceChildren(...options);
    select.value = activeIdentity || '';
  }
  available('download-contact', Boolean(activeIdentity));
  const list = $('recipient-list');
  if (!list) return;
  const marked = new Set([...list.querySelectorAll('input:checked')].map(input => input.value));
  const directory = new Map([...contacts, ...[...identities.values()].map(identity => [identity.publicIdentity.id, identity.publicIdentity])]);
  if (!directory.size) {
    list.replaceChildren(node('p', 'Enroll a local identity or import a verified public contact card.', 'empty-copy'));
    return;
  }
  list.replaceChildren(...[...directory.values()].map(person => {
    const row = node('label', undefined, 'recipient-option');
    const input = node('input');
    input.type = 'checkbox';
    input.value = person.id;
    input.checked = marked.has(person.id);
    const details = node('span');
    details.append(node('strong', person.name), node('small', short(person.id)));
    row.append(input, details);
    return row;
  }));
}

function renderPackages(selected) {
  const select = $('package-select');
  if (!select) return;
  const current = selected || select.value;
  select.replaceChildren(new Option('Choose a package', ''), ...[...packages.values()].reverse().map(envelope =>
    new Option(envelope.manifest.filename, envelope.manifest.distributionId)));
  select.value = packages.has(current) ? current : '';
  available('download-package', Boolean(packages.size));
}

async function addIdentity(name) {
  const identity = createIdentity(name);
  await save(`identity:${identity.publicIdentity.id}`, identity);
  identities.set(identity.publicIdentity.id, identity);
  return identity;
}

async function chooseIdentity(id) {
  activeIdentity = identities.has(id) ? id : null;
  if (lastMarked && lastMarked.recipientId !== activeIdentity) {
    lastMarked = null;
    available('download-marked', false);
  }
  await save('active', activeIdentity);
  renderIdentities();
}

async function addPackage(envelope) {
  const id = envelope.manifest.distributionId;
  await save(`package:${id}`, envelope);
  packages.set(id, envelope);
  renderPackages(id);
  return envelope;
}

async function distribute(pdfBytes, filename, recipients) {
  if (!network?.canIssue) throw new Error('Use the issuing workstation to create new packages.');
  if (!recipients.length) throw new Error('Select at least one authorized recipient.');
  const envelope = await encryptDistribution({
    pdfBytes, filename, sender: network.manifest.sender, recipients,
    authorize: input => api('/authorize', input),
  });
  return addPackage(envelope);
}

async function openDocument(envelope, recipient) {
  const requestId = `${envelope.manifest.distributionId}:${recipient.publicIdentity.id}`;
  if (uncommitted && uncommitted.requestId !== requestId) {
    throw new Error('Finish the pending decryption on this workstation before opening another package.');
  }
  available('download-marked', false);
  lastMarked = null;
  if (!uncommitted) {
    const decrypted = await decryptDistribution({ envelope, recipient, sender: network.manifest.sender });
    uncommitted = { requestId, decrypted };
  }
  const { decrypted } = uncommitted;
  const { attribution } = await api('/commit', decrypted.entry);
  if (attribution.record.sessionId !== decrypted.record.sessionId || attribution.record.outputHash !== decrypted.record.outputHash) {
    throw new Error('The signed ledger receipt does not match this copy.');
  }
  uncommitted = null;
  lastMarked = { bytes: decrypted.pdfBytes, recipientId: decrypted.record.recipientId, filename: envelope.manifest.filename.replace(/\.pdf$/i, '') + '-watermarked.pdf' };
  available('download-marked', true);
  return attribution;
}

async function investigate(pdf) {
  const sessionId = await extractWatermark(pdf);
  const proof = await api(`/proof?session=${encodeURIComponent(sessionId)}`);
  const attribution = await api('/verify-proof', proof);
  if (!await verifyEvidence(pdf, attribution.record)) throw new Error('The PDF bytes do not match the signed output digest. Attribution withheld.');
  lastProof = { proof, sessionId };
  available('download-proof', true);
  return attribution;
}

function attributionResult(id, attribution) {
  const { record, recipient, block } = attribution;
  result(id, `Verified recipient · ${recipient.name}`, `Block #${block.header.height} · ${formatDate.format(new Date(record.issuedAt))} · Session ${short(record.sessionId)}`);
  const details = node('dl', undefined, 'proof-details');
  for (const [name, value] of [['Recipient key fingerprint', record.recipientId], ['Fingerprint session', record.sessionId], ['Signed output SHA-256', record.outputHash], ['Certified block hash', block.hash]]) {
    details.append(node('dt', name), node('dd', value));
  }
  $(id).append(details);
}

function activityRow(block) {
  const record = block.entry.record;
  const recipient = block.entry.authorization.recipients.find(person => person.id === record.recipientId);
  const row = node('div', undefined, 'activity-row');
  const symbol = node('span', '◇', 'activity-symbol');
  symbol.setAttribute('aria-hidden', 'true');
  const message = node('span', undefined, 'activity-copy');
  message.append(node('strong', recipient?.name || short(record.recipientId)), node('small', `Decryption session ${short(record.sessionId)}`));
  const time = node('time', formatDate.format(new Date(record.issuedAt)), 'activity-time');
  time.dateTime = record.issuedAt;
  row.append(symbol, message, time, node('span', `Block ${block.header.height}`, 'activity-block'));
  return row;
}

function ledgerStatus(state, title, detail, connection, connectionState = state) {
  $('quorum-panel').dataset.state = state;
  label('quorum-heading', title);
  label('quorum-detail', detail);
  label('connection-status', connection);
  $('connection-status').parentElement.dataset.state = connectionState;
}

function renderLedger({ blocks, validators, head, readQuorum }) {
  const { quorum, validators: expected } = network.manifest;
  if (!Array.isArray(blocks) || !Array.isArray(validators) || validators.length !== expected.length ||
    !expected.every(member => validators.some(validator => validator.id === member.id && typeof validator.online === 'boolean'))) {
    throw new Error('The ledger snapshot is invalid.');
  }
  const online = validators.filter(validator => validator.online).length;
  if (readQuorum !== (online >= quorum) || typeof head !== 'string' || !/^[a-f0-9]{64}$/.test(head)) {
    throw new Error('The ledger snapshot is inconsistent.');
  }
  if (!readQuorum) {
    ledgerStatus('unavailable', 'Quorum unavailable', 'New commits are paused. Restore at least three validators, then refresh.', 'No quorum', 'error');
  } else if (online < validators.length) {
    ledgerStatus('degraded', 'Quorum degraded', 'Three validators can still commit. Restore the missing validator to regain redundancy.', `${online}/${validators.length} online`);
  } else {
    ledgerStatus('healthy', 'Quorum healthy', 'All four validators returned signed state. New blocks need three durable confirmations.', 'Ledger online');
  }
  const checked = new Date();
  $('quorum-checked').dateTime = checked.toISOString();
  label('quorum-checked', formatDate.format(checked));
  $('quorum-check').hidden = false;
  label('quorum-online', `${online} / ${validators.length}`);
  label('quorum-required', String(quorum));
  label('ledger-head', online ? short(head) : '—');
  $('ledger-head').title = online ? head : '';
  label('stat-distributions', new Set([...packages.keys(), ...blocks.map(block => block.entry.record.distributionId)]).size);
  label('stat-events', online ? blocks.length : '—');
  label('stat-replicas', `${online}/${validators.length}`);
  label('stat-verified', online ? blocks.reduce((total, block) => total + block.endorsements.length, 0) : '—');
  const emptyActivity = online
    ? 'No certified decryption records in the reachable ledger.'
    : 'No validator returned signed history.';
  for (const [id, limit] of [['overview-activity', 4], ['ledger-activity', 100]]) {
    const list = $(id);
    const rows = blocks.length ? blocks.slice(-limit).reverse().map(activityRow) : [node('p', emptyActivity, 'empty-compact')];
    list.replaceChildren(...rows);
  }
  $('validator-list').replaceChildren(...validators.map(validator => {
    const row = node('div', undefined, 'validator-row');
    row.append(
      node('strong', validator.name || validator.id),
      node('span', validator.online ? `Online · Height ${validator.height}` : 'No verified response', validator.online ? 'validator-ready' : 'validator-offline'),
    );
    return row;
  }));
}

function showLedgerRefreshFailure() {
  ledgerStatus('error', 'Ledger refresh failed', 'The console could not verify a current snapshot. Check the local ledger service and try again.', 'Check failed');
  for (const id of ['quorum-online', 'ledger-head', 'stat-distributions', 'stat-events', 'stat-replicas', 'stat-verified']) label(id, '—');
  $('ledger-head').title = '';
  $('quorum-check').hidden = true;
  for (const id of ['validator-list', 'overview-activity', 'ledger-activity']) {
    $(id).replaceChildren(node('p', 'Current ledger data is unavailable.', 'empty-compact'));
  }
}

function refreshLedger() {
  if (ledgerRefresh) return ledgerRefresh;
  const button = $('refresh-ledger');
  button.disabled = true;
  ledgerRefresh = api('/ledger').then(renderLedger).catch(showLedgerRefreshFailure).finally(() => {
    button.disabled = false;
    ledgerRefresh = null;
  });
  return ledgerRefresh;
}

function bind(id, event, listener) {
  $(id)?.addEventListener(event, listener);
}

function form(id, target, work) {
  bind(id, 'submit', async event => {
    event.preventDefault();
    if (running) return;
    running = true;
    const button = event.submitter;
    if (button) button.disabled = true;
    try {
      await work();
    } catch (error) {
      result(target, 'Action incomplete', error.message, true);
    } finally {
      if (button) button.disabled = false;
      running = false;
    }
  });
}

function demoStage(text, stage) {
  label('demo-status', text);
  $('demo-status').hidden = false;
  const container = $('demo-steps');
  if (!container) return;
  container.hidden = false;
  container.replaceChildren(...['Session identities', 'Sealed package', 'Signed decryptions', 'Verified attribution'].map((step, index) => {
    const item = node('li', step);
    if (index < stage) item.dataset.state = 'done';
    if (index === stage) item.dataset.state = 'running';
    return item;
  }));
}

async function runDemo() {
  if (running) return;
  running = true;
  $('run-demo').disabled = true;
  $('run-demo').setAttribute('aria-busy', 'true');
  try {
    if (!network?.demo || !network.canIssue) throw new Error('The guided demo is disabled on this workstation.');
    let alice = [...identities.values()].find(value => value.publicIdentity.name === 'Asha Rao (Demo)');
    let bob = [...identities.values()].find(value => value.publicIdentity.name === 'Dev Malik (Demo)');
    demoStage('Preparing two independent ML-DSA and ML-KEM identities…', 0);
    alice ??= await addIdentity('Asha Rao (Demo)');
    bob ??= await addIdentity('Dev Malik (Demo)');
    demoStage('Sealing one sample PDF for both recipients…', 1);
    demoRun ??= { envelope: await distribute(await makeSamplePdf(), 'exercise-briefing.pdf', [alice.publicIdentity, bob.publicIdentity]), firstComplete: false, secondComplete: false };
    demoStage('Waiting for signed decryption records and validator quorum…', 2);
    if (!demoRun.firstComplete) {
      await openDocument(demoRun.envelope, alice);
      demoRun.firstComplete = true;
    }
    if (!demoRun.secondComplete) {
      await openDocument(demoRun.envelope, bob);
      demoRun.secondComplete = true;
    }
    await chooseIdentity(bob.publicIdentity.id);
    demoStage('Extracting the invisible mark and comparing the signed file digest…', 3);
    const attribution = await investigate(lastMarked.bytes);
    attributionResult('investigate-result', attribution);
    await refreshLedger();
    demoRun = null;
    demoStage(`Verified · ${attribution.recipient.name} · Block #${attribution.block.header.height}. Open Investigate to inspect the proof.`, 4);
  } catch (error) {
    demoStage(`Demo paused · ${error.message}`, -1);
  } finally {
    $('run-demo').disabled = false;
    $('run-demo').removeAttribute('aria-busy');
    running = false;
  }
}

function setupEvents() {
  bind('run-demo', 'click', runDemo);
  form('identity-form', 'identity-status', async () => {
    const name = $('identity-name').value.trim();
    if (!name || name.length > 64) throw new Error('Use a name between 1 and 64 characters.');
    const identity = await addIdentity(name);
    await chooseIdentity(identity.publicIdentity.id);
    $('identity-name').value = '';
    result('identity-status', 'Identity enrolled', `Public fingerprint ${identity.publicIdentity.id}`);
  });
  bind('current-identity', 'change', async event => {
    try { await chooseIdentity(event.target.value); }
    catch (error) { result('identity-status', 'Identity unavailable', error.message, true); }
  });
  bind('download-contact', 'click', () => {
    const person = identities.get(activeIdentity)?.publicIdentity;
    if (person) download(person, `${person.name}-public-card.json`, 'application/json');
  });
  bind('import-contact', 'change', async event => {
    try {
      const person = await json(event.target.files[0], 16 * 1024);
      if (!validatePublicIdentity(person)) throw new Error('Invalid public contact card.');
      await save(`contact:${person.id}`, person);
      contacts.set(person.id, person);
      renderIdentities();
      result('identity-status', `Contact imported · ${person.name}`, `Compare this fingerprint through a trusted channel before sharing. ${person.id}`);
    } catch (error) {
      result('identity-status', 'Contact import failed', error.message, true);
    } finally {
      event.target.value = '';
    }
  });
  bind('download-sample', 'click', async () => download(await makeSamplePdf(), 'exercise-briefing.pdf', 'application/pdf'));
  form('distribute-form', 'distribute-result', async () => {
    const file = selectedFile('source-pdf');
    const directory = new Map([...contacts, ...[...identities.values()].map(identity => [identity.publicIdentity.id, identity.publicIdentity])]);
    const recipients = [...$('recipient-list').querySelectorAll('input:checked')].map(input => directory.get(input.value));
    const envelope = await distribute(await bytes(file, maxPdf), file.name, recipients);
    result('distribute-result', 'Package sealed and signed', `One ciphertext · ${recipients.length} key envelopes · ${short(envelope.manifest.distributionId)}`);
    await refreshLedger();
  });
  bind('download-package', 'click', () => {
    const envelope = packages.get($('package-select')?.value) || [...packages.values()].at(-1);
    if (envelope) download(envelope, `${envelope.manifest.filename.replace(/\.pdf$/i, '')}.aegis.json`, 'application/json');
  });
  form('decrypt-form', 'decrypt-result', async () => {
    const recipient = identities.get(activeIdentity);
    if (!recipient) throw new Error('Select your enrolled identity first.');
    const file = selectedFile('package-file');
    let envelope = packages.get($('package-select').value);
    if (file) {
      envelope = await json(file, maxPackage);
      if (!verifyDistribution(envelope, network.manifest.sender)) throw new Error('The package failed issuer signature verification.');
      await addPackage(envelope);
    }
    if (!envelope) throw new Error('Choose or import a sealed package.');
    const attribution = await openDocument(envelope, recipient);
    result('decrypt-result', 'Watermarked PDF ready', `A quorum certified block #${attribution.block.header.height}. The marked copy is ready to download.`);
    await refreshLedger();
  });
  bind('download-marked', 'click', () => {
    if (lastMarked) download(lastMarked.bytes, lastMarked.filename, 'application/pdf');
  });
  form('investigate-form', 'investigate-result', async () => {
    lastProof = null;
    available('download-proof', false);
    attributionResult('investigate-result', await investigate(await bytes(selectedFile('leaked-pdf'), maxPdf)));
  });
  bind('download-proof', 'click', () => {
    if (lastProof) download(lastProof.proof, `aegis-proof-${lastProof.sessionId}.json`, 'application/json');
  });
  bind('download-trust', 'click', () => download(network.manifest, 'aegis-trust-manifest.json', 'application/json'));
  form('verify-proof-form', 'verify-proof-result', async () => {
    const verified = await api('/verify-proof', await json(selectedFile('verify-proof-file'), maxProof));
    attributionResult('verify-proof-result', verified);
  });
}

async function initialize() {
  for (const id of ['download-contact', 'download-package', 'download-marked', 'download-proof']) available(id, false);
  [storage, network] = await Promise.all([openStorage(), api('/network')]);
  const entries = await transact('readonly', store => store.getAll());
  for (const item of entries) {
    if (item?.publicIdentity && item?.privateIdentity) identities.set(item.publicIdentity.id, item);
    else if (item?.manifest && verifyDistribution(item, network.manifest.sender)) packages.set(item.manifest.distributionId, item);
    else if (validatePublicIdentity(item)) contacts.set(item.id, item);
  }
  activeIdentity = await transact('readonly', store => store.get('active'));
  setupEvents();
  renderIdentities();
  renderPackages();
  $('download-trust').disabled = false;
  label('quorum-required', String(network.manifest.quorum));
  const demoAvailable = network.demo && network.canIssue;
  $('run-demo').disabled = !demoAvailable;
  if (!demoAvailable) {
    label('demo-status', 'The guided demo is disabled for this signed ledger.');
  }
  $('demo-status').hidden = demoAvailable;
  if (!network.canIssue) {
    const issueButton = $('distribute-form').querySelector('[type=submit]');
    if (issueButton) issueButton.disabled = true;
  }
  consoleReady = true;
  await refreshLedger();
}

async function connectConsole() {
  const button = $('refresh-ledger');
  button.disabled = true;
  try {
    await initialize();
  } catch (error) {
    showLedgerRefreshFailure();
    label('demo-status', error.message);
    $('demo-status').hidden = false;
  } finally {
    button.disabled = false;
  }
}

bind('refresh-ledger', 'click', () => consoleReady ? refreshLedger() : connectConsole());
connectConsole();
