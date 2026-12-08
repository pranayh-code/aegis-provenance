export const metricsContentType = 'text/plain; version=0.0.4; charset=utf-8';

export function renderMetrics(snapshot, { certified, rejected }) {
  const lines = [];
  function metric(name, help, type, samples) {
    lines.push(`# HELP ${name} ${help}`, `# TYPE ${name} ${type}`, ...samples.map(([value, labels = '']) => `${name}${labels} ${value}`));
  }

  metric('aegis_ledger_snapshot_success', 'Whether the ledger snapshot request succeeded.', 'gauge', [[Number(Boolean(snapshot))]]);
  metric('aegis_decryption_commit_requests_total', 'Decryption commit requests handled by this service.', 'counter', [
    [certified, '{outcome="certified"}'], [rejected, '{outcome="rejected"}'],
  ]);
  if (snapshot) {
    metric('aegis_ledger_read_quorum', 'Whether a read quorum of validators is reachable.', 'gauge', [[Number(snapshot.readQuorum)]]);
    metric('aegis_validator_online', 'Whether a validator responded to the ledger snapshot request.', 'gauge',
      snapshot.validators.map(({ id, online }) => [Number(online), `{validator="${id}"}`]));
    metric('aegis_validator_height', 'Certified height reported by a reachable validator.', 'gauge',
      snapshot.validators.filter(validator => validator.online).map(({ id, height }) => [height, `{validator="${id}"}`]));
    if (snapshot.readQuorum) {
      metric('aegis_ledger_certified_blocks', 'Certified chain height when a read quorum is reachable.', 'gauge', [[snapshot.blocks.length]]);
    }
  }
  return lines.join('\n') + '\n';
}
