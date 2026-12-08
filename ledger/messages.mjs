const encoder = new TextEncoder();

export function canonicalJSON(value) {
  if (value === null || typeof value === 'string' || typeof value === 'boolean'
      || (typeof value === 'number' && Number.isFinite(value))) return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJSON).join(',')}]`;
  if (value && (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null)) {
    return `{${Object.keys(value).sort().map(key => `${JSON.stringify(key)}:${canonicalJSON(value[key])}`).join(',')}}`;
  }
  throw new TypeError('Canonical data must be a JSON value.');
}

export function message(domain, value) {
  return encoder.encode(`AEGIS-PROVENANCE-${domain}-v1\n${canonicalJSON(value)}`);
}

export const recordMessage = record => message('DECRYPTION', record);
export const authorizationMessage = authorization => message('AUTHORIZATION', authorization);
