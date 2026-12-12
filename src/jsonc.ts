/** JSON readers. strictJson for files whose owner says "strict JSON"; jsonc for files that allow comments. */
export class JsonError extends Error {}

export function strictJson(src: string): unknown {
  try { return JSON.parse(src.replace(/^\uFEFF/, '')); } catch (e) { throw new JsonError((e as Error).message); }
}

/** Removes // and /* *\/ comments and trailing commas outside strings, then parses. */
export function jsonc(src: string): unknown {
  const s = src.replace(/^\uFEFF/, '');
  let out = '';
  let i = 0;
  while (i < s.length) {
    const c = s[i];
    if (c === '"') {
      let j = i + 1;
      while (j < s.length && s[j] !== '"') { if (s[j] === '\\') j++; j++; }
      out += s.slice(i, j + 1); i = j + 1; continue;
    }
    if (c === '/' && s[i + 1] === '/') { while (i < s.length && s[i] !== '\n') i++; continue; }
    if (c === '/' && s[i + 1] === '*') { const e = s.indexOf('*/', i + 2); i = e < 0 ? s.length : e + 2; out += ' '; continue; }
    out += c; i++;
  }
  // trailing commas
  let res = '';
  for (let k = 0; k < out.length; k++) {
    const c = out[k];
    if (c === '"') {
      let j = k + 1;
      while (j < out.length && out[j] !== '"') { if (out[j] === '\\') j++; j++; }
      res += out.slice(k, j + 1); k = j; continue;
    }
    if (c === ',') {
      let j = k + 1; while (j < out.length && /\s/.test(out[j])) j++;
      if (out[j] === '}' || out[j] === ']') continue;
    }
    res += c;
  }
  try { return JSON.parse(res); } catch (e) { throw new JsonError((e as Error).message); }
}
