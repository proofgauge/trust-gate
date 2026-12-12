/**
 * A small, strict TOML reader (TOML 1.0 subset used by agent config files).
 * Throws TomlError on anything it does not understand, so the caller can
 * report INCONCLUSIVE instead of guessing.
 */
export class TomlError extends Error {
  constructor(msg: string, public line: number) { super(msg + ' (line ' + line + ')'); }
}

type Obj = Record<string, unknown>;

export function parseToml(src: string): Obj {
  const p = new P(src.replace(/^\uFEFF/, ''));
  return p.doc();
}

const isObj = (v: unknown): v is Obj => typeof v === 'object' && v !== null && !Array.isArray(v);

class P {
  i = 0;
  root: Obj = {};
  cur: Obj = this.root;
  constructor(private s: string) {}
  get line() { let n = 1; for (let k = 0; k < this.i && k < this.s.length; k++) if (this.s[k] === '\n') n++; return n; }
  err(m: string): never { throw new TomlError(m, this.line); }
  peek(o = 0) { return this.s[this.i + o]; }
  ws() { while (this.peek() === ' ' || this.peek() === '\t') this.i++; }
  comment() { if (this.peek() === '#') { while (this.i < this.s.length && this.peek() !== '\n') this.i++; } }
  eol() {
    this.ws(); this.comment();
    if (this.i >= this.s.length) return;
    if (this.peek() === '\r' && this.peek(1) === '\n') { this.i += 2; return; }
    if (this.peek() === '\n') { this.i++; return; }
    this.err('Expected end of line');
  }
  // whitespace, newlines and comments (inside arrays)
  wsnl() { for (;;) { this.ws(); this.comment(); const c = this.peek(); if (c === '\n' || c === '\r') { this.i++; continue; } break; } }

  doc(): Obj {
    while (this.i < this.s.length) {
      this.ws(); this.comment();
      const c = this.peek();
      if (c === undefined) break;
      if (c === '\n' || c === '\r') { this.i++; continue; }
      if (c === '[') { this.header(); continue; }
      this.keyval(this.cur);
      this.eol();
    }
    return this.root;
  }

  header() {
    const arr = this.peek(1) === '[';
    this.i += arr ? 2 : 1;
    this.ws();
    const keys = this.key();
    this.ws();
    if (arr) { if (this.peek() !== ']' || this.peek(1) !== ']') this.err('Expected ]]'); this.i += 2; }
    else { if (this.peek() !== ']') this.err('Expected ]'); this.i++; }
    this.eol();
    let t: Obj = this.root;
    for (let k = 0; k < keys.length; k++) {
      const name = keys[k];
      const last = k === keys.length - 1;
      if (last && arr) {
        if (t[name] === undefined) t[name] = [];
        const a = t[name];
        if (!Array.isArray(a)) this.err('Key ' + name + ' is not an array of tables');
        const n: Obj = {}; a.push(n); t = n;
      } else {
        let v = t[name];
        if (v === undefined) { v = {}; t[name] = v; }
        if (Array.isArray(v)) { const l = v[v.length - 1]; if (!isObj(l)) this.err('Bad table ' + name); v = l; }
        if (!isObj(v)) this.err('Key ' + name + ' is not a table');
        t = v;
      }
    }
    this.cur = t;
  }

  key(): string[] {
    const out: string[] = [];
    for (;;) {
      this.ws();
      const c = this.peek();
      if (c === '"') out.push(this.basic());
      else if (c === "'") out.push(this.literal());
      else {
        const st = this.i;
        while (this.i < this.s.length && /[A-Za-z0-9_-]/.test(this.peek())) this.i++;
        if (st === this.i) this.err('Expected a key');
        out.push(this.s.slice(st, this.i));
      }
      this.ws();
      if (this.peek() === '.') { this.i++; continue; }
      return out;
    }
  }

  keyval(target: Obj) {
    const keys = this.key();
    this.ws();
    if (this.peek() !== '=') this.err('Expected =');
    this.i++; this.ws();
    const v = this.value();
    let t = target;
    for (let k = 0; k < keys.length - 1; k++) {
      let n = t[keys[k]];
      if (n === undefined) { n = {}; t[keys[k]] = n; }
      if (!isObj(n)) this.err('Key ' + keys[k] + ' is not a table');
      t = n;
    }
    const last = keys[keys.length - 1];
    if (Object.prototype.hasOwnProperty.call(t, last)) this.err('Duplicate key ' + last);
    t[last] = v;
  }

  value(): unknown {
    const c = this.peek();
    if (c === '"') return this.s.startsWith('"""', this.i) ? this.mlBasic() : this.basic();
    if (c === "'") return this.s.startsWith("'''", this.i) ? this.mlLiteral() : this.literal();
    if (c === '[') return this.array();
    if (c === '{') return this.inline();
    if (this.s.startsWith('true', this.i) && !/[A-Za-z0-9_]/.test(this.peek(4) ?? '')) { this.i += 4; return true; }
    if (this.s.startsWith('false', this.i) && !/[A-Za-z0-9_]/.test(this.peek(5) ?? '')) { this.i += 5; return false; }
    const st = this.i;
    while (this.i < this.s.length && /[0-9A-Za-z_+\-.:]/.test(this.peek())) this.i++;
    // datetime with a space between date and time
    if (/^\d{4}-\d{2}-\d{2}$/.test(this.s.slice(st, this.i)) && this.peek() === ' ' && /\d/.test(this.peek(1) ?? '')) {
      this.i++; while (this.i < this.s.length && /[0-9A-Za-z_+\-.:]/.test(this.peek())) this.i++;
    }
    const raw = this.s.slice(st, this.i);
    if (!raw) this.err('Expected a value');
    const num = raw.replace(/_/g, '');
    if (/^[+-]?(0|[1-9]\d*)$/.test(num)) return Number(num);
    if (/^0x[0-9a-fA-F]+$/.test(num)) return parseInt(num.slice(2), 16);
    if (/^0o[0-7]+$/.test(num)) return parseInt(num.slice(2), 8);
    if (/^0b[01]+$/.test(num)) return parseInt(num.slice(2), 2);
    if (/^[+-]?(0|[1-9]\d*)(\.\d+)?([eE][+-]?\d+)?$/.test(num)) return Number(num);
    if (/^[+-]?(inf|nan)$/.test(num)) return Number(num.replace('inf', 'Infinity').replace('nan', 'NaN'));
    if (/^\d{4}-\d{2}-\d{2}([T ]\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:\d{2})?)?$/i.test(raw) || /^\d{2}:\d{2}:\d{2}(\.\d+)?$/.test(raw)) return raw;
    this.err('Unknown value ' + raw.slice(0, 40));
  }

  esc(): string {
    const c = this.s[this.i++];
    const map: Record<string, string> = { b: '\b', t: '\t', n: '\n', f: '\f', r: '\r', '"': '"', '\\': '\\', e: '\x1b' };
    if (c in map) return map[c];
    if (c === 'u' || c === 'U') {
      const n = c === 'u' ? 4 : 8;
      const h = this.s.slice(this.i, this.i + n);
      if (!/^[0-9a-fA-F]+$/.test(h) || h.length !== n) this.err('Bad unicode escape');
      this.i += n;
      return String.fromCodePoint(parseInt(h, 16));
    }
    if (c === 'x') { const h = this.s.slice(this.i, this.i + 2); this.i += 2; return String.fromCharCode(parseInt(h, 16)); }
    this.err('Bad escape \\' + c);
  }
  basic(): string {
    this.i++;
    let out = '';
    for (;;) {
      const c = this.s[this.i++];
      if (c === undefined || c === '\n') this.err('Unterminated string');
      if (c === '"') return out;
      if (c === '\\') out += this.esc(); else out += c;
    }
  }
  literal(): string {
    this.i++;
    const e = this.s.indexOf("'", this.i);
    const nl = this.s.indexOf('\n', this.i);
    if (e < 0 || (nl >= 0 && nl < e)) this.err('Unterminated string');
    const v = this.s.slice(this.i, e); this.i = e + 1; return v;
  }
  mlBasic(): string {
    this.i += 3;
    if (this.peek() === '\n') this.i++; else if (this.peek() === '\r' && this.peek(1) === '\n') this.i += 2;
    let out = '';
    for (;;) {
      if (this.i >= this.s.length) this.err('Unterminated string');
      if (this.s.startsWith('"""', this.i)) {
        let q = 3; while (this.s[this.i + q] === '"' && q < 5) q++;
        out += '"'.repeat(q - 3); this.i += q; return out;
      }
      const c = this.s[this.i++];
      if (c === '\\') {
        if (/[ \t\r\n]/.test(this.peek())) { while (/[ \t\r\n]/.test(this.peek() ?? 'x')) this.i++; continue; }
        out += this.esc();
      } else out += c;
    }
  }
  mlLiteral(): string {
    this.i += 3;
    if (this.peek() === '\n') this.i++; else if (this.peek() === '\r' && this.peek(1) === '\n') this.i += 2;
    const e = this.s.indexOf("'''", this.i);
    if (e < 0) this.err('Unterminated string');
    let end = e; while (this.s[end + 3] === "'" && end - e < 2) end++;
    const v = this.s.slice(this.i, end); this.i = end + 3; return v;
  }
  array(): unknown[] {
    this.i++;
    const out: unknown[] = [];
    for (;;) {
      this.wsnl();
      if (this.peek() === ']') { this.i++; return out; }
      out.push(this.value());
      this.wsnl();
      if (this.peek() === ',') { this.i++; continue; }
      if (this.peek() === ']') { this.i++; return out; }
      this.err('Expected , or ] in array');
    }
  }
  inline(): Obj {
    this.i++;
    const o: Obj = {};
    this.ws();
    if (this.peek() === '}') { this.i++; return o; }
    for (;;) {
      this.ws();
      this.keyval(o);
      this.ws();
      if (this.peek() === ',') { this.i++; continue; }
      if (this.peek() === '}') { this.i++; return o; }
      this.err('Expected , or } in inline table');
    }
  }
}
