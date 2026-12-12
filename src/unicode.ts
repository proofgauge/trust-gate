/** Hidden-character checks. Code points verified against the Unicode Character Database (UnicodeData.txt). */

export interface UnicodeHit { rule: 'UNICODE_BIDI' | 'UNICODE_TAG' | 'UNICODE_ZERO_WIDTH' | 'UNICODE_VARIATION_RUN'; line: number; column: number; cp: number; cps: number[]; count: number; positions: string[]; decoded?: string; lineText: string }

const BIDI = new Set([0x202a, 0x202b, 0x202c, 0x202d, 0x202e, 0x2066, 0x2067, 0x2068, 0x2069]);
// zero-width and other invisible formatting characters
const ZW = new Set([0x200b, 0x200c, 0x200d, 0xfeff, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0x180e, 0x00ad, 0x200e, 0x200f, 0x061c]);
const isTag = (cp: number) => cp >= 0xe0000 && cp <= 0xe007f;
const isVS = (cp: number) => (cp >= 0xfe00 && cp <= 0xfe0f) || (cp >= 0xe0100 && cp <= 0xe01ef);
const PICT = /\p{Extended_Pictographic}|\p{Emoji_Modifier}|\p{Regional_Indicator}/u;
// Scripts where ZWJ / ZWNJ are ordinary spelling (Arabic, Persian, Indic, etc.)
const JOINING_SCRIPT = /[\p{Script=Arabic}\p{Script=Devanagari}\p{Script=Bengali}\p{Script=Gurmukhi}\p{Script=Gujarati}\p{Script=Oriya}\p{Script=Tamil}\p{Script=Telugu}\p{Script=Kannada}\p{Script=Malayalam}\p{Script=Sinhala}\p{Script=Syriac}\p{Script=Hebrew}\p{Script=Khmer}\p{Script=Myanmar}]/u;

export function hex(cp: number): string { return 'U+' + cp.toString(16).toUpperCase().padStart(4, '0'); }

/** Makes every invisible or control character visible as ⟦U+XXXX⟧. */
export function visible(s: string): string {
  let out = '';
  let tagRun = 0;
  const flush = () => { if (tagRun) { out += '⟦' + tagRun + ' hidden tag chars⟧'; tagRun = 0; } };
  for (const ch of s) {
    const cp = ch.codePointAt(0)!;
    if (isTag(cp)) { tagRun++; continue; }
    flush();
    if (BIDI.has(cp) || ZW.has(cp) || isTag(cp) || isVS(cp) || (cp < 0x20 && cp !== 0x09) || (cp >= 0x7f && cp < 0xa0)) out += '⟦' + hex(cp) + '⟧';
    else out += ch;
  }
  flush();
  return out;
}

export function scanUnicode(text: string): UnicodeHit[] {
  const chars = Array.from(text);
  const hits = new Map<string, UnicodeHit>();
  let line = 1, col = 1;
  let lineStart = 0;
  const lineTextAt = (idx: number) => {
    let e = idx; while (e < chars.length && chars[e] !== '\n') e++;
    return chars.slice(lineStart, e).join('');
  };
  let tagRun = '';
  let vsRun = 0;
  const add = (rule: UnicodeHit['rule'], cp: number, idx: number) => {
    const h = hits.get(rule);
    if (h) { h.count++; if (h.positions.length < 5) h.positions.push(line + ':' + col); if (!h.cps.includes(cp) && h.cps.length < 8) h.cps.push(cp); }
    else hits.set(rule, { rule, line, column: col, cp, cps: [cp], count: 1, positions: [line + ':' + col], lineText: lineTextAt(idx) });
  };
  for (let i = 0; i < chars.length; i++) {
    const ch = chars[i];
    const cp = ch.codePointAt(0)!;
    if (BIDI.has(cp)) add('UNICODE_BIDI', cp, i);
    else if (isTag(cp)) {
      add('UNICODE_TAG', cp, i);
      if (cp >= 0xe0020 && cp <= 0xe007e) tagRun += String.fromCharCode(cp - 0xe0000);
    } else if (ZW.has(cp)) {
      const prev = chars[i - 1] ?? '', next = chars[i + 1] ?? '';
      const bomAtStart = cp === 0xfeff && i === 0;
      const emojiJoin = (cp === 0x200d || cp === 0x200c) && (PICT.test(prev) || PICT.test(next) || isVS(prev.codePointAt(0) ?? 0));
      const scriptJoin = (cp === 0x200c || cp === 0x200d || cp === 0x200e || cp === 0x200f || cp === 0x061c) && (JOINING_SCRIPT.test(prev) || JOINING_SCRIPT.test(next));
      if (!bomAtStart && !emojiJoin && !scriptJoin) add('UNICODE_ZERO_WIDTH', cp, i);
    }
    if (isVS(cp)) { vsRun++; if (vsRun === 4) add('UNICODE_VARIATION_RUN', cp, i); } else vsRun = 0;
    if (ch === '\n') { line++; col = 1; lineStart = i + 1; } else col++;
  }
  const t = hits.get('UNICODE_TAG');
  if (t && tagRun) t.decoded = tagRun.slice(0, 200);
  return [...hits.values()];
}
