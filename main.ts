// Fastest Log Secret Redactor: Mask PII & Keys.
//
// The brief defines the result as three JavaScript regex passes in
// order — keys, then emails on the key-redacted text, then cards —
// so this program runs exactly those passes and nothing cleverer
// that could drift from the sealed semantics (matches starting
// inside words, greedy domain give-back, \b card boundaries).
//
// Speed choices:
// - The file is read and written as latin1, a byte-for-byte string
//   mapping: every pattern character is ASCII, non-ASCII bytes are
//   never word characters, and no UTF-8 decode/encode is paid for.
// - Cheap indexOf guards skip a pass when its trigger characters
//   are absent (no '@' means no email; no key prefix, no key).
// - One read, one write, no line splitting: matches may sit
//   anywhere, and every other byte must survive untouched.
// - The card pass has no guard: digits are in every real log, and
//   a guard would cost a scan to save nothing.
import { readFileSync, readdirSync, writeFileSync, mkdirSync } from 'node:fs';

const inDir = process.env.MAKEFUN_INPUT_DIR || '/input';
const outDir = process.env.MAKEFUN_OUTPUT_DIR || '/output';
const file = readdirSync(inDir).find((f) => f.endsWith('.in'));

let text = readFileSync(inDir + '/' + file, 'latin1');

if (text.includes('sk_') || text.includes('pk_') || text.includes('mfk_')) {
  text = text.replace(/(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g, '[KEY]');
}
if (text.includes('@')) {
  text = text.replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, '[EMAIL]');
}
text = text.replace(/\b(?:\d{4}[- ]?){3}\d{4}\b/g, '[CARD]');

mkdirSync(outDir, { recursive: true });
writeFileSync(outDir + '/' + file.replace(/\.in$/, '.out'), text, 'latin1');
