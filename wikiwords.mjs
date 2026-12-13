// wikiwords.mjs — pure WikiWord link extraction.
//
// No DOM, no markdown deps, so it imports cleanly in both the browser (served
// at /lib/wikiwords.mjs) and Node (the wiki plugin's server index.mjs).
//
// "References" are the doc ids a body links to: CamelCase WikiWords and
// [Bracketed] forced links — skipping code fences, external search links
// (W:/G:), and !escaped words. This is the single source of truth for the
// reference graph the wiki tree is built from, so the regexes here MUST stay
// in lockstep with WikiWord.process() in markup.mjs (they are copied from it).

// Inline `code` is literal text: a WikiWord inside backticks names a symbol,
// it is not a link. Splitting on the code spans interleaves the runs, so the
// plain text lands on even indices and the code spans on odd.
export function splitInlineCode(line) {
  return line.split(/(`+[^`]*`+)/g);
}

const DOC_ID_RE = /^[A-Za-z0-9_]{3,}$/;
// [Word] forced link — not an image (!), not an existing [text](url).
const BRACKET_RE = /(?<!!)\[([A-Za-z0-9_]+)\](?!\()/g;
// CamelCase WikiWord, with a leading capture (`pre`) so W:/G: prefixes and a
// preceding word char can be distinguished, and a lookahead that skips words
// already inside a [...] span.
const CAMEL_RE = /(^|[^a-zA-Z0-9:_\-=.["'}{\\/[])([!A-Z][A-Z0-9]*[a-z][a-z0-9_]*[A-Z][A-Za-z0-9_]*)(?![^\[]*\])/g;

/**
 * Collect the doc ids a markdown body links to.
 * @param {string} body markdown source
 * @returns {string[]} unique referenced doc ids (validated WikiWords)
 */
export function extractWikiWords(body) {
  if (!body || typeof body !== 'string') return [];
  const ids = new Set();
  let skipping = false, fenceChar = null, fenceLength = 0;

  for (const line of body.split('\n')) {
    // Track ``` / ~~~ code fences; never link inside them.
    const fence = line.match(/^[ \t]*(([`~])\2{2,})/);
    if (fence) {
      if (!skipping) {
        skipping = true; fenceChar = fence[2]; fenceLength = fence[1].length;
      } else if (fence[2] === fenceChar && fence[1].length >= fenceLength) {
        skipping = false; fenceChar = null; fenceLength = 0;
      }
      continue;
    }
    if (skipping) continue;

    // Only the plain runs between inline `code` spans hold references.
    const runs = splitInlineCode(line);
    for (let r = 0; r < runs.length; r += 2) {
      const text = runs[r];
      let m;
      BRACKET_RE.lastIndex = 0;
      while ((m = BRACKET_RE.exec(text)) !== null) {
        if (DOC_ID_RE.test(m[1])) ids.add(m[1]);
      }
      CAMEL_RE.lastIndex = 0;
      while ((m = CAMEL_RE.exec(text)) !== null) {
        const pre = m[1], word = m[2];
        if (word.charAt(0) === '!') continue;        // !Escaped — not a link
        if (pre === 'W:' || pre === 'G:') continue;   // external search links
        if (DOC_ID_RE.test(word)) ids.add(word);
      }
    }
  }
  return Array.from(ids);
}

/**
 * The canonical WikiName of a page name or heading — the case-significant CamelCase
 * token a WikiWord link resolves to. A WikiWord (`PlansAndReports`) and the humanized
 * heading it reads as (`Plans and Reports`) share ONE WikiName: split on whitespace,
 * capitalize each word's first letter, join. Case *within* a word is preserved (so a
 * real WikiWord like `PlansAndReports` is stable), only word-initials are forced up —
 * so a heading's natural spacing and connective casing (`and`) still resolve, while
 * `plansandreports` or a different phrase does not. A page is addressable by a WikiWord
 * iff its `#` heading camelizes to that WikiWord; rename the heading to a different
 * phrase and the old WikiWord no longer finds it.
 *
 * This is the ONE place the rule lives — do NOT lowercase-fold a name anywhere else;
 * WikiWord case is meaning. Every member reader (browser mount, CLI bridge, navIndex)
 * resolves a name through this, so they resolve identically.
 * @param {string} s a WikiWord, a `#` heading, or a title-shaped URL segment
 * @returns {string} the canonical CamelCase WikiName ('' for empty input)
 */
export function wikiName(s) {
  return String(s || '')
    .trim()
    .split(/\s+/)
    .filter(Boolean)
    .map((w) => w.charAt(0).toUpperCase() + w.slice(1))
    .join('');
}
