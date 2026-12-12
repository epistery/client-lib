/**
 * MarkUp - Wiki markdown renderer with extensions
 *
 * Adapted from wiki-mixin for the epistery wiki. Browser-side: uses marked for
 * markdown and Mermaid for diagrams (both loaded from CDN at runtime). Served
 * by the shell at /lib/markup.mjs; its `./wikiwords.mjs` import resolves to the
 * sibling served file in the browser and to the package file in Node.
 */

import { extractWikiWords, splitInlineCode } from './wikiwords.mjs';

// Apply `fn` to the PROSE of a markdown body — every line outside a ``` / ~~~
// fence, and within a line every segment outside an inline `code` span. One
// walker, so WikiWords and @mentions agree on what is code and stays literal.
function transformProse(body, fn) {
  let newLines = [];
  let skipping = false;
  let fenceChar = null;
  let fenceLength = 0;

  for (let line of body.split('\n')) {
    // Check for code fence start/end: ``` or ~~~, 3 or more chars
    // A fence can be indented — inside a list item it always is. Group 1 is
    // the run itself, group 2 its character, so the indent is not counted.
    const fenceMatch = line.match(/^[ \t]*(([`~])\2{2,})/);

    if (fenceMatch) {
      if (!skipping) {
        // Starting a code block
        skipping = true;
        fenceChar = fenceMatch[2];
        fenceLength = fenceMatch[1].length;
      } else if (fenceMatch[2] === fenceChar && fenceMatch[1].length >= fenceLength) {
        // Ending a code block - must match the opening fence char and be at least as long
        skipping = false;
        fenceChar = null;
        fenceLength = 0;
      }
      // Always push fence lines without processing
      newLines.push(line);
      continue;
    }

    if (!skipping) {
      // Inline `code` spans stay literal — see splitInlineCode.
      line = splitInlineCode(line).map((seg, i) => (i % 2 ? seg : fn(seg))).join('');
    }
    newLines.push(line);
  }
  return newLines.join('\n');
}

// WikiWord processor - converts CamelCase words to wiki links
class WikiWord {
  constructor(basePath = '/wiki') {
    this.basePath = basePath;
  }

  process(body, currentDocId = '') {
    return transformProse(body, (seg) => {
      // To force a link not in camel case surround the word in brackets
      // Skip image syntax (![...]) and existing markdown links ([...](...))
      seg = seg.replace(/(?<!!)\[([A-Za-z0-9_]+)\](?!\()/g, (match, word) => {
        return `[${word}](${this.basePath}/${word})`;
      });
      // Match CamelCase WikiWords, but avoid matching words already in markdown links
      // The negative lookbehind (?<![[(]) prevents matching inside [text] or already-created [text](url)
      seg = seg.replace(/(^|[^a-zA-Z0-9:_\-=.["'}{\\/[])([!A-Z][A-Z0-9]*[a-z][a-z0-9_]*[A-Z][A-Za-z0-9_]*)(?![^\[]*\])/g, (match, pre, word) => {
        if (word.charAt(0) === '!') return pre + (word.slice(1));
        else if (pre === "W:") return `[${word}](wikipedia.org?s=${word})`;
        else if (pre === "G:") return `[${word}](google.com?s=${word})`;
        else return `${pre}[${word}](${this.basePath}/${word})`;
      });
      return seg;
    });
  }
}

// @mentions — `@mjs` is how people write a name, and the @ is how this host
// writes an identity's address (/@mjs). A mention links to that identity's page,
// where the host resolves the name. Not after a word character (an email
// address), a slash or a dot (a URL path), and not inside an existing [link].
// A name may hold inner dots (a domain, @epistery.com) but never ends on one —
// that is the sentence's full stop.
const MENTION_RE = /(^|[^A-Za-z0-9_@./:\-])@([A-Za-z][A-Za-z0-9_-]*(?:\.[A-Za-z0-9_-]+)*)(?![^\[]*\])/g;

function linkMentions(seg) {
  return seg.replace(MENTION_RE, (m, pre, name) => `${pre}[@${name}](#/@${encodeURIComponent(name)})`);
}

const escText = (s) => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

/**
 * Plain text → safe HTML with its @mentions linked — for the surfaces that show
 * text, not markdown (a comment, a short message). The same rule as render().
 */
export function mentionHtml(text) {
  return escText(text).replace(MENTION_RE, (m, pre, name) =>
    `${pre}<a class="mention" href="#/@${encodeURIComponent(name)}">@${name}</a>`);
}

export default class MarkUp {
  constructor(options = {}) {
    // WikiWord auto-linking is wiki-specific. Plugins like message-board
    // pass `noWikiWord: true` so CamelCase in post bodies stays inert.
    this.wikiWordEnabled = !options.noWikiWord;
    if (this.wikiWordEnabled) {
      this.wikiWord = new WikiWord(options.basePath || '/wiki');
    }
    this.marked = null;
    this.mermaidInitialized = false;
  }

  /**
   * Initialize the renderer
   * Must be called before render()
   */
  async init() {
    // Dynamic import marked
    if (!this.marked) {
      const { marked } = await import('https://cdn.jsdelivr.net/npm/marked@12.0.0/lib/marked.esm.js');
      this.marked = marked;

      // Configure marked - allow raw HTML to pass through
      this.marked.setOptions({
        gfm: true,
        breaks: false,
        sanitize: false,  // Don't sanitize HTML
        smartypants: false
      });
    }

    // Initialize Mermaid
    if (!this.mermaidInitialized && typeof window !== 'undefined') {
      await this.initMermaid();
    }
  }

  /**
   * Initialize Mermaid diagram renderer
   */
  async initMermaid() {
    if (typeof window === 'undefined') return;
    if (this.mermaidInitialized) return;
    if (window.mermaid) { this.mermaidInitialized = true; return; }

    // Mermaid is OPTIONAL — it renders diagrams, not prose. A failure here must
    // NEVER reject: render() awaits init(), so a throw would abort the whole doc
    // and showDoc's catch would drop it to RAW markdown (the outage this fixes).
    // Mark initialized up front (load at most once, never retry per render) and
    // swallow every failure — markdown always renders; diagrams simply don't.
    this.mermaidInitialized = true;

    try {
      // Served by the HOST at /lib/mermaid.min.js — a console route (like /lib/jsqr.js)
      // that sends mermaid's dist from the shell's node_modules. Never a public CDN:
      // a pinned build (no `@11` drift) and no third-party origin reading page loads.
      // UMD bundle — sets window.mermaid when loaded as a classic <script>.
      await new Promise((resolve, reject) => {
        const script = document.createElement('script');
        script.src = '/lib/mermaid.min.js';
        script.onload = resolve;
        script.onerror = () => reject(new Error('mermaid script failed to load'));
        document.head.appendChild(script);
      });
      if (!window.mermaid) throw new Error('mermaid global missing after load');
      // Built-in dagre layout — no ELK plugin (one less dependency, one less CDN).
      window.mermaid.initialize({
        startOnLoad: false,
        theme: 'default',
        securityLevel: 'loose',
        flowchart: { nodeSpacing: 60, rankSpacing: 100 }
      });
    } catch (err) {
      console.warn('[MarkUp] Mermaid unavailable; diagrams will not render (markdown is unaffected):', err?.message || err);
    }
  }

  /**
   * Render markdown to HTML
   * @param {string} body - Markdown content
   * @param {object} options - Render options
   * @returns {Promise<string>} HTML content
   */
  async render(body, options = {}) {
    await this.init();

    // Process WikiWords first (properly skips code blocks now). Skipped
    // entirely for plugins that opted out (e.g. message-board posts).
    const wordified = transformProse(this.wikiWordEnabled
      ? this.wikiWord.process(body, options._pid)
      : body, linkMentions);

    // Render markdown (this will convert ```mermaid to <pre><code class="language-mermaid">)
    let result = await this.marked.parse(wordified);

    // Post-process: convert mermaid code blocks to mermaid containers
    result = this.convertMermaidBlocks(result);

    // Add default styles
    result += `
<style>
.doclet-render h1 { margin-top: 0; }
.mermaid-container { margin: 1em 0; }
.frame-set { display: flex; flex-wrap: wrap; gap: 1em; }
.frame-container { flex: 1; min-width: 300px; }
.frame-container.titled { border: 1px solid #ccc; border-radius: 4px; }
.frame-title { background: #f5f5f5; padding: 0.5em 1em; font-weight: bold; }
.frame-container iframe { width: 100%; height: 400px; border: none; }
</style>`;

    return result;
  }

  /**
   * Convert mermaid code blocks to mermaid containers
   * Processes HTML after marked.js rendering
   */
  convertMermaidBlocks(html) {
    let blockId = 0;

    // Find <pre><code class="language-mermaid"> blocks and convert to mermaid containers
    // marked.js converts ```mermaid to <pre><code class="language-mermaid">
    html = html.replace(/<pre><code class="language-mermaid">([\s\S]*?)<\/code><\/pre>/g, (match, content) => {
      const id = `mermaid-${++blockId}`;
      // Content is already HTML-encoded by marked, we need to decode it for Mermaid
      const decoded = this.decodeHtml(content);
      return `<div class="mermaid-container" id="${id}">${decoded}</div>`;
    });

    return html;
  }

  /**
   * Decode HTML entities
   */
  decodeHtml(html) {
    const txt = document.createElement('textarea');
    txt.innerHTML = html;
    return txt.value;
  }

  /**
   * Post-process rendered HTML to initialize Mermaid diagrams
   * Call this after inserting rendered HTML into the DOM
   */
  async renderMermaidDiagrams(container) {
    if (typeof window === 'undefined' || !window.mermaid) return;

    const mermaidElements = container.querySelectorAll('.mermaid-container');
    for (const el of mermaidElements) {
      try {
        const id = el.id;
        const content = el.textContent;
        const { svg } = await window.mermaid.render(id + '-svg', content);
        el.innerHTML = svg;
      } catch (error) {
        console.error('[MarkUp] Mermaid render error:', error);
        el.innerHTML = `<pre class="mermaid-error">Diagram error: ${error.message}</pre>`;
      }
    }
  }

  /**
   * Escape HTML entities
   */
  escapeHtml(text) {
    const div = document.createElement('div');
    div.textContent = text;
    return div.innerHTML;
  }

  /**
   * List the doc ids this body links to (CamelCase + [Bracketed] WikiWords).
   * Used to build the wiki's reference-graph hierarchy. Returns [] for plugins
   * that disabled WikiWord linking (e.g. message-board posts).
   * @param {string} body markdown source
   * @returns {string[]} unique referenced doc ids
   */
  extractLinks(body) {
    if (!this.wikiWordEnabled) return [];
    return extractWikiWords(body);
  }
}

// Export for use as ES module or in browser
if (typeof window !== 'undefined') {
  window.MarkUp = MarkUp;
}
