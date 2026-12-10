// An advisory's description, read as blocks rather than as lines.
//
// GHSA and OSV send Markdown that was hard-wrapped at about 70 columns by
// whoever wrote it. Shown with every newline kept, a sentence broke wherever
// the author's editor happened to wrap, in a column twice that wide, and
// `### Summary` and a row of dashes appeared as typed. A paragraph's lines
// belong to one paragraph, and the reader's own width decides where it
// wraps. Code is the exception, and it stays exactly as written, with a
// scrollbar rather than a wrap inside a statement.
//
// Pure, and everything it emits is escaped first: a description is
// third-party text, and the one this was written against carries an <img>.

import { esc } from './text.ts';

type Block =
  | { kind: 'paragraph'; text: string }
  | { kind: 'heading'; text: string }
  | { kind: 'code'; text: string }
  | { kind: 'list'; ordered: boolean; items: string[] }
  | { kind: 'rule' };

const FENCE = /^\s*(`{3,}|~{3,})/;
const HEADING = /^\s{0,3}#{1,6}\s+(.*?)\s*#*\s*$/;
// "[Vulnerability Type]" alone on its line: the section titles of the form
// CVE requests are written in, which many advisories paste in whole.
const LABEL = /^\s{0,3}\[([^\]\n]{1,60})\]\s*$/;
// Three or more of one of -, * or _, optionally spaced, and nothing else.
const RULE = /^\s{0,3}([-*_])(?:\s*\1){2,}\s*$/;
const BULLET = /^\s{0,3}([-*+])\s+(.*)$/;
const NUMBERED = /^\s{0,3}\d{1,9}[.)]\s+(.*)$/;
// Four spaces or a tab: Markdown's indented code, which is how half of these
// advisories quote a stack trace or a request.
const INDENTED = /^(?: {4}|\t)/;

const isBlank = (line: string): boolean => line.trim() === '';

// A line that opens a new item rather than continuing a sentence. Joining
// every line of a paragraph read hard-wrapped prose correctly and ran
// "CWE-639: ..." and "CWE-862: ..." together, and three Java method names
// into one line that then broke inside a name. Only these keep their break;
// anything else is the author's editor wrapping, and reflows.
const ITEM_STARTS: RegExp[] = [
  /^(?:CVE|CWE|GHSA|OSV|PYSEC|RUSTSEC|GO)-\w/i,  // an identifier
  /^[A-Z][\w ()/&.-]{0,30}?\s*:\s/,               // "File: ...", "Tenant A (attacker) : ..."
  /^[a-z_$][\w$]*(?:\.[\w$]+){2,}/,               // org.example.Class#method
  /^[\w.-]+(?:\/[\w.-]+){2,}/,                    // a/path/with/parts
];

export function startsItem(line: string): boolean {
  const trimmed = line.trim();
  return ITEM_STARTS.some((re) => re.test(trimmed));
}

/** A paragraph's lines as one text: soft wraps become spaces, and a break
 * before a new item stays a break, as "\n". */
function joinLines(lines: string[]): string {
  return lines.reduce((text, line, i) => (i === 0 ? line : `${text}${startsItem(line) ? '\n' : ' '}${line}`), '');
}

/** The description split into blocks, in order. */
export function proseBlocks(text: string): Block[] {
  const lines = text.replace(/\r\n?/g, '\n').split('\n');
  const blocks: Block[] = [];
  let paragraph: string[] = [];
  let list: { ordered: boolean; items: string[] } | null = null;

  const flushParagraph = (): void => {
    if (paragraph.length) blocks.push({ kind: 'paragraph', text: joinLines(paragraph) });
    paragraph = [];
  };
  const flushList = (): void => {
    if (list) blocks.push({ kind: 'list', ordered: list.ordered, items: list.items });
    list = null;
  };
  const flush = (): void => {
    flushParagraph();
    flushList();
  };

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] ?? '';

    const fence = FENCE.exec(line);
    if (fence) {
      flush();
      const marker = fence[1] ?? '```';
      const body: string[] = [];
      i++;
      // An unclosed fence runs to the end, as Markdown has it.
      while (i < lines.length && !(lines[i] ?? '').trim().startsWith(marker)) {
        body.push(lines[i] ?? '');
        i++;
      }
      blocks.push({ kind: 'code', text: dedent(body).join('\n') });
      continue;
    }

    if (isBlank(line)) {
      flush();
      continue;
    }

    // Indented code starts only where a paragraph could not continue: after
    // a blank line or another block. Inside a paragraph an indent is just a
    // wrapped line the author nudged.
    if (INDENTED.test(line) && !paragraph.length && !list) {
      const body: string[] = [];
      while (i < lines.length) {
        const next = lines[i] ?? '';
        if (!isBlank(next) && !INDENTED.test(next)) break;
        body.push(next);
        i++;
      }
      i--;
      while (body.length && isBlank(body[body.length - 1] ?? '')) body.pop();
      blocks.push({ kind: 'code', text: dedent(body).join('\n') });
      continue;
    }

    const heading = HEADING.exec(line) ?? LABEL.exec(line);
    if (heading) {
      flush();
      if (heading[1]) blocks.push({ kind: 'heading', text: heading[1].trim() });
      continue;
    }

    // Before the bullet test: "- - -" is a rule, and so is "---", which as a
    // bullet would be an item reading "--".
    if (RULE.test(line)) {
      flush();
      blocks.push({ kind: 'rule' });
      continue;
    }

    const bullet = BULLET.exec(line);
    const numbered = bullet ? null : NUMBERED.exec(line);
    if (bullet || numbered) {
      flushParagraph();
      const ordered = Boolean(numbered);
      if (list && list.ordered !== ordered) flushList();
      if (!list) list = { ordered, items: [] };
      list.items.push(((bullet ? bullet[2] : numbered?.[1]) ?? '').trim());
      continue;
    }

    // A wrapped line of the item above it.
    if (list && list.items.length) {
      list.items[list.items.length - 1] += ` ${line.trim()}`;
      continue;
    }

    paragraph.push(line.trim());
  }
  flush();
  return blocks;
}

/** Remove the indent every non-blank line shares, so a fenced block that the
 * author indented inside a list does not arrive pushed to the right. */
function dedent(lines: string[]): string[] {
  const indents = lines.filter((l) => !isBlank(l)).map((l) => /^[ \t]*/.exec(l)?.[0].length ?? 0);
  const common = indents.length ? Math.min(...indents) : 0;
  return lines.map((l) => l.slice(Math.min(common, /^[ \t]*/.exec(l)?.[0].length ?? 0)));
}

// Shorter than this, a word fits any column the detail view has.
const LONG_WORD = 24;

/** Escaped text in which a long word may break after its own . / # or _,
 * and nowhere else. On a phone, "org.openremote.manager.alarm.
 * AlarmResourceImpl#removeAlarms()" broke as "...AlarmResourceImpl#r" /
 * "emoveAlarms()", because the only rule left was to break anywhere. Each
 * piece is escaped on its own, so a <wbr> can never land inside an entity. */
export function breakableHtml(text: string): string {
  return text.split(/(\s+)/).map((word) => {
    if (word.length < LONG_WORD || /\s/.test(word)) return esc(word);
    return word.split(/(?<=[./#_])/).map(esc).join('<wbr>');
  }).join('');
}

/** Escaped text with `code spans` set in the mono face. Nothing else in a
 * description is formatted: it is evidence to read, not a page to lay out. */
export function inlineHtml(text: string): string {
  return text
    .split(/(`[^`\n]+`)/)
    .map((piece) => (piece.length > 2 && piece.startsWith('`') && piece.endsWith('`')
      ? `<code>${breakableHtml(piece.slice(1, -1))}</code>`
      : breakableHtml(piece)))
    .join('');
}

/** A paragraph's kept breaks are line breaks; everything else flows. */
function paragraphHtml(text: string): string {
  return text.split('\n').map(inlineHtml).join('<br>');
}

export function proseHtml(text: string): string {
  return proseBlocks(text).map((block) => {
    switch (block.kind) {
      case 'paragraph':
        return `<p>${paragraphHtml(block.text)}</p>`;
      case 'heading':
        return `<p class="prose-heading">${inlineHtml(block.text)}</p>`;
      case 'code':
        return `<pre class="prose-code"><code>${esc(block.text)}</code></pre>`;
      case 'list': {
        const tag = block.ordered ? 'ol' : 'ul';
        return `<${tag} class="prose-list">${block.items.map((item) => `<li>${inlineHtml(item)}</li>`).join('')}</${tag}>`;
      }
      case 'rule':
        return '<hr class="prose-rule">';
    }
  }).join('');
}
