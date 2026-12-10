// prose.ts: an advisory's description, read as blocks. The contract is that
// a paragraph wraps where the reader's width says and nowhere else, and that
// code keeps every line exactly where its author put it.

import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { breakableHtml, inlineHtml, proseBlocks, proseHtml } from '../../frontend/src/prose.ts';

// The description that prompted this, as GHSA serves it (GHSA-h3m5-97jq-qjrf),
// cut down: hard-wrapped near 70 columns, a Markdown heading, a row of dashes,
// indented and fenced code, a numbered list and an <img>.
const OPENREMOTE = [
  '### Summary',
  'OpenRemote Manager is vulnerable to a cross-tenant Insecure Direct',
  'Object Reference (IDOR) in the bulk alarm deletion endpoint. An',
  'authenticated user in any realm can delete alarms belonging to other',
  'realms (tenants) by supplying arbitrary alarm IDs.',
  '',
  '------------------------------------------',
  '',
  '[Additional Information]',
  'The singular removeAlarm() method correctly validates that the',
  "target alarm's realm matches the caller's access:",
  '',
  '    // CORRECT (singular):',
  '    SentAlarm alarm = alarmService.getAlarm(alarmId);',
  '    if (!isRealmActiveAndAccessible(alarm.getRealm())) {',
  '        throw new ForbiddenException(...);',
  '    }',
  '',
  'The plural removeAlarms() method is missing this per-alarm realm',
  'check:',
  '',
  '```',
  ' // VULNERABLE (plural):',
  'public void removeAlarms(RequestParams requestParams, List<Long> alarmIds) {',
  '    List<SentAlarm> alarms = alarmService.getAlarms(alarmIds);  // no realm filter',
  '}',
  '',
  '```',
  '[Attack Vectors]',
  '1. Attacker registers or obtains any low-privilege account in any realm',
  '   on the target OpenRemote installation (or uses an existing account).',
  '2. Attacker issues a single bulk delete request containing IDs of',
  '   alarms belonging to victim realm(s).',
  '',
  '<img width="1280" height="404" alt="image" src="https://github.com/user-attachments/assets/x" />',
  '',
  '[Vulnerability Type]',
  'Insecure Direct Object Reference (IDOR) / Missing Authorization',
  'CWE-639: Authorization Bypass Through User-Controlled Key',
  'CWE-862: Missing Authorization',
  '',
  '[Affected Component]',
  'org.openremote.manager.alarm.AlarmResourceImpl#removeAlarms()',
  'org.openremote.manager.alarm.AlarmService#getAlarms(List<Long>)',
  '',
  'File: manager/src/main/java/org/openremote/manager/alarm/AlarmResourceImpl.java',
  'File: manager/src/main/java/org/openremote/manager/alarm/AlarmService.java',
  '',
  '[Affected Product Code Base]',
  'OpenRemote Manager - current version as of 2026',
  '(github.com/openremote/openremote)',
].join('\n');

const kinds = (text: string): string[] => proseBlocks(text).map((b) => b.kind);

describe('paragraphs', () => {
  test("a hard-wrapped paragraph is one paragraph, wrapped by the reader's width", () => {
    const [first] = proseBlocks('An authenticated user in any realm can delete\nalarms belonging to other realms.');
    assert.deepEqual(first, {
      kind: 'paragraph',
      text: 'An authenticated user in any realm can delete alarms belonging to other realms.',
    });
  });

  test('a blank line separates two paragraphs', () => {
    assert.deepEqual(kinds('one\ntwo\n\nthree'), ['paragraph', 'paragraph']);
  });

  test('Windows line endings read the same', () => {
    assert.deepEqual(proseBlocks('one\r\ntwo\r\n\r\nthree'), proseBlocks('one\ntwo\n\nthree'));
  });

  test('an indented line inside a paragraph is a nudged wrap, not code', () => {
    assert.deepEqual(kinds('This sentence wraps\n    onto an indented line.'), ['paragraph']);
  });

  test('nothing in, nothing out', () => {
    assert.deepEqual(proseBlocks(''), []);
    assert.deepEqual(proseBlocks('\n\n  \n'), []);
  });
});

describe('structure the author meant', () => {
  test('a Markdown heading is a heading, without its hashes', () => {
    assert.deepEqual(proseBlocks('### Summary'), [{ kind: 'heading', text: 'Summary' }]);
    assert.deepEqual(proseBlocks('## Impact ##'), [{ kind: 'heading', text: 'Impact' }]);
  });

  test('a row of dashes is a rule, not a list item or a paragraph of dashes', () => {
    for (const rule of ['---', '------------------------------------------', '- - -', '***', '___']) {
      assert.deepEqual(kinds(rule), ['rule'], rule);
    }
  });

  test('a numbered list keeps its items, and a wrapped item stays one item', () => {
    const [list] = proseBlocks('1. First step that wraps\n   onto a second line.\n2. Second step.');
    assert.deepEqual(list, {
      kind: 'list',
      ordered: true,
      items: ['First step that wraps onto a second line.', 'Second step.'],
    });
  });

  test('a bulleted list is unordered', () => {
    const [list] = proseBlocks('- one\n* two\n+ three');
    assert.equal(list?.kind, 'list');
    assert.equal(list?.kind === 'list' && list.ordered, false);
    assert.equal(list?.kind === 'list' && list.items.length, 3);
  });
});

describe('code', () => {
  test('a fenced block keeps every line and its relative indent', () => {
    const [code] = proseBlocks('```java\nif (x) {\n    y();\n}\n```');
    assert.deepEqual(code, { kind: 'code', text: 'if (x) {\n    y();\n}' });
  });

  test('an unclosed fence runs to the end, as Markdown has it', () => {
    assert.deepEqual(proseBlocks('```\nline one\nline two'), [{ kind: 'code', text: 'line one\nline two' }]);
  });

  test('an indented block after a blank line is code, with the indent removed', () => {
    const blocks = proseBlocks('Look:\n\n    first();\n        nested();\n    last();\n\nAfter.');
    assert.deepEqual(blocks.map((b) => b.kind), ['paragraph', 'code', 'paragraph']);
    assert.deepEqual(blocks[1], { kind: 'code', text: 'first();\n    nested();\nlast();' });
  });

  test('a blank line inside indented code does not end it', () => {
    const blocks = proseBlocks('    a();\n\n    b();');
    assert.deepEqual(blocks, [{ kind: 'code', text: 'a();\n\nb();' }]);
  });
});

describe('breaks the author meant', () => {
  test('an identifier, a label or a path opens a new line', () => {
    assert.equal(proseBlocks('Summary of it\nCWE-79: Cross-site Scripting')[0]?.kind === 'paragraph'
      && (proseBlocks('Summary of it\nCWE-79: Cross-site Scripting')[0] as { text: string }).text,
      'Summary of it\nCWE-79: Cross-site Scripting');
    for (const next of ['CVE-2026-1234 is fixed', 'File: a.txt', 'Fixed in : 1.2',
                        'org.example.pkg.Class#method()', 'src/main/java/App.java']) {
      const [block] = proseBlocks(`a line before\n${next}`);
      assert.ok(block?.kind === 'paragraph' && block.text.includes('\n'), next);
    }
  });

  test('ordinary prose that merely starts with a capital still reflows', () => {
    for (const next of ['Object Reference (IDOR) in the', 'and then the user', 'e.g. a request', '(the realm)']) {
      const [block] = proseBlocks(`a wrapped line of prose\n${next}`);
      assert.ok(block?.kind === 'paragraph' && !block.text.includes('\n'), next);
    }
  });

  test('a kept break is a <br>, and only a kept break', () => {
    assert.equal(proseHtml('one\ntwo\nCWE-1: x'), '<p>one two<br>CWE-1: x</p>');
  });
});

describe('long words', () => {
  test('a long name may break after its own punctuation, and only there', () => {
    const html = breakableHtml('org.openremote.manager.alarm.AlarmResourceImpl#removeAlarms()');
    assert.equal(html.replaceAll('<wbr>', ''), 'org.openremote.manager.alarm.AlarmResourceImpl#removeAlarms()');
    assert.ok(html.includes('AlarmResourceImpl#<wbr>removeAlarms()'), html);
    for (const piece of html.split('<wbr>')) assert.match(piece, /[./#_]$|\)$/, piece);
  });

  test('a short word is left alone', () => {
    assert.equal(breakableHtml('see a.b'), 'see a.b');
  });

  test('a break never lands inside an escaped character', () => {
    const html = breakableHtml("it's.a.very.long.name.with.quotes'and#hashes");
    assert.ok(!/&[#\w]*<wbr>/.test(html), html);
    assert.ok(html.includes('&#39;'), html);
  });
});

describe('html', () => {
  test('third-party markup is text, everywhere it can appear', () => {
    const html = proseHtml('<img src=x onerror=alert(1)>\n\n```\n<script>alert(1)</script>\n```\n\n- <b>x</b>');
    assert.ok(!/<img|<script|<b>/.test(html), html);
    assert.match(html, /&lt;img/);
    assert.match(html, /&lt;script&gt;/);
  });

  test('a code span is set in the mono face and still escaped', () => {
    assert.equal(inlineHtml('call `removeAlarms()` now'), 'call <code>removeAlarms()</code> now');
    assert.equal(inlineHtml('`<b>`'), '<code>&lt;b&gt;</code>');
    assert.equal(inlineHtml('a lone ` backtick'), 'a lone ` backtick');
  });

  test('each block kind has its element', () => {
    const html = proseHtml('### Summary\n\ntext\n\n---\n\n- item\n\n1. step\n\n```\ncode\n```');
    assert.match(html, /<p class="prose-heading">Summary<\/p>/);
    assert.match(html, /<p>text<\/p>/);
    assert.match(html, /<hr class="prose-rule">/);
    assert.match(html, /<ul class="prose-list"><li>item<\/li><\/ul>/);
    assert.match(html, /<ol class="prose-list"><li>step<\/li><\/ol>/);
    assert.match(html, /<pre class="prose-code"><code>code<\/code><\/pre>/);
  });
});

describe('the advisory that prompted this', () => {
  const blocks = proseBlocks(OPENREMOTE);

  test('no paragraph breaks where the author wrapped', () => {
    for (const block of blocks) {
      if (block.kind === 'heading') assert.ok(!block.text.includes('\n'), block.text);
    }
    const summary = blocks.find((b) => b.kind === 'paragraph');
    assert.equal(summary?.kind === 'paragraph' && summary.text,
                 'OpenRemote Manager is vulnerable to a cross-tenant Insecure Direct Object '
                 + 'Reference (IDOR) in the bulk alarm deletion endpoint. An authenticated user '
                 + 'in any realm can delete alarms belonging to other realms (tenants) by '
                 + 'supplying arbitrary alarm IDs.');
  });

  test('both pieces of code keep their lines', () => {
    const code = blocks.filter((b) => b.kind === 'code');
    assert.equal(code.length, 2);
    assert.ok(code.every((b) => b.kind === 'code' && b.text.split('\n').length >= 3));
    assert.match(code[0]?.kind === 'code' ? code[0].text : '', /^\/\/ CORRECT \(singular\):\nSentAlarm/);
  });

  test('the heading, the rule and the steps are what they look like', () => {
    assert.deepEqual(blocks[0], { kind: 'heading', text: 'Summary' });
    assert.ok(blocks.some((b) => b.kind === 'rule'));
    const steps = blocks.find((b) => b.kind === 'list');
    assert.equal(steps?.kind === 'list' && steps.items.length, 2);
  });

  test('the CVE form keeps one item to a line', () => {
    const paragraphs = blocks.filter((b) => b.kind === 'paragraph').map((b) => b.kind === 'paragraph' ? b.text : '');
    assert.ok(paragraphs.includes(
      'Insecure Direct Object Reference (IDOR) / Missing Authorization\n'
      + 'CWE-639: Authorization Bypass Through User-Controlled Key\n'
      + 'CWE-862: Missing Authorization'), paragraphs.join('\n---\n'));
    assert.ok(paragraphs.includes(
      'org.openremote.manager.alarm.AlarmResourceImpl#removeAlarms()\n'
      + 'org.openremote.manager.alarm.AlarmService#getAlarms(List<Long>)'));
    assert.ok(paragraphs.some((p) => p.startsWith('File: manager/') && p.split('\n').length === 2));
  });

  test('a continuation still joins, even after a short line', () => {
    const paragraphs = blocks.filter((b) => b.kind === 'paragraph').map((b) => b.kind === 'paragraph' ? b.text : '');
    assert.ok(paragraphs.includes(
      'OpenRemote Manager - current version as of 2026 (github.com/openremote/openremote)'));
  });

  test('a section title in brackets stands on its own line', () => {
    const headings = blocks.filter((b) => b.kind === 'heading').map((b) => b.kind === 'heading' ? b.text : '');
    for (const title of ['Vulnerability Type', 'Affected Component', 'Affected Product Code Base']) {
      assert.ok(headings.includes(title), `${title} was not a heading: ${headings.join(', ')}`);
    }
  });

  test('nothing prints as raw Markdown', () => {
    const html = proseHtml(OPENREMOTE);
    assert.ok(!html.includes('###'), 'a heading kept its hashes');
    assert.ok(!html.includes('-----'), 'the rule printed as dashes');
    assert.ok(!html.includes('```'), 'a fence printed');
    assert.ok(!html.includes('<img'), 'the image tag was not escaped');
  });
});
