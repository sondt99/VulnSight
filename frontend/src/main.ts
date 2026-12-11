// The page controller: query form, finder, register, results list, detail
// panel, AI pass, export, history, theme. Everything stateful lives here;
// the pure pieces it calls are in finder/history/queue/render/text.

import type { Advisory, Boot, CatalogEntry, SearchState, Verdict } from './types.ts';
import { COMBO_LIMIT, Catalog, groupByKind } from './finder.ts';
import {
  LEGACY_HISTORY_KEY, categoryName, historyDetail, historyKey, historyLabel, loadHistory,
  recordSearch, sanitizeCategories, saveHistory, stateSignature,
} from './history.ts';
import {
  type Verdicts, aiCallEstimate, capitalize, currentItems, failedIds, flatRow, orderWords,
  staleCategories, unscoredCount, verdictFor, DIRECTION_WORDS,
} from './queue.ts';
import {
  classChipHtml, comboCountText, comboEmptyHtml, comboGroupHtml, comboOptionHtml, cweChipHtml,
  detailEmptyHtml, detailHtml, historyItemHtml,
  registerHtml, rowHtml,
} from './render.ts';
import { csvCell, esc, publishedWindow } from './text.ts';
import { setupTokens } from './access.ts';
import { boardHtml, countNote } from './board.ts';
import type { Board } from './board.ts';
import {
  $, $$, $maybe, ApiError, PENDING_QUERY_KEY, apiPost, download, isTyping, redirectToSignIn,
  storage, toast, trapTab,
} from './dom.ts';

const BOOT = (window as unknown as { BOOT: Boot }).BOOT;
const CLASSES = BOOT.CLASSES;
const CLASS_KEYS = new Set(CLASSES.map((c) => c.key));
const catalog = new Catalog(CLASSES);
const HISTORY_KEY = historyKey(BOOT.HISTORY_SCOPE);
const ORIGIN = window.location.origin;

interface SearchMeta {
  count: number;
  perSource: Record<string, number>;
  cwes: string[];
  maxResults: number;
  cached: number;
}

interface SearchResponse {
  count: number;
  query: { per_source?: Record<string, number>; cwes?: string[] };
  warnings?: string[];
  results: Advisory[];
}

let items: Advisory[] = [];
let verdicts: Verdicts = {};
let meta: SearchMeta | null = null;
let selectedId: string | null = null;
let currentSig: string | null = null;
const pickedCwes = new Set<string>();
let comboMatches: CatalogEntry[] = [];
let comboActive = -1;
let filtersReturnFocus: HTMLElement | null = null;

try {
  storage()?.removeItem(LEGACY_HISTORY_KEY);
} catch {
  // Storage disabled: nothing to drop.
}

// --- Form state ---------------------------------------------------------------

const input = <T extends HTMLElement = HTMLInputElement>(id: string): T => $<T>(`#${id}`);
const select = (id: string): HTMLSelectElement => $<HTMLSelectElement>(`#${id}`);

function classBoxes(): HTMLInputElement[] {
  return $$<HTMLInputElement>('input[name=category]');
}

function selectedClassKeys(): string[] {
  return classBoxes().filter((b) => b.checked).map((b) => b.value);
}

function selectedCweKeys(): string[] {
  return Array.from(pickedCwes).sort((a, b) => Number(a) - Number(b)).map((id) => `cwe:${id}`);
}

/** Query targets: curated classes plus single CWEs ("cwe:639"); the backend
 * treats both alike. */
function selectedCategories(): string[] {
  return selectedClassKeys().concat(selectedCweKeys());
}

function selectedSources(): string[] {
  return $$<HTMLInputElement>('input[name=source]').filter((b) => b.checked).map((b) => b.value);
}

function setSources(list: string[]): void {
  for (const box of $$<HTMLInputElement>('input[name=source]')) box.checked = list.includes(box.value);
}

function formState(): SearchState {
  return {
    categories: selectedCategories(),
    include_extended: input('include_extended').checked,
    ecosystem: select('ecosystem').value,
    severity: select('severity').value,
    affects: select('affects_pick').value,
    published: select('published').value,
    max_results: parseInt(select('max_results').value, 10) || 100,
    sort: select('sort').value,
    direction: select('direction').value,
    type: select('type').value,
    sources: selectedSources(),
  };
}

function setSelectValue(id: string, value: unknown): void {
  const el = select(id);
  if (value === null || value === undefined) return;
  const text = String(value);
  if (Array.from(el.options).some((o) => o.value === text)) el.value = text;
}

function refreshPackages(): void {
  const list = BOOT.POPULAR[select('ecosystem').value] ?? [];
  const pick = select('affects_pick');
  const previous = pick.value;
  pick.innerHTML = '<option value="">Any package</option>'
    + list.map((p) => `<option value="${esc(p)}">${esc(p)}</option>`).join('');
  if (list.includes(previous)) pick.value = previous;
}

/** Restore a whole query (history, or the one parked before sign-in). */
function applyState(state: SearchState | null | undefined): void {
  if (!state) return;
  let categories = sanitizeCategories(state.categories, CLASS_KEYS);
  if (catalog.hasCwes()) {
    // Syntax is not enough: drop a stored CWE that MITRE does not define.
    const dropped = categories.filter((k) => k.startsWith('cwe:') && !catalog.cwe(k.slice(4)));
    if (dropped.length) {
      categories = categories.filter((k) => !dropped.includes(k));
      toast(`Skipped ${dropped.join(', ')}: not a CWE in this catalog`, 'error');
    }
  }
  pickedCwes.clear();
  for (const key of categories) if (key.startsWith('cwe:')) pickedCwes.add(key.slice(4));
  for (const box of classBoxes()) box.checked = categories.includes(box.value);
  input('include_extended').checked = state.include_extended !== false;
  setSelectValue('ecosystem', state.ecosystem);
  refreshPackages();
  setSelectValue('affects_pick', state.affects);
  setSelectValue('severity', state.severity);
  setSelectValue('published', state.published);
  setSelectValue('max_results', state.max_results || 100);
  setSelectValue('sort', state.sort);
  setSelectValue('direction', state.direction);
  setSelectValue('type', state.type);
  const known = new Set($$<HTMLInputElement>('input[name=source]').map((b) => b.value));
  const sources = (state.sources ?? []).filter((s) => known.has(s));
  setSources(sources.length ? sources : ['ghsa']);
  // A replayed search never re-downloads a 220 MB export by itself.
  input('refresh_osv').checked = false;
  syncDirectionWords();
  renderSelection();
  filterClasses();
}

// --- Selection: chips, register, counts -------------------------------------------

function estimatedCweCount(): number {
  const extended = input('include_extended').checked;
  const set = new Set(pickedCwes);
  for (const key of selectedClassKeys()) {
    const cls = CLASSES.find((c) => c.key === key);
    if (!cls) continue;
    for (const id of cls.core ?? []) set.add(id);
    if (extended) for (const id of cls.extended ?? []) set.add(id);
  }
  return set.size;
}

function renderRegister(): void {
  const map = $maybe('#class-map');
  if (map) map.innerHTML = registerHtml(CLASSES, new Set(selectedClassKeys()));
}

function renderSelection(): void {
  renderRegister();
  const classChips = selectedClassKeys().map((key) => {
    const cls = CLASSES.find((c) => c.key === key);
    return classChipHtml({ key, label: cls ? cls.label : key });
  });
  const cweChips = Array.from(pickedCwes).sort((a, b) => Number(a) - Number(b))
    .map((id) => cweChipHtml(id, catalog.cwe(id)?.label ?? `CWE-${id}`));
  const chips = classChips.concat(cweChips);
  $('#selected-chips').innerHTML = chips.length
    ? chips.join('')
    : '<span class="text-muted">Nothing yet. Pick a bug class below, or search for one above.</span>';
  const total = chips.length;
  const cwes = estimatedCweCount();
  $('#selection-count').textContent = total
    ? `(${cwes} CWE${cwes === 1 ? '' : 's'}${total > 1 ? `, ${total} AI passes per advisory` : ''})`
    : '';
  updateNvdHint();
  renderFiltersValue();
  updateActionButtons();
}

function announce(message: string): void {
  $('#selection-live').textContent = message;
}

function updateNvdHint(): void {
  const hint = $maybe('.nvd-hint');
  if (!hint) return;
  const cwes = estimatedCweCount();
  const nvd = selectedSources().includes('nvd');
  hint.textContent = nvd && cwes > 1
    ? `About ${cwes} CWEs × 7 s ≈ ${Math.round(cwes * 7)} s without an NVD API key.`
    : 'Without an NVD API key each CWE takes about 7 s.';
}

/** What "More filters" is set to, on the button itself, so folding the
 * controls away never hides a setting that changes the result. */
function renderFiltersValue(): void {
  const parts: string[] = [];
  const sources = selectedSources().map((s) => (s === 'osv-native' ? 'OSV untagged' : s.toUpperCase()));
  if (sources.join() !== 'GHSA') parts.push(sources.join(' + ') || 'no source');
  const published = select('published');
  if (published.value !== 'any') parts.push(published.selectedOptions[0]?.textContent?.trim().toLowerCase() ?? '');
  if (select('max_results').value !== '100') parts.push(`${select('max_results').value} results`);
  if (select('type').value !== 'reviewed') parts.push(select('type').value);
  if (!input('include_extended').checked) parts.push('core CWEs only');
  if (input('refresh_osv').checked) parts.push('OSV re-download');
  $('#filters-value').textContent = parts.length ? `(${parts.join(', ')})` : '';
}

function syncDirectionWords(): void {
  const words = DIRECTION_WORDS[select('sort').value] ?? DIRECTION_WORDS['published']!;
  for (const option of Array.from(select('direction').options)) {
    option.textContent = capitalize(option.value === 'asc' ? words[1] : words[0]);
  }
}

function filterClasses(): void {
  const query = input('class-search').value.trim().toLowerCase();
  const tokens = query.split(/\s+/).filter(Boolean);
  const rows = $$<HTMLElement>('#taxonomy-list .taxonomy-item');
  let shown = 0;
  for (const row of rows) {
    const checked = row.querySelector<HTMLInputElement>('input')?.checked ?? false;
    const hay = catalog.classHay[row.dataset['key'] ?? ''] ?? '';
    // A selected class stays visible: it is part of the query.
    const visible = !tokens.length || tokens.every((t) => hay.includes(t)) || checked;
    row.hidden = !visible;
    if (visible) shown++;
  }
  for (const heading of $$<HTMLElement>('#taxonomy-list p[data-group]')) {
    heading.hidden = !rows.some((r) => !r.hidden && r.dataset['group'] === heading.dataset['group']);
  }
  $('#taxonomy-empty').hidden = shown > 0;
  $('#class-count').textContent = query ? `${shown} of ${rows.length} shown` : `${rows.length} available`;
}

function toggleClass(key: string, on: boolean): void {
  const box = classBoxes().find((b) => b.value === key);
  if (box) box.checked = on;
}

// --- Finder (the command field) ---------------------------------------------------

function isPicked(entry: CatalogEntry, classKeys: Set<string>): boolean {
  return entry.kind === 'class' ? classKeys.has(entry.key) : pickedCwes.has(entry.id ?? '');
}

/** The panel under the finder is closed, the intro an empty focused field
 * shows, or the listbox of matches. aria-expanded follows the listbox only:
 * the intro is help text, not a popup of options. */
function setFinderPanel(mode: 'closed' | 'intro' | 'list'): void {
  $('#finder-panel').hidden = mode === 'closed';
  $('#finder-intro').hidden = mode !== 'intro';
  $('#cwe-options').hidden = mode !== 'list';
  $('#finder-foot').hidden = mode !== 'list' || !comboMatches.length;
  input('cwe-search').setAttribute('aria-expanded', String(mode === 'list'));
}

function renderCombo(): void {
  const list = $('#cwe-options');
  const field = input('cwe-search');
  const query = field.value.trim();
  $('#cwe-clear').hidden = !query;
  if (!query) {
    // An empty field with focus says what it can find, instead of nothing.
    const focused = document.activeElement === field;
    closeCombo();
    if (focused) setFinderPanel('intro');
    return;
  }
  // Bug classes and CWEs in two groups, the group with the best match first.
  const groups = groupByKind(catalog.search(query));
  comboMatches = groups.flatMap((group) => group.entries);
  if (comboMatches.length && comboActive < 0) comboActive = 0;
  if (!comboMatches.length) {
    list.innerHTML = comboEmptyHtml(query, Boolean(catalog.error), catalog.classes.length);
  } else {
    comboActive = Math.min(comboActive, comboMatches.length - 1);
    const classKeys = new Set(selectedClassKeys());
    let index = 0;
    list.innerHTML = groups.map((group) => comboGroupHtml(group.kind) + group.entries.map((entry) => {
      const i = index++;
      return comboOptionHtml(entry, i, i === comboActive, isPicked(entry, classKeys),
        entry.kind === 'cwe' ? catalog.classByCwe[entry.id ?? '']?.[0] : undefined, query);
    }).join('')).join('');
    $('#finder-count').textContent = comboCountText(comboMatches.length, COMBO_LIMIT);
  }
  setFinderPanel('list');
  if (comboMatches.length) field.setAttribute('aria-activedescendant', `cwe-option-${comboActive}`);
  else field.removeAttribute('aria-activedescendant');
}

function closeCombo(): void {
  comboActive = -1;
  comboMatches = [];
  $('#cwe-options').innerHTML = '';
  setFinderPanel('closed');
  input('cwe-search').removeAttribute('aria-activedescendant');
}

function moveComboActive(delta: number): void {
  if (!comboMatches.length) return;
  const last = comboMatches.length - 1;
  const previous = comboActive;
  comboActive = comboActive < 0 ? (delta > 0 ? 0 : last) : Math.min(last, Math.max(0, comboActive + delta));
  // Only the highlight moved; the matches did not, so nothing is re-scored.
  $maybe(`#cwe-option-${previous}`)?.setAttribute('aria-selected', 'false');
  const el = $maybe(`#cwe-option-${comboActive}`);
  if (el) {
    el.setAttribute('aria-selected', 'true');
    input('cwe-search').setAttribute('aria-activedescendant', el.id);
    el.scrollIntoView({ block: 'nearest' });
  }
}

function pickEntry(entry: CatalogEntry | undefined, refocus = true): void {
  if (!entry) return;
  if (entry.kind === 'class') {
    toggleClass(entry.key, true);
    announce(`${entry.label} added`);
  } else if (entry.id) {
    pickedCwes.add(entry.id);
    announce(`${entry.code} added`);
  }
  input('cwe-search').value = '';
  $('#cwe-clear').hidden = true;
  closeCombo();
  renderSelection();
  filterClasses();
  if (refocus) input('cwe-search').focus();
}

// --- Filters sheet -----------------------------------------------------------------

function setFilters(open: boolean, returnFocus = true): void {
  const sheet = $('#filters');
  if (open) filtersReturnFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
  sheet.hidden = !open;
  $('#filters-scrim').hidden = !open;
  $('#filters-toggle').setAttribute('aria-expanded', String(open));
  for (const id of ['topbar', 'querybar', 'workspace']) {
    const el = $maybe(`#${id}`);
    if (el) el.inert = open;
  }
  document.body.classList.toggle('overflow-hidden', open);
  if (open) $('#filters-close').focus();
  else if (returnFocus && filtersReturnFocus && document.contains(filtersReturnFocus)) filtersReturnFocus.focus();
  if (!open) renderFiltersValue();
}

// --- Recent searches ----------------------------------------------------------------

const PUBLISHED_LABELS: Record<string, string> = Object.fromEntries(
  Array.from(select('published').options).map((o) => [o.value, (o.textContent ?? '').trim().toLowerCase()]),
);

function renderHistory(): void {
  const list = loadHistory(storage(), HISTORY_KEY, CLASS_KEYS);
  $('#history-section').hidden = list.length === 0;
  $('#history-list').innerHTML = list.map((entry) => historyItemHtml(
    entry, historyLabel(entry.query, CLASSES, PUBLISHED_LABELS), historyDetail(entry.query),
  )).join('');
}

function recordHistory(state: SearchState, count: number): void {
  saveHistory(storage(), HISTORY_KEY, recordSearch(loadHistory(storage(), HISTORY_KEY, CLASS_KEYS), state, count));
  currentSig = stateSignature(state);
  renderHistory();
}

/** "100 results" is not the search a person remembers as "7 confirmed". */
function recordHistoryMatches(matches: number): void {
  if (!currentSig) return;
  const list = loadHistory(storage(), HISTORY_KEY, CLASS_KEYS);
  const entry = list.find((e) => e.sig === currentSig);
  if (!entry) return;
  entry.matches = matches;
  saveHistory(storage(), HISTORY_KEY, list);
  renderHistory();
}

// --- Results view --------------------------------------------------------------------

function setView(view: 'browse' | 'results' | 'board'): void {
  $('#workspace').dataset['view'] = view;
  $('#browse').hidden = view !== 'browse';
  $('#results-view').hidden = view !== 'results';
  $('#board-view').hidden = view !== 'board';
  // The register is a way to change the question, not a dead end: the
  // results it was opened from stay one click away.
  const back = $('#results-back');
  back.hidden = view !== 'browse' || !meta;
  if (meta) back.textContent = `Back to the ${meta.count} result${meta.count === 1 ? '' : 's'}`;
}

// --- The repository board ---------------------------------------------------

let board: Board | null = null;

/** The board answers the question the query bar is set to, so it is read
 * from there rather than kept: changing the class and reopening the board
 * must not show the previous one's ranking under the new one's heading. */
function boardQuery(): { categories: string[]; ecosystem: string; years: number; kinds: string[] } {
  const kind = $<HTMLSelectElement>('#board-kind').value;
  return {
    categories: selectedCategories(),
    ecosystem: select('ecosystem').value,
    years: Number($<HTMLSelectElement>('#board-years').value) || 3,
    kinds: kind ? [kind] : [],
  };
}

async function loadBoard(refresh = false): Promise<void> {
  const query = boardQuery();
  if (!query.categories.length) {
    toast('Pick a bug class or a CWE first', 'error');
    return;
  }
  const list = $('#board-list');
  const refreshButton = $<HTMLButtonElement>('#board-refresh');
  list.setAttribute('aria-busy', 'true');
  refreshButton.disabled = true;
  $('#board-count').textContent = refresh
    ? 'Walking GHSA for this bug class. This takes a couple of minutes.'
    : 'Loading.';
  try {
    board = await apiPost<Board>('/api/repos', { ...query, refresh }, sessionEnded);
    list.innerHTML = boardHtml(board, window.location.origin);
    $('#board-count').textContent = countNote(board);
    for (const warning of board.warnings) toast(warning, 'error');
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) return;
    board = null;
    const message = e instanceof Error ? e.message : String(e);
    list.innerHTML = boardHtml(null, window.location.origin, message);
    $('#board-count').textContent = '';
  } finally {
    list.setAttribute('aria-busy', 'false');
    refreshButton.disabled = false;
  }
}

/** The advisories behind one row, in the list the rest of the page uses. */
async function openRepo(repo: string): Promise<void> {
  const row = board?.repos.find((r) => r.repo === repo);
  if (!row) return;
  setView('results');
  await search({ categories: boardQuery().categories, sources: ['ghsa'], affects: '' });
  items = items.filter((a) => row.advisory_ids.includes(a.advisory_id));
  render();
  $('#summary').textContent = `${items.length} advisor${items.length === 1 ? 'y' : 'ies'} in ${repo}`;
}

function wireBoard(): void {
  $('#board-btn').addEventListener('click', () => {
    setView('board');
    $<HTMLButtonElement>('#board-back').textContent = meta ? 'Back to results' : 'Back to bug classes';
    $('#board-sub').textContent =
      'Ranked by how often this bug class comes back in them. '
      + 'Open one to read the advisories behind it.';
    void loadBoard();
  });
  // Back to wherever the board was opened from: before any search that is
  // the register, and "Back to results" on an empty result list is a lie.
  $('#board-back').addEventListener('click', () => setView(meta ? 'results' : 'browse'));
  $('#board-refresh').addEventListener('click', () => { void loadBoard(true); });
  for (const id of ['#board-years', '#board-kind']) {
    $(id).addEventListener('change', () => { void loadBoard(); });
  }
  $('#board-list').addEventListener('click', (event) => {
    const button = (event.target instanceof Element ? event.target : null)
      ?.closest<HTMLButtonElement>('[data-open]');
    if (button?.dataset['open']) void openRepo(button.dataset['open']);
  });
}

function setBusy(busy: boolean): void {
  $('#results').setAttribute('aria-busy', String(busy));
}

function queueOptions(): Parameters<typeof currentItems>[2] {
  return {
    onlyMatches: input('only_match').checked,
    categories: selectedCategories(),
    sort: select('sort').value,
    direction: select('direction').value,
  };
}

function visibleItems(): Advisory[] {
  return currentItems(items, verdicts, queueOptions());
}

function fact(text: string, cls = '', title = ''): string {
  return `<span class="summary-fact${cls ? ` ${cls}` : ''}"${title ? ` title="${esc(title)}"` : ''}>${text}</span>`;
}

function renderSummary(shown: number): void {
  if (!meta) return;
  const head = shown === meta.count
    ? `<b>${meta.count} advisor${meta.count === 1 ? 'y' : 'ies'}</b>`
    : `<b>${shown} of ${meta.count}</b> shown`;
  const unscored = input('only_match').checked ? unscoredCount(items, verdicts, selectedCategories()) : 0;
  const perSource = Object.entries(meta.perSource);
  // Mono is for the ids themselves; "and 12 more" is words.
  const cwes = meta.cwes.slice(0, 6).join(', ');
  const cwesMore = meta.cwes.length > 6 ? ` and ${meta.cwes.length - 6} more` : '';
  const facts = [
    unscored ? fact(`${unscored} not classified, so hidden rather than cleared`, 'is-warn') : '',
    meta.count >= meta.maxResults ? fact(`capped at ${meta.maxResults}; raise Max results to see more`, 'is-warn') : '',
    perSource.length ? fact(esc(perSource.map(([k, v]) => `${k.toUpperCase()} ${v}`).join(', ')), '', 'Rows each source returned before duplicates were merged') : '',
    cwes ? fact(`CWE <span class="font-mono">${esc(cwes)}</span>${esc(cwesMore)}`, '', meta.cwes.join(', ')) : '',
    meta.cached ? fact(`${meta.cached} already classified`, '', 'Stored verdicts; showing them cost nothing') : '',
  ].join('');
  $('#summary').innerHTML = `<p>${head}, ${esc(orderWords(select('sort').value, select('direction').value))}</p>`
    + (facts ? `<p class="summary-facts">${facts}</p>` : '');
}

function renderWarnings(list: string[]): void {
  const slot = $('#search-warnings');
  slot.innerHTML = list.map((w) => `<li class="warning">${esc(w)}</li>`).join('');
  slot.hidden = list.length === 0;
}

function renderStaleBanner(): boolean {
  const scored = staleCategories(verdicts, selectedCategories());
  const banner = $('#stale-banner');
  banner.hidden = scored === null;
  if (scored) {
    banner.textContent = `These verdicts answer “is it ${scored.map((k) => categoryName(k, CLASSES)).join(' + ')}?”, `
      + 'not the bug classes selected now. Classify again before trusting or exporting them.';
  }
  return scored !== null;
}

function updateActionButtons(): void {
  const has = items.length > 0;
  const stale = renderStaleBanner();
  const cats = selectedCategories();
  const unscored = unscoredCount(items, verdicts, cats);
  const ai = $<HTMLButtonElement>('#ai-btn');
  if (!ai.dataset['busy']) {
    ai.disabled = !has;
    ai.textContent = has && unscored ? `Classify ${unscored} with AI` : 'Classify with AI';
    ai.title = has
      ? `About ${aiCallEstimate(unscored, cats.length)} AI calls; stored verdicts are reused`
      : 'Run a search first';
  }
  const only = input('only_match');
  only.disabled = !has || stale;
  if (stale && only.checked) only.checked = false;
  $('#only_match_label').title = stale ? 'Classify again first: the verdicts on screen answer a different question'
    : 'Show only rows the AI confirmed';
  const exportBtn = $('#export-btn');
  exportBtn.setAttribute('aria-disabled', String(!has));
  if (!has) $('.export-menu').removeAttribute('open');
  for (const el of [ai, exportBtn, only]) {
    if (has) el.removeAttribute('aria-describedby');
    else el.setAttribute('aria-describedby', 'needs-search-hint');
  }
  const failed = failedIds(items, verdicts).length;
  const retry = $<HTMLButtonElement>('#retry-btn');
  if (!retry.dataset['busy']) {
    retry.hidden = failed === 0;
    retry.disabled = failed === 0;
    retry.textContent = `Retry ${failed} failed`;
  }
}

function renderDetail(): void {
  const pane = $('#detail');
  const a = items.find((x) => x.advisory_id === selectedId);
  // The rewrite destroys whatever inside the pane had focus (a reference
  // link, a Retry button); without this the keyboard drops to <body>.
  const hadFocus = pane !== document.activeElement && pane.contains(document.activeElement);
  pane.innerHTML = a ? detailHtml(a, verdictFor(a, verdicts), ORIGIN) : detailEmptyHtml();
  if (hadFocus) pane.focus({ preventScroll: true });
}

function render(): void {
  const rows = visibleItems();
  renderSummary(rows.length);
  const list = $('#results');
  if (!rows.length) {
    list.innerHTML = `<div class="px-6 py-12 text-center text-muted">${items.length
      ? `All ${items.length} advisories are hidden by “Confirmed only”.`
      : 'No advisories matched this query. Widen the date range, the ecosystem or the sources.'}</div>`;
    selectedId = null;
    renderDetail();
    updateActionButtons();
    return;
  }
  if (!selectedId || !rows.some((r) => r.advisory_id === selectedId)) selectedId = rows[0]?.advisory_id ?? null;
  const hadFocus = list.contains(document.activeElement);
  list.innerHTML = rows.map((a) => rowHtml(a, verdictFor(a, verdicts), a.advisory_id === selectedId)).join('');
  if (hadFocus) rowElement(selectedId)?.focus({ preventScroll: true });
  renderDetail();
  updateActionButtons();
}

function rowElement(id: string | null): HTMLElement | null {
  if (!id) return null;
  return $$<HTMLElement>('#results .row').find((r) => r.dataset['id'] === id) ?? null;
}

const SPLIT = window.matchMedia('(width >= 72rem)');

function setDetailOpen(open: boolean): void {
  const pane = $('#detail');
  const sheet = open && !SPLIT.matches;
  if (sheet) pane.dataset['open'] = 'true';
  else delete pane.dataset['open'];
  // A full-screen sheet: what it covers must not take focus, or Tab walks
  // through rows and buttons nobody can see.
  for (const selector of ['#topbar', '#querybar', '#results-view > section']) {
    const el = $maybe(selector);
    if (el) el.inert = sheet;
  }
}

function selectRow(id: string, opts: { focus?: boolean; open?: boolean } = {}): void {
  if (id !== selectedId) {
    rowElement(selectedId)?.setAttribute('aria-selected', 'false');
    rowElement(selectedId)?.setAttribute('tabindex', '-1');
    selectedId = id;
    const row = rowElement(id);
    row?.setAttribute('aria-selected', 'true');
    row?.setAttribute('tabindex', '0');
    renderDetail();
  }
  const row = rowElement(id);
  if (opts.focus) row?.focus({ preventScroll: true });
  row?.scrollIntoView({ block: 'nearest' });
  if (opts.open) {
    setDetailOpen(true);
    if (!SPLIT.matches) $('#detail').focus();
  }
}

function moveSelection(delta: number): void {
  const rows = visibleItems();
  if (!rows.length) return;
  const index = rows.findIndex((r) => r.advisory_id === selectedId);
  const next = rows[Math.min(rows.length - 1, Math.max(0, (index < 0 ? 0 : index) + delta))];
  if (next) selectRow(next.advisory_id, { focus: true });
}

// --- Search ---------------------------------------------------------------------------

function sessionEnded(): void {
  redirectToSignIn(formState());
}

async function search(overrides: Partial<SearchState> = {}): Promise<boolean> {
  const state: SearchState = { ...formState(), ...overrides };
  // Validate before touching the results: bailing out afterwards once left a
  // spinner up while export still acted on the previous, invisible results.
  if (!state.categories.length) {
    toast('Pick a bug class or a CWE first', 'error');
    return false;
  }
  if (!state.sources.length) {
    toast('Choose at least one source under More filters', 'error');
    return false;
  }
  if (!$('#filters').hidden) setFilters(false, false);
  const button = $<HTMLButtonElement>('#search-btn');
  button.disabled = true;
  setView('results');
  setBusy(true);
  items = [];
  verdicts = {};
  meta = null;
  selectedId = null;
  updateActionButtons();
  const wait = state.sources.includes('nvd')
    ? 'Searching. NVD is rate-limited, so this takes a few seconds per CWE.'
    : state.sources.some((s) => s.startsWith('osv'))
      ? 'Searching. The first OSV search of an ecosystem downloads its export: seconds for maven or go, about a minute for npm.'
      : 'Searching advisories…';
  $('#results').innerHTML = `<div class="flex items-center gap-3 px-6 py-12 text-muted"><span class="spinner"></span>${esc(wait)}</div>`;
  $('#summary').textContent = 'Searching…';
  renderDetail();
  const payload = { ...state, published: publishedWindow(state.published), refresh_osv: input('refresh_osv').checked };
  try {
    const data = await apiPost<SearchResponse>('/api/search', payload, sessionEnded);
    items = Array.isArray(data.results) ? data.results : [];
    verdicts = {};
    for (const a of items) if (a.ai) verdicts[a.advisory_id] = a.ai;
    meta = {
      count: Number(data.count) || 0,
      perSource: data.query?.per_source ?? {},
      cwes: data.query?.cwes ?? [],
      maxResults: state.max_results,
      cached: items.filter((a) => a.ai).length,
    };
    renderWarnings(data.warnings ?? []);
    input('only_match').checked = false;
    recordHistory(state, meta.count);
    render();
    return true;
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) return false;
    meta = null;
    const message = e instanceof Error ? e.message : String(e);
    $('#results').innerHTML = `<div class="px-6 py-12"><p class="notice">${esc(message)}</p></div>`;
    $('#summary').textContent = 'The search failed.';
    toast(message, 'error');
    return false;
  } finally {
    button.disabled = false;
    setBusy(false);
    // A forced re-download is for one search, not every search after it.
    if (input('refresh_osv').checked) {
      input('refresh_osv').checked = false;
      renderFiltersValue();
    }
  }
}

// --- AI pass ------------------------------------------------------------------------------

/** Ask before spending: every path that calls the model comes through here. */
function confirmSpend(count: number): Promise<boolean> {
  const classes = Math.max(1, selectedCategories().length);
  const calls = aiCallEstimate(count, classes);
  const body = `${count} advisor${count === 1 ? 'y' : 'ies'} × ${classes} bug class${classes === 1 ? '' : 'es'}`
    + ` = about ${calls} AI call${calls === 1 ? '' : 's'}.`;
  const dialog = $maybe<HTMLDialogElement>('#spend-dialog');
  if (!dialog || typeof dialog.showModal !== 'function') return Promise.resolve(window.confirm(`Classify with AI? ${body}`));
  $('#spend-body').textContent = body;
  $('#spend-confirm').textContent = `Classify (${calls} call${calls === 1 ? '' : 's'})`;
  return new Promise((resolve) => {
    dialog.addEventListener('close', () => resolve(dialog.returnValue === 'confirm'), { once: true });
    dialog.returnValue = '';
    dialog.showModal();
  });
}

/** One classify request per batch, sized to the server's call budget. */
async function classifyIds(ids: string[]): Promise<void> {
  if (!ids.length) return;
  const cats = selectedCategories();
  const sent = cats.length ? cats : ['bac'];
  const budget = Number(BOOT.AI_CALL_BUDGET) || 500;
  const size = Math.max(1, Math.min(100, Math.floor(budget / sent.length)));
  for (let offset = 0; offset < ids.length; offset += size) {
    const data = await apiPost<{ verdicts: Record<string, Verdict> }>('/api/ai/classify',
      { categories: sent, advisory_ids: ids.slice(offset, offset + size) }, sessionEnded);
    Object.assign(verdicts, data.verdicts);
  }
}

function setButtonBusy(button: HTMLButtonElement, label: string | null): void {
  if (label === null) {
    delete button.dataset['busy'];
    return;
  }
  button.dataset['busy'] = 'true';
  button.disabled = true;
  button.innerHTML = `<span class="spinner"></span>${esc(label)}`;
}

/** Returns true when the pass completed, so a failed pass is never shown as
 * "0 confirmed" -- which reads as "nothing is vulnerable". */
async function classifyAll(askFirst = true): Promise<boolean> {
  if (!items.length) return false;
  const pending = unscoredCount(items, verdicts, selectedCategories());
  if (askFirst && pending > 0 && !(await confirmSpend(pending))) return false;
  const button = $<HTMLButtonElement>('#ai-btn');
  setButtonBusy(button, 'Classifying…');
  setBusy(true);
  let ok = true;
  try {
    await classifyIds(items.map((a) => a.advisory_id));
    render();
    // One more round for leftovers; the server already retried each item.
    const failed = failedIds(items, verdicts);
    if (failed.length) {
      setButtonBusy(button, `Retrying ${failed.length}…`);
      await classifyIds(failed);
    }
    const matches = items.filter((a) => verdicts[a.advisory_id]?.is_match).length;
    const errors = failedIds(items, verdicts).length;
    if (!errors) recordHistoryMatches(matches);
    toast(`Classified: ${matches} confirmed${errors ? `, ${errors} failed (use Retry)` : ''}`, errors ? 'error' : 'ok');
  } catch (e) {
    ok = false;
    if (!(e instanceof ApiError && e.status === 401)) toast(e instanceof Error ? e.message : String(e), 'error');
  } finally {
    setButtonBusy(button, null);
    setBusy(false);
    render();
  }
  return ok;
}

async function retryFailed(): Promise<void> {
  const failed = failedIds(items, verdicts);
  if (!failed.length) return;
  // A retry is a spend like any other, and after the classes change it
  // scores the failed rows against a question nobody confirmed.
  if (!(await confirmSpend(failed.length))) return;
  const button = $<HTMLButtonElement>('#retry-btn');
  setButtonBusy(button, 'Retrying…');
  setBusy(true);
  try {
    await classifyIds(failed);
    const left = failedIds(items, verdicts).length;
    toast(left ? `${left} still failing` : 'Every retry succeeded', left ? 'error' : 'ok');
  } catch (e) {
    if (!(e instanceof ApiError && e.status === 401)) toast(e instanceof Error ? e.message : String(e), 'error');
  } finally {
    setButtonBusy(button, null);
    setBusy(false);
    render();
  }
}

async function testAI(): Promise<void> {
  const state = $('#ai-test-state');
  const original = state.textContent ?? '';
  state.textContent = 'testing…';
  try {
    const d = await apiPost<{ ok: boolean; model?: string; reply?: string; error?: string }>(
      '/api/ai/test', {}, sessionEnded);
    state.textContent = d.ok ? 'reachable' : 'test failed';
    toast(d.ok ? `AI reachable (${d.model ?? ''}): ${d.reply ?? ''}` : `AI test failed: ${d.error ?? ''}`, d.ok ? 'ok' : 'error');
  } catch (e) {
    state.textContent = 'test failed';
    toast(e instanceof Error ? e.message : String(e), 'error');
  }
  // The pill states configuration; a test result is news, not a new state.
  setTimeout(() => { state.textContent = original; }, 4000);
}

/** Search with the sources that suit the ecosystem, then -- after the cost
 * is confirmed -- classify, then show only confirmed matches. */
async function searchAndClassify(): Promise<void> {
  const button = $<HTMLButtonElement>('#auto-btn');
  if (button.disabled) return;
  if (!selectedCategories().length) {
    toast('Pick a bug class or a CWE first', 'error');
    return;
  }
  const osvOk = BOOT.OSV_SUPPORTED.includes(select('ecosystem').value);
  // GHSA has the CWE-tagged advisories; OSV's untagged records are the ones
  // only the AI can catch. For this run only: the user's own source choice
  // is left as it was.
  const sources = osvOk ? ['ghsa', 'osv-native'] : ['ghsa'];
  button.disabled = true;
  try {
    if (selectedSources().slice().sort().join() !== sources.slice().sort().join()) {
      toast(`This run searches ${sources.map((s) => (s === 'osv-native' ? 'OSV untagged' : s.toUpperCase())).join(' + ')}; your sources are unchanged`, 'ok');
    }
    if (!(await search({ sources }))) return;
    if (!items.length) return;
    if (!BOOT.AI_CONFIGURED) {
      toast('AI is not configured (python -m modules.admin ai), so these are unclassified results', 'error');
      return;
    }
    const pending = unscoredCount(items, verdicts, selectedCategories());
    if (pending > 0 && !(await confirmSpend(pending))) {
      toast('Showing the results unclassified', 'ok');
      return;
    }
    if (!(await classifyAll(false))) {
      toast('The AI pass failed, so these are unclassified results', 'error');
      return;
    }
    input('only_match').checked = true;
    render();
  } finally {
    button.disabled = false;
  }
}

// --- Export ----------------------------------------------------------------------------------

function stamp(): string {
  return new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-');
}

function doExport(format: string): void {
  let rows = visibleItems();
  if (format === 'csv-matches') rows = rows.filter((a) => verdictFor(a, verdicts)?.is_match === true);
  if (!rows.length) {
    toast('Nothing to export', 'error');
    return;
  }
  if (renderStaleBanner()) toast('These verdicts answer a different question; the file says which.', 'error');
  if (format === 'json') {
    const full = rows.map((a) => ({ ...a, ai: verdictFor(a, verdicts) ?? null }));
    download(`vulnerability-advisories-${stamp()}.json`, JSON.stringify(full, null, 2), 'application/json');
  } else {
    const flat = rows.map((a) => flatRow(a, verdicts));
    const cols = Object.keys(flat[0] ?? {});
    const csv = [cols.join(',')].concat(flat.map((r) => cols.map((c) => csvCell(r[c])).join(','))).join('\n');
    download(`vulnerability-advisories-${stamp()}.csv`, `﻿${csv}`, 'text/csv;charset=utf-8');
  }
  $('.export-menu').removeAttribute('open');
  toast(`Exported ${rows.length} row${rows.length === 1 ? '' : 's'} as ${format === 'json' ? 'JSON' : 'CSV'}`, 'ok');
}

// --- Events ----------------------------------------------------------------------------------

function wire(): void {
  $('#search-btn').addEventListener('click', () => { void search(); });
  $('#auto-btn').addEventListener('click', () => { void searchAndClassify(); });
  $('#ai-btn').addEventListener('click', () => { void classifyAll(); });
  $('#retry-btn').addEventListener('click', () => { void retryFailed(); });
  $('#browse-btn').addEventListener('click', () => {
    setView('browse');
    $('#results-back').focus();
  });
  $('#results-back').addEventListener('click', () => {
    setView('results');
    rowElement(selectedId)?.focus();
  });
  $maybe('#ai-test')?.addEventListener('click', () => { void testAI(); });
  wireBoard();
  setupTokens(sessionEnded);

  input('only_match').addEventListener('change', async (e) => {
    const box = e.target as HTMLInputElement;
    if (box.checked && items.length) {
      const pending = unscoredCount(items, verdicts, selectedCategories());
      if (pending > 0) {
        if (!(await confirmSpend(pending))) {
          box.checked = false;
          return;
        }
        if (!(await classifyAll(false))) {
          box.checked = false;
          toast('The AI pass failed; showing every result again', 'error');
        }
      }
    }
    render();
  });

  // Rows: click, double-click opens, keyboard moves.
  $('#results').addEventListener('click', (e) => {
    const row = (e.target as HTMLElement).closest<HTMLElement>('.row');
    if (row?.dataset['id']) selectRow(row.dataset['id'], { focus: true, open: true });
  });
  $('#results').addEventListener('keydown', (e) => {
    if (e.key === 'ArrowDown') { e.preventDefault(); moveSelection(1); }
    else if (e.key === 'ArrowUp') { e.preventDefault(); moveSelection(-1); }
    else if (e.key === 'Home') { e.preventDefault(); moveSelection(-Infinity); }
    else if (e.key === 'End') { e.preventDefault(); moveSelection(Infinity); }
    else if (e.key === 'Enter' && selectedId) {
      e.preventDefault();
      setDetailOpen(true);
      $('#detail').focus();
    }
  });
  $('#detail').addEventListener('click', async (e) => {
    const target = e.target as HTMLElement;
    if (target.closest('[data-close-detail]')) {
      setDetailOpen(false);
      rowElement(selectedId)?.focus();
      return;
    }
    const retry = target.closest<HTMLButtonElement>('[data-retry]');
    if (!retry?.dataset['retry']) return;
    const pane = e.currentTarget as HTMLElement;
    if (!(await confirmSpend(1))) return;
    // Disabling the focused button drops focus to <body> before the pane is
    // rebuilt, so hold it on the pane while the request runs.
    if (document.activeElement === retry) pane.focus({ preventScroll: true });
    retry.disabled = true;
    retry.textContent = 'Retrying…';
    try {
      await classifyIds([retry.dataset['retry']]);
    } catch (err) {
      if (!(err instanceof ApiError && err.status === 401)) toast(err instanceof Error ? err.message : String(err), 'error');
    }
    render();
  });
  SPLIT.addEventListener('change', () => setDetailOpen(false));

  // Register: a toggle per class. Picking only selects; running the search
  // is left to the button that says so, so a stray click spends nothing.
  $('#class-map').addEventListener('click', (e) => {
    const hit = (e.target as HTMLElement).closest<HTMLElement>('.register-entry');
    const key = hit?.dataset['class'];
    const cls = CLASSES.find((c) => c.key === key);
    if (!key || !cls) return;
    const on = !selectedClassKeys().includes(key);
    toggleClass(key, on);
    announce(`${cls.label} ${on ? 'added' : 'removed'}`);
    renderSelection();
    filterClasses();
    $$<HTMLElement>('#class-map .register-entry').find((b) => b.dataset['class'] === key)?.focus();
  });

  $('#selected-chips').addEventListener('click', (e) => {
    const button = (e.target as HTMLElement).closest<HTMLButtonElement>('.chip-x');
    if (!button) return;
    const all = $$<HTMLButtonElement>('#selected-chips .chip-x');
    const index = all.indexOf(button);
    if (button.dataset['dropCwe']) {
      pickedCwes.delete(button.dataset['dropCwe']);
      announce(`CWE-${button.dataset['dropCwe']} removed`);
    } else if (button.dataset['dropClass']) {
      toggleClass(button.dataset['dropClass'], false);
      announce('Bug class removed');
    }
    renderSelection();
    filterClasses();
    // Keep the keyboard where it was: the next chip, else the finder.
    const rest = $$<HTMLButtonElement>('#selected-chips .chip-x');
    (rest[Math.min(index, rest.length - 1)] ?? input('cwe-search')).focus();
  });

  for (const box of classBoxes()) box.addEventListener('change', () => { renderSelection(); filterClasses(); });
  input('class-search').addEventListener('input', filterClasses);
  input('include_extended').addEventListener('change', renderSelection);
  for (const box of $$<HTMLInputElement>('input[name=source]')) box.addEventListener('change', () => { updateNvdHint(); renderFiltersValue(); });
  for (const id of ['published', 'max_results', 'type']) select(id).addEventListener('change', renderFiltersValue);
  input('refresh_osv').addEventListener('change', renderFiltersValue);
  select('ecosystem').addEventListener('change', refreshPackages);
  select('sort').addEventListener('change', () => { syncDirectionWords(); if (items.length) render(); });
  select('direction').addEventListener('change', () => { if (items.length) render(); });

  // Finder
  const field = input('cwe-search');
  field.addEventListener('input', () => { comboActive = -1; renderCombo(); });
  field.addEventListener('focus', renderCombo);
  // A click on a field that already has focus (after Esc closed the panel)
  // opens it again, as focusing it did.
  field.addEventListener('click', () => { if ($('#finder-panel').hidden) renderCombo(); });
  field.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowDown') { e.preventDefault(); moveComboActive(1); }
    else if (e.key === 'ArrowUp') { e.preventDefault(); moveComboActive(-1); }
    else if (e.key === 'Tab') closeCombo();
    else if (e.key === 'Enter') {
      if ($('#cwe-options').hidden) return;
      e.preventDefault();
      // Stop Ctrl+Enter here from also launching a search.
      e.stopPropagation();
      pickEntry(comboMatches[comboActive >= 0 ? comboActive : 0]);
    } else if (e.key === 'Escape') {
      e.stopPropagation();
      if (!$('#finder-panel').hidden) closeCombo();
      else field.blur();
    }
  });
  // An example fills the field and searches it. mousedown keeps the focus in
  // the field; click does the work, so a screen reader's activation works too.
  $('#finder-intro').addEventListener('mousedown', (e) => {
    if ((e.target as HTMLElement).closest('[data-example]')) e.preventDefault();
  });
  $('#finder-intro').addEventListener('click', (e) => {
    const example = (e.target as HTMLElement).closest<HTMLElement>('[data-example]');
    if (!example) return;
    field.value = example.dataset['example'] ?? '';
    comboActive = -1;
    field.focus();
    renderCombo();
  });
  $('#cwe-clear').addEventListener('click', () => {
    field.value = '';
    closeCombo();
    $('#cwe-clear').hidden = true;
    field.focus();
  });
  // mousedown, not click: the field's blur would close the list first.
  $('#cwe-options').addEventListener('mousedown', (e) => {
    const option = (e.target as HTMLElement).closest<HTMLElement>('.combo-option');
    if (!option) return;
    e.preventDefault();
    pickEntry(comboMatches.find((m) => m.key === option.dataset['key']));
  });
  $('#finder').addEventListener('focusout', (e) => {
    if (!(e.relatedTarget instanceof Node) || !$('#finder').contains(e.relatedTarget)) closeCombo();
  });

  // Filters sheet
  $('#filters-toggle').addEventListener('click', () => setFilters(true));
  $('#filters-close').addEventListener('click', () => setFilters(false));
  $('#filters-done').addEventListener('click', () => setFilters(false));
  $('#filters-scrim').addEventListener('click', () => setFilters(false));
  $('#filters').addEventListener('keydown', (e) => trapTab($('#filters'), e));

  // History
  $('#history-list').addEventListener('click', (e) => {
    const target = e.target as HTMLElement;
    const run = target.closest<HTMLElement>('.history-run');
    const drop = target.closest<HTMLElement>('.history-drop');
    const list = loadHistory(storage(), HISTORY_KEY, CLASS_KEYS);
    if (drop) {
      saveHistory(storage(), HISTORY_KEY, list.filter((x) => x.sig !== drop.dataset['sig']));
      renderHistory();
      return;
    }
    const entry = run && list.find((x) => x.sig === run.dataset['sig']);
    if (!entry) { renderHistory(); return; }
    applyState(entry.query);
    void search();
  });
  $('#history-clear').addEventListener('click', () => {
    saveHistory(storage(), HISTORY_KEY, []);
    renderHistory();
    toast('Recent searches forgotten', 'ok');
  });

  // Export
  for (const b of $$<HTMLButtonElement>('.export-menu [data-fmt]')) b.addEventListener('click', () => doExport(b.dataset['fmt'] ?? 'csv'));
  $('#export-btn').addEventListener('click', (e) => {
    if ((e.currentTarget as HTMLElement).getAttribute('aria-disabled') === 'true') e.preventDefault();
  });
  document.addEventListener('click', (e) => {
    const menu = $('.export-menu');
    if (menu.hasAttribute('open') && !menu.contains(e.target as Node)) menu.removeAttribute('open');
  });
  document.addEventListener('mousedown', (e) => {
    if (!$('#finder').contains(e.target as Node)) closeCombo();
  });

  // Keyboard
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
      if (!$('#filters').hidden) { setFilters(false); return; }
      if ($('#detail').dataset['open']) { setDetailOpen(false); rowElement(selectedId)?.focus(); return; }
    }
    if (e.key === 'Enter' && (e.metaKey || e.ctrlKey)) {
      e.preventDefault();
      // The shortcut is printed on Search, so it runs the free search, never
      // the paid one.
      void search();
      return;
    }
    if (isTyping(e.target) || e.metaKey || e.ctrlKey || e.altKey) return;
    if (e.key === '/') {
      e.preventDefault();
      field.focus();
    } else if ((e.key === 'j' || e.key === 'k') && !$('#results-view').hidden && $('#filters').hidden) {
      e.preventDefault();
      moveSelection(e.key === 'j' ? 1 : -1);
    }
  });
}

// --- Theme and back/forward cache ------------------------------------------------------------

function initTheme(): void {
  const toggle = $maybe('#theme-toggle');
  if (!toggle) return;
  const sync = (): void => {
    let stored: string | null = null;
    try { stored = storage()?.getItem('theme') ?? null; } catch { stored = null; }
    const label = stored === 'light' ? 'Theme: light. Switch to dark.'
      : stored === 'dark' ? 'Theme: dark. Follow the system instead.'
        : 'Theme: following the system. Switch to light.';
    toggle.setAttribute('aria-label', label);
    toggle.title = label;
    const color = getComputedStyle(document.documentElement).getPropertyValue('--vs-ground').trim();
    const themeColor = document.querySelector('meta[name="theme-color"]');
    if (themeColor instanceof HTMLMetaElement && color) themeColor.content = color;
  };
  // Three states: following the system is the default and stays reachable.
  toggle.addEventListener('click', () => {
    const stored = storage()?.getItem('theme') ?? null;
    const next = stored === 'light' ? 'dark' : stored === 'dark' ? '' : 'light';
    if (next) {
      document.documentElement.dataset['theme'] = next;
      storage()?.setItem('theme', next);
    } else {
      delete document.documentElement.dataset['theme'];
      storage()?.removeItem('theme');
    }
    sync();
  });
  window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', sync);
  window.addEventListener('storage', (e) => {
    if (e.key === 'theme') sync();
    if (e.key === HISTORY_KEY) renderHistory();
  });
  sync();
}

/** A page restored from the back/forward cache is not requested again, so
 * the server never checks the session: after signing out, Back would redraw
 * the results from memory. Chrome admits no-store pages to that cache, so the
 * page stays hidden until the server confirms the session. */
function guardBackForwardCache(): void {
  window.addEventListener('pageshow', (event) => {
    if (!event.persisted) return;
    const root = document.documentElement;
    root.style.visibility = 'hidden';
    fetch('/api/cwes', { cache: 'no-store', headers: { 'If-None-Match': '*' } })
      .then((r) => {
        if (r.status === 401) {
          const here = window.location.pathname + window.location.search;
          window.location.replace(`/login?next=${encodeURIComponent(here)}`);
        } else if (r.status === 304 || r.ok) {
          root.style.visibility = '';
        } else {
          window.location.reload();
        }
      })
      .catch(() => window.location.reload());
  });
}

async function loadCatalog(): Promise<void> {
  try {
    const r = await fetch('/api/cwes', { headers: { accept: 'application/json' } });
    if (r.status === 401) { sessionEnded(); return; }
    if (!r.ok) throw new Error(`the catalog request failed (${r.status})`);
    const payload = await r.json() as { rows?: unknown };
    catalog.setRows(payload.rows);
  } catch (e) {
    catalog.error = e instanceof Error ? e.message : String(e);
    toast(`The CWE catalog did not load: ${catalog.error}`, 'error');
  }
}

/** The query that was on screen when the session ended, parked by
 * redirectToSignIn(): put it back. */
function restorePendingQuery(): void {
  let raw: string | null = null;
  try {
    raw = sessionStorage.getItem(PENDING_QUERY_KEY);
    sessionStorage.removeItem(PENDING_QUERY_KEY);
  } catch {
    raw = null;
  }
  if (!raw) return;
  try {
    applyState(JSON.parse(raw) as SearchState);
    toast('Your query is back. Run it again when ready.', 'ok');
  } catch {
    // A corrupt entry is not worth an error.
  }
}

function init(): void {
  $('#search-kbd').textContent = /Mac|iPhone|iPad/.test(navigator.userAgent) ? '⌘ ↵' : 'Ctrl ↵';
  refreshPackages();
  syncDirectionWords();
  wire();
  renderSelection();
  filterClasses();
  renderHistory();
  renderDetail();
  initTheme();
  guardBackForwardCache();
  void loadCatalog().then(() => { renderSelection(); restorePendingQuery(); });
}

init();
