// The repository board, as rows. Pure: no DOM, so the tests read the
// markup directly and the ordering is checked without a browser.
//
// A search is read one row at a time; a board is read down a column, so
// each row has to be scannable: the count first, because that is what it
// is ranked on, then what qualifies it.

import { esc, safeUrl } from './text.ts';

export interface BoardRepo {
  repo: string;
  kind: string;
  kind_reason: string;
  url: string;
  advisories: number;
  confirmed: number;
  scored: number;
  worst_severity: string;
  last_published: string | null;
  top_cwes: string[];
  advisory_ids: string[];
}

export interface Board {
  query: { categories: string[]; ecosystem: string; years: number; kinds: string[] };
  repos: BoardRepo[];
  total_repos: number;
  total_repos_unfiltered: number;
  advisories: number;
  truncated: boolean;
  built_at: number;
  age_hours: number;
  cached: boolean;
  warnings: string[];
}

/** "34 of 36", or a dash when the model has not been run on any of them:
 * 0 of 0 would read as a disagreement rather than an absence. */
export function aiNote(repo: BoardRepo): string {
  return repo.scored ? `${repo.confirmed} of ${repo.scored}` : 'not scored';
}

/** How old the board is, in the coarsest unit that is still true. */
export function ageNote(board: Board): string {
  if (!board.cached) return 'built just now';
  const hours = board.age_hours;
  if (hours < 1) return 'built less than an hour ago';
  if (hours < 24) return `built ${Math.floor(hours)} hour${hours < 2 ? '' : 's'} ago`;
  const days = Math.floor(hours / 24);
  return `built ${days} day${days === 1 ? '' : 's'} ago`;
}

/** What the board counted, said plainly, including the ceiling when it hit
 * one: a truncated board ranks the newest N advisories, not all of them,
 * and a reader who does not know that reads a weaker claim as a stronger. */
export function countNote(board: Board): string {
  const kinds = board.query.kinds ?? [];
  const repos = kinds.length
    ? `${board.total_repos} of ${board.total_repos_unfiltered} repositories`
    : `${board.total_repos} repositor${board.total_repos === 1 ? 'y' : 'ies'}`;
  const scope = board.truncated
    ? `the ${board.advisories} most recent advisories`
    : `${board.advisories} advisor${board.advisories === 1 ? 'y' : 'ies'}`;
  return `${repos} across ${scope}, ${ageNote(board)}`;
}

/** What a kind is worth saying. `unknown` is left off the row: a label
 * that says nothing is noise in a column read down, and the reason is on
 * the title of the row for anyone who wants it. */
const KIND_WORDS: Record<string, string> = {
  library: 'library',
  application: 'application',
  plugin: 'plugin',
};

export function kindNote(repo: BoardRepo): string {
  return KIND_WORDS[repo.kind] ?? '';
}

export function boardRowHtml(repo: BoardRepo, rank: number, origin: string): string {
  const severity = /^(low|medium|high|critical)$/.test(repo.worst_severity)
    ? repo.worst_severity : 'unknown';
  // Four cells, whatever the width: a row that hands the grid one cell per
  // fact needs the column count to match the fact count, and the first fact
  // added after that wraps into the rank's column.
  const notes = [
    kindNote(repo),
    `AI ${aiNote(repo)}`,
    repo.last_published ? `last ${repo.last_published}` : 'undated',
    ...repo.top_cwes.map((c) => `CWE-${c}`),
  ];
  return [
    `<li class="board-row" data-repo="${esc(repo.repo)}" data-kind="${esc(repo.kind)}"`
    + ` title="${esc(repo.kind_reason)}">`,
    `<span class="board-rank">${rank}</span>`,
    '<span class="board-main">',
    `<a class="board-name" href="${safeUrl(repo.url, origin)}" target="_blank" rel="noopener noreferrer">${esc(repo.repo)}</a>`,
    `<span class="board-notes">${notes.filter(Boolean).map((n) => `<span>${esc(n)}</span>`).join('')}</span>`,
    '</span>',
    '<span class="board-metrics">',
    `<b>${repo.advisories}</b> advisor${repo.advisories === 1 ? 'y' : 'ies'}`,
    `<span class="sev" data-sev="${esc(severity)}">${esc(severity)}</span>`,
    '</span>',
    `<button class="btn btn-quiet board-open" type="button" data-open="${esc(repo.repo)}">Advisories</button>`,
    '</li>',
  ].join('');
}

export function boardHtml(board: Board | null, origin: string, error?: string): string {
  if (error) return `<li class="board-empty">${esc(error)}</li>`;
  if (!board) return '';
  if (!board.repos.length) {
    return '<li class="board-empty">No repository could be identified for this bug class. '
      + 'Widen the window, or pick another class.</li>';
  }
  return board.repos.map((repo, index) => boardRowHtml(repo, index + 1, origin)).join('');
}
