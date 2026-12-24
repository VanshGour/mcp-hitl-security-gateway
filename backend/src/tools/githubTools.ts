import { config } from '../config.js';
import type { DbClient } from '../db.js';

export async function githubListIssues(
  db: DbClient,
  args: { repo: string; state?: string },
): Promise<Record<string, unknown>> {
  const state = args.state ?? 'open';
  if (config.githubToken) {
    const resp = await fetch(
      `https://api.github.com/repos/${args.repo}/issues?state=${encodeURIComponent(state)}&per_page=20`,
      {
        headers: {
          Authorization: `Bearer ${config.githubToken}`,
          Accept: 'application/vnd.github+json',
        },
      },
    );
    if (!resp.ok) throw new Error(`GitHub API error (${resp.status})`);
    const raw = (await resp.json()) as Array<{
      number: number;
      title: string;
      state: string;
      labels?: Array<{ name: string }>;
    }>;
    return {
      source: 'github_api',
      repo: args.repo,
      issues: raw.map((i) => ({
        number: i.number,
        title: i.title,
        state: i.state,
        labels: (i.labels ?? []).map((l) => l.name),
      })),
    };
  }

  const res = await db.query<{
    number: number;
    title: string;
    state: string;
    labels_json: string;
  }>(
    'SELECT number, title, state, labels_json FROM sandbox_github_issues WHERE repo = $1 AND state = $2 ORDER BY number DESC',
    [args.repo, state],
  );
  return {
    source: 'sandbox_github',
    repo: args.repo,
    issues: res.rows.map((r) => ({
      number: r.number,
      title: r.title,
      state: r.state,
      labels: JSON.parse(r.labels_json || '[]'),
    })),
  };
}

export async function githubCreateIssue(
  db: DbClient,
  args: { repo: string; title: string; body?: string; labels?: string[] },
): Promise<Record<string, unknown>> {
  const labels = args.labels ?? [];
  if (config.githubToken) {
    const resp = await fetch(`https://api.github.com/repos/${args.repo}/issues`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${config.githubToken}`,
        Accept: 'application/vnd.github+json',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ title: args.title, body: args.body ?? '', labels }),
    });
    if (!resp.ok) throw new Error(`GitHub API error (${resp.status})`);
    const data = (await resp.json()) as { number: number; html_url: string; title: string };
    return { source: 'github_api', created: { number: data.number, url: data.html_url, title: data.title } };
  }

  const last = await db.query<{ max_num: number | null }>(
    'SELECT MAX(number) AS max_num FROM sandbox_github_issues WHERE repo = $1',
    [args.repo],
  );
  const nextNum = (last.rows[0]?.max_num ?? 100) + 1;
  await db.query(
    'INSERT INTO sandbox_github_issues (repo, number, title, body, labels_json, state) VALUES ($1, $2, $3, $4, $5, $6)',
    [args.repo, nextNum, args.title, args.body ?? '', JSON.stringify(labels), 'open'],
  );
  return {
    source: 'sandbox_github',
    created: { repo: args.repo, number: nextNum, title: args.title, labels, state: 'open' },
  };
}

export async function githubCreatePullRequest(
  db: DbClient,
  args: { repo: string; title: string; head_branch: string; base_branch?: string },
): Promise<Record<string, unknown>> {
  const baseBranch = args.base_branch ?? 'main';
  if (config.githubToken) {
    const resp = await fetch(`https://api.github.com/repos/${args.repo}/pulls`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${config.githubToken}`,
        Accept: 'application/vnd.github+json',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ title: args.title, head: args.head_branch, base: baseBranch }),
    });
    if (!resp.ok) throw new Error(`GitHub API error (${resp.status})`);
    const data = (await resp.json()) as { number: number; html_url: string };
    return { source: 'github_api', pull_request: { number: data.number, url: data.html_url } };
  }

  const last = await db.query<{ max_num: number | null }>(
    'SELECT MAX(number) AS max_num FROM sandbox_github_prs WHERE repo = $1',
    [args.repo],
  );
  const nextNum = (last.rows[0]?.max_num ?? 41) + 1;
  await db.query(
    'INSERT INTO sandbox_github_prs (repo, number, title, head_branch, base_branch, state, merged) VALUES ($1, $2, $3, $4, $5, $6, FALSE)',
    [args.repo, nextNum, args.title, args.head_branch, baseBranch, 'open'],
  );
  return {
    source: 'sandbox_github',
    pull_request: { repo: args.repo, number: nextNum, title: args.title, head: args.head_branch, base: baseBranch, state: 'open' },
  };
}

export async function githubMergePullRequest(
  db: DbClient,
  args: { repo: string; pr_number: number },
): Promise<Record<string, unknown>> {
  if (config.githubToken) {
    const resp = await fetch(
      `https://api.github.com/repos/${args.repo}/pulls/${args.pr_number}/merge`,
      {
        method: 'PUT',
        headers: {
          Authorization: `Bearer ${config.githubToken}`,
          Accept: 'application/vnd.github+json',
        },
      },
    );
    if (!resp.ok) throw new Error(`GitHub API error (${resp.status})`);
    return { source: 'github_api', merged: true, pr_number: args.pr_number };
  }

  const existing = await db.query<{ id: number }>(
    'SELECT id FROM sandbox_github_prs WHERE repo = $1 AND number = $2',
    [args.repo, args.pr_number],
  );
  if (existing.rows.length === 0) {
    await db.query(
      'INSERT INTO sandbox_github_prs (repo, number, title, head_branch, base_branch, state, merged) VALUES ($1, $2, $3, $4, $5, $6, TRUE)',
      [args.repo, args.pr_number, `PR #${args.pr_number}`, 'feature/patch', 'main', 'closed'],
    );
  } else {
    await db.query(
      'UPDATE sandbox_github_prs SET state = $1, merged = TRUE WHERE repo = $2 AND number = $3',
      ['closed', args.repo, args.pr_number],
    );
  }
  return { source: 'sandbox_github', merged: true, repo: args.repo, pr_number: args.pr_number };
}
