import json
from typing import Any
import httpx
from sqlalchemy.orm import Session

from app.config import settings
from app.models import SandboxGitHubIssue, SandboxGitHubPR


async def github_list_issues(db: Session, repo: str, state: str = "open") -> dict[str, Any]:
    if settings.github_token:
        headers = {
            "Authorization": f"Bearer {settings.github_token}",
            "Accept": "application/vnd.github+json",
        }
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.get(
                f"https://api.github.com/repos/{repo}/issues",
                params={"state": state, "per_page": 20},
                headers=headers,
            )
            resp.raise_for_status()
            issues = [
                {
                    "number": i["number"],
                    "title": i["title"],
                    "state": i["state"],
                    "labels": [lb["name"] for lb in i.get("labels", [])],
                }
                for i in resp.json()
            ]
            return {"source": "github_api", "repo": repo, "issues": issues}

    rows = (
        db.query(SandboxGitHubIssue)
        .filter(SandboxGitHubIssue.repo == repo, SandboxGitHubIssue.state == state)
        .order_by(SandboxGitHubIssue.number.desc())
        .all()
    )
    return {
        "source": "sandbox_github",
        "repo": repo,
        "issues": [
            {
                "number": r.number,
                "title": r.title,
                "state": r.state,
                "labels": json.loads(r.labels_json or "[]"),
            }
            for r in rows
        ],
    }


async def github_create_issue(
    db: Session,
    repo: str,
    title: str,
    body: str = "",
    labels: list[str] | None = None,
) -> dict[str, Any]:
    labels = labels or []
    if settings.github_token:
        headers = {
            "Authorization": f"Bearer {settings.github_token}",
            "Accept": "application/vnd.github+json",
        }
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.post(
                f"https://api.github.com/repos/{repo}/issues",
                json={"title": title, "body": body, "labels": labels},
                headers=headers,
            )
            resp.raise_for_status()
            data = resp.json()
            return {"source": "github_api", "created": {"number": data["number"], "url": data["html_url"], "title": data["title"]}}

    last = (
        db.query(SandboxGitHubIssue)
        .filter(SandboxGitHubIssue.repo == repo)
        .order_by(SandboxGitHubIssue.number.desc())
        .first()
    )
    next_num = (last.number + 1) if last else 101
    issue = SandboxGitHubIssue(
        repo=repo,
        number=next_num,
        title=title,
        body=body,
        labels_json=json.dumps(labels),
        state="open",
    )
    db.add(issue)
    db.commit()
    db.refresh(issue)
    return {
        "source": "sandbox_github",
        "created": {
            "repo": repo,
            "number": issue.number,
            "title": issue.title,
            "labels": labels,
            "state": "open",
        },
    }


async def github_create_pull_request(
    db: Session,
    repo: str,
    title: str,
    head_branch: str,
    base_branch: str = "main",
) -> dict[str, Any]:
    if settings.github_token:
        headers = {
            "Authorization": f"Bearer {settings.github_token}",
            "Accept": "application/vnd.github+json",
        }
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.post(
                f"https://api.github.com/repos/{repo}/pulls",
                json={"title": title, "head": head_branch, "base": base_branch},
                headers=headers,
            )
            resp.raise_for_status()
            data = resp.json()
            return {"source": "github_api", "pull_request": {"number": data["number"], "url": data["html_url"]}}

    last = (
        db.query(SandboxGitHubPR)
        .filter(SandboxGitHubPR.repo == repo)
        .order_by(SandboxGitHubPR.number.desc())
        .first()
    )
    next_num = (last.number + 1) if last else 42
    pr = SandboxGitHubPR(
        repo=repo,
        number=next_num,
        title=title,
        head_branch=head_branch,
        base_branch=base_branch,
        state="open",
        merged=False,
    )
    db.add(pr)
    db.commit()
    return {
        "source": "sandbox_github",
        "pull_request": {
            "repo": repo,
            "number": pr.number,
            "title": pr.title,
            "head": head_branch,
            "base": base_branch,
            "state": "open",
        },
    }


async def github_merge_pull_request(db: Session, repo: str, pr_number: int) -> dict[str, Any]:
    if settings.github_token:
        headers = {
            "Authorization": f"Bearer {settings.github_token}",
            "Accept": "application/vnd.github+json",
        }
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.put(
                f"https://api.github.com/repos/{repo}/pulls/{pr_number}/merge",
                headers=headers,
            )
            resp.raise_for_status()
            return {"source": "github_api", "merged": True, "pr_number": pr_number}

    pr = (
        db.query(SandboxGitHubPR)
        .filter(SandboxGitHubPR.repo == repo, SandboxGitHubPR.number == pr_number)
        .first()
    )
    if not pr:
        pr = SandboxGitHubPR(
            repo=repo,
            number=pr_number,
            title=f"PR #{pr_number}",
            head_branch="feature/patch",
            base_branch="main",
            state="closed",
            merged=True,
        )
        db.add(pr)
    else:
        pr.state = "closed"
        pr.merged = True
    db.commit()
    return {"source": "sandbox_github", "merged": True, "repo": repo, "pr_number": pr_number}
