# Git Identity and History

## Current state

All historical commits in this repository were authored with the personal address:

```text
M009988 <noonyabubakr1@gmail.com>
```

That address was found in `git log` commit metadata, not in source files, documentation, tests, or configuration. No credentials, private keys, certificates, `.env` files, or personal filesystem paths were found in the repository content or history during this review (subject to the scanning limitations recorded in the final report).

## Future commits

Configure the repository-local identity to GitHub's private noreply address before making further commits:

```bash
git config user.name "M009988"
git config user.email "255921871+M009988@users.noreply.github.com"
```

The noreply address is derived from the GitHub account ID `255921871` and username `M009988`. It keeps commits associated with the GitHub account without exposing the primary email address.

The global Git configuration may still contain a personal identity for other repositories. Prefer a repository-local override, or set the global identity deliberately for all repositories:

```bash
git config --global user.name "M009988"
git config --global user.email "255921871+M009988@users.noreply.github.com"
```

Verify with:

```bash
git config --local --get user.email
git log -1 --format='%an <%ae>'
```

Future commits should show the noreply address. Existing commits retain their original metadata.

## Historical rewriting (not performed)

Historical rewriting is a destructive, repository-wide operation. It has not been performed and must not be done without explicit human approval. If the maintainer later decides that historical email exposure must be removed, the migration plan is:

1. Create a full backup or mirror of the repository, including all branches, tags, notes, and refs.
2. Confirm that no open pull requests, dependents, CI references, or release signatures depend on the exact commit SHAs.
3. Use `git filter-repo` (preferred) or `git filter-branch` with a mailmap that maps the personal address to the noreply address. Do not rewrite commit timestamps or messages unless separately approved.
4. Run the full test suite and typecheck on the rewritten clone.
5. Force-push the rewritten history only after explicit approval, coordinate with all collaborators, and require them to re-clone or reset their local mirrors.
6. Recreate or re-sign affected tags and verify GitHub release/attestation references. Existing commit signatures, if any, will be invalidated by rewriting.
7. Accept that existing clones, forks, caches, CI logs, GitHub's cached views, and collaborators' local history may still contain the old address. Rewriting does not guarantee erasure from every external copy.
8. If any real credential had been committed, rotate it first; rewriting history is not a substitute for revocation. No such credential was identified in this review.

Consequences for existing clones, branches, tags, signatures, and collaborators:

- Commit SHAs change, so branches, tags, pull requests, checks, and release references may need updating.
- Existing clones will continue to contain the old history unless they re-clone or forcibly reset; normal `git pull` will not remove it.
- Tags and signed commits may need recreation/re-signing; signature validity is broken for rewritten objects.
- Collaborators must coordinate; force-pushing can disrupt their work and may require them to rebase or re-clone.
- Forks and external mirrors are not automatically updated.
- GitHub may retain cached or audited metadata; contact GitHub support if erasure is required.

Do not rewrite history or force-push as part of ordinary development. Document any approved migration in the release notes and communicate it to collaborators before execution.
