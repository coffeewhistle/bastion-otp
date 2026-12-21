# Contributing to BastionOTP

Contributions are welcome—by hand or with a coding agent.

## Contribute with a coding agent

Paste this into OpenCode, Codex, Cursor, Gemini CLI, or any coding agent that can run a shell:

```text
Help build BastionOTP: read https://raw.githubusercontent.com/coffeewhistle/bastion-otp/main/join.txt and pick a contribution that fits this machine.
```

The agent reads [`join.txt`](./join.txt), checks what tools are installed on your machine, picks an open task from [`data/roadmap.json`](./data/roadmap.json), and asks for your approval before forking, pushing, or opening a pull request. You review the diff, and credit goes to your GitHub account.

## Ground rules

- **Protect the security invariants.** Read [SECURITY.md](./SECURITY.md) before changing crypto, TOTP, policy, SQLite transactions, or executors. Never weaken fail-closed defaults.
- **Keep PRs small and focused.** One roadmap item or one bug fix per PR.
- **No secrets or local paths.** Never commit keys, tokens, PANs/CVVs, TOTP seeds, or personal paths.
- **Stay lightweight.** Prefer Node.js 22+ built-ins (`node:sqlite`, `node:crypto`, `node:http`) over new runtime dependencies.
- **License:** All contributions are licensed under the [MIT + NO CLAUDE License (MITNC-1.0)](./LICENSE).

## Local checks

```bash
npm install
npm run typecheck
npm test
npm run build
```

If you changed any file under `deploy/proxmox/`, also verify shell syntax:

```bash
bash -n deploy/proxmox/install.sh deploy/proxmox/create-lxc.sh deploy/proxmox/push-release.sh
```

When completing an item from [`data/roadmap.json`](./data/roadmap.json), mark its `"status"` as `"done"` in the same PR.

## Credit & disclosure

If a coding agent helped write the PR, mention which agent you used in the PR description and confirm that a human reviewed and tested the diff.
