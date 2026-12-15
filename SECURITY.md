# Security policy

`nas` signs in to a NAS as an administrator, can run scripts on it as root, and is driven by AI agents through `nas mcp`. A flaw in it can cost someone their data, so reports are welcome.

## Reporting a vulnerability

Do not describe the problem in a public issue, merge request or pull request.

1. Open a **confidential issue** on the canonical repository: <https://gitlab.com/aa22396584/synology-nas-cli/-/issues/new> and tick the confidentiality checkbox ("This issue is confidential ...") before you submit. Only project members and you can read a confidential issue.
2. Say which version (`nas --version`) and backend (`password`, `chrome` or `local`), what an attacker has to control (a host on the LAN, a DSM account without admin rights, a shared folder, a web page the agent reads, an MCP client ...), and what they gain. The exact command or MCP call and its output help most.
3. Leave out your NAS address, account names and passwords. The offline tests show how to reproduce most things against the fake DSM in `tests/fakenas.py`, with no NAS at all.

The GitHub repository is a mirror with issues turned off; reports go to GitLab.

A fix ships in a new release, with the finding described in its release notes and in [`CHANGELOG.md`](CHANGELOG.md) and a regression check in [`tests/security_check.py`](tests/security_check.py). Reporters are credited in the release notes unless they ask not to be.

## Supported versions

Only the latest release gets fixes. The install commands in the README always name it.

## What counts

In scope:

- A write that goes out without the confirmation the docs promise: a read command or a read-only MCP tool that changes the NAS, a `--dry-run` that sends something, a write that skips `--yes` / `confirm`.
- Secrets (passwords, SIDs, SynoTokens, 2-step codes, webhook headers, the root-script marker, a private key given to `nas cert import`) that end up in output, logs, a command line, a file readable by other users, or a name on the NAS.
- A DSM request that leaves the pinned, proxy-free connection, or a certificate change that is accepted without `nas trust --reset`.
- Text from the NAS or from a device on the LAN (file names, log lines, task names, discovery answers) that reaches the terminal unfiltered, changes what an agent is told to do, or changes a command.
- A root script (`incident --deep`, `incident contain`, `incident rescue`, `root-exec`, `net`, `alert-deploy`, `mail send-test`) that another account on the NAS can replace, read the result of, or forge the result of; a path that follows a symlink out of its folder.
- `nas mcp`: an argument that turns into an option of the CLI, a tool marked read-only that writes, `fs_get` writing outside its download folder.

Out of scope:

- Vulnerabilities in DSM or in Synology packages themselves: report those to Synology through its [product security page](https://www.synology.com/en-global/security). `nas` only tells you whether the fixed version is installed.
- What an administrator of the NAS can do with `nas` on purpose. `nas api --allow-write`, `nas root-exec` and `nas incident fix --yes` are meant to change the NAS.
- The password being visible to processes of the same user when you choose the `env` source (`NAS_PASSWORD`); the README says so and offers four other sources.

## What the code already keeps to

These hold for every command and are checked by the offline tests. A change that breaks one is a bug.

- **Reads and writes are separate.** Every command that changes the NAS is listed in the README under "What changes the NAS". Writes print the exact calls first and need a confirmation; `nas api` refuses a write method without `--allow-write` (or `--yes`); the audit and every `--dry-run` send read methods only.
- **MCP tools say what they do.** Each tool is annotated as read or write. Write tools apply only with `confirm: true` (or on a server started with `--auto-confirm`), and the destructive ones need `confirm: true` in the call even then. Request fields (`api`, `method`, `version`, `_sid`, `SynoToken`) cannot be passed as parameters.
- **Secrets stay out of sight.** Passwords, SIDs, SynoTokens and the private key given to `nas cert import` are never printed or logged and never put on a command line; commands that need one get it on stdin. Session and token files are mode 600.
- **One connection to DSM.** No proxy settings are used. The certificate is verified, or pinned on first use and then required to stay the same.
- **A failed sign-in is not retried** with the same password, so a wrong password cannot trigger DSM's AutoBlock by itself.
- **Root scripts** read their arguments from stdin, write one result into a new private folder (mode 700, no ACL) under a random name, and carry a random marker that the result must repeat. Uploaded scripts are checked for type, size and hash before they run.
- **Text from the NAS is data.** It is cleaned and length-capped before display, and nothing in it is run.
- **No dependencies.** The package is the Python standard library only, so there is no third-party code to update or to be compromised.

The independent review of release 1.5.0 and what it found is in [`docs/releases/1.5.0.md`](docs/releases/1.5.0.md#security).

## Using it safely

- Keep DSM's AutoBlock on and give `nas` its own administrator account with 2-step verification, so its sign-ins are told apart in DSM's logs and it can be turned off alone.
- Prefer 1Password, a password command or the OS keychain over `NAS_PASSWORD`.
- Reach DSM over the LAN, a VPN or Tailscale. `nas incident` reports DSM ports that are open to the internet.
- Start `nas mcp` without `--auto-confirm` unless you want the agent to apply changes without asking you in each call.
- [`docs/HARDENING.md`](docs/HARDENING.md) is the full checklist for the NAS itself.
