# CLAUDE.md: working rules for this repo

This repo builds **x2x**: an in-place converter from a 32-bit (x86) Windows 10
installation to a 64-bit (x64) Windows 10 installation on the same disk.
Read these before doing anything:

- `STATUS.md`: what's done, what's next, what's blocked on the owner. Start here.
- `DESIGN.md`: architecture, pipeline, the hard parts and how each is handled.
- `DECISIONS.md`: every non-obvious call, with the reason. Append, don't rewrite.
- `LIMITATIONS.md`: what can't migrate and why. Be honest.
- `TEST-REQUESTS.md`: every request for a run on Windows/VM/bare metal, by ID.

## The owner

A lead repair tech (component-level board repair, data recovery, forensics,
BIOS/firmware recovery). Comfortable with WinPE, offline hives, imaging,
Linux, Proxmox. Write instructions at that level: exact commands, no hand-holding.

## Working rules

- Don't wait for approval between milestones. Make the call, record it in
  DECISIONS.md, keep going.
- Stop and ask only when you need:
  - a test run on Windows, a VM or bare metal;
  - something you can't get yourself (ISOs/WIMs, fixtures, a network domain allowed);
  - a decision that's irreversible or changes scope.
- Before ending a turn with a request:
  - finish everything that doesn't depend on it;
  - batch requests into as few test runs as possible;
  - make each one a single command or script, with expected output, a time
    estimate, and exactly what to send back;
  - log it in TEST-REQUESTS.md with an ID (`TR-NNN`).
- If the owner would have to do something by hand more than twice, script it.
- Commit small, push often, keep main green. At the end of every turn update
  STATUS.md (done / next / blocked on owner) so a new session can pick up cold.
- Don't claim anything works on Windows until a test result shows it. Mark
  untested code paths as untested (in code: `# UNTESTED-ON-WINDOWS`, and in STATUS.md).
- Be honest in LIMITATIONS.md about what can't migrate and why.
- Don't add a LICENSE file yet; the owner will pick one.
- Keep the assessment JSON schema stable and versioned
  (`x2x/schema/assessment-v1.schema.json`). Breaking changes bump the major
  version. The "won't work on x64" list may feed the owner's Rehome tool.

## Safety rules (non-negotiable, enforced in code)

- Dry-run is the default. Writing to a disk requires `--execute` plus
  `--backup-verified <evidence>` confirmation.
- Never delete or overwrite user data. Everything is reversible until `finalize`:
  same-volume renames over copies; keep the old Windows folder and original hives.
- Refuse anything outside the supported matrix, with a clear reason.
- Never ask the owner to upload customer data. Fixtures come only from test VMs
  with throwaway accounts/passwords.

## Engineering conventions

- Python >= 3.11, **stdlib only** in `x2x/` (it must run from the embeddable
  Python zip in WinPE and live on x86 Windows). Test-only deps: pytest,
  python-hivex (cross-check), wimlib/ntfs-3g CLI tools.
- Core is platform-neutral (`x2x/core`, `x2x/hive`, `x2x/plan`, `x2x/report`).
  Platform specifics live in thin backends (`x2x/backends/{linux,windows}`).
- Anything that needs a running Windows goes into the first-boot stage
  (`firstboot/`), which runs in the new x64 Windows as SYSTEM.
- Tests: `.venv/bin/python -m pytest -q` (create the venv with
  `python3 -m venv --system-site-packages .venv && .venv/bin/pip install pytest`;
  use a Python that has the `hivex` module for the cross-check tests).
- Plans and journals are deterministic JSON (sorted, stable ordering) so they diff.
- Windows CI (`.github/workflows/windows.yml`) is manual/path-filtered: private
  repo Windows minutes are limited. Keep those runs short.
