# OpenCode database cleanup — owner runbook (P15)

Audited against OpenCode **2.4.2**, schema up to migration
`20261120004954_machine-key`. CleanForge refuses any other migration set
or installed CLI version with a plain message; nothing is changed.

## Before you start

1. Check free space on the drive holding `~/.local/share/opencode/opencode.db`:
   `df -h ~/.local/share/opencode`. You need **database size + 16 MiB**
   for the VACUUM step. (This machine: 54 GiB available on `/`; database
   ≈ 8.6 GiB.)
2. Choose a backup destination. It must be **outside** the database
   directory. If it is on the same drive, CleanForge says so in the Review
   screen: "This backup is on the same drive… it protects against mistakes,
   not against drive failure." Use an external drive for real protection.
3. Close OpenCode. In CleanForge press `o` → the blocked screen shows the
   verified holders and offers `[C] Close OpenCode safely`. It first asks
   OpenCode's own service to stop (`opencode service stop`); only if the
   database is still held does it fall back to a pidfd-pinned SIGTERM.
   `[F] Force Stop` is a separate confirmation (SIGKILL through a pidfd;
   warns about lost work and SQLite recovery).
   Manual alternative: `opencode service stop`, then quit the app.

## Cleanup

4. In the OpenCode screen choose projects/sessions. Selecting a parent
   shows and includes its child conversations (OpenCode deletes the whole
   family). `A` selects all eligible; `V` additionally runs database
   optimisation (VACUUM) when you approve it.
5. Press `r` for Review. Check the counts, the estimated payload, the
   child count, and any same-drive warning. Approve with `y` only then.
6. CleanForge creates a **verified** backup first (integrity, schema and
   foreign-key checks), revalidates the database identity and access,
   then performs the deletion in one transaction (children, messages,
   parts, events, references, and unreachable blob payloads), checkpoints
   the WAL, optionally VACUUMs, and verifies integrity/FKs afterwards.
   It reports **measured** free-space delta; it never claims the estimate
   as freed space.

## Verify OpenCode still works

7. Start OpenCode normally (`opencode`). Open a recent session. The
   deleted sessions are gone; everything not approved is untouched.

## Rollback

8. If anything is wrong, stop OpenCode again and restore the backup from
   the path shown in the result screen:
   `cp <backup>/opencode.db ~/.local/share/opencode/opencode.db`
   (with OpenCode closed; the sidecar `-wal`/`-shm` files are recreated
   on next start). Or use `opencode session import` on the exported data
   if you kept it.

## What is never touched

Credentials, accounts, `kv`, `machine`, projects, workspaces, worktrees,
automation/job records that reference a session (deletion is blocked
instead), and blobs still referenced by a surviving session.
