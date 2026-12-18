# Recovery and identity safety (P25)

Recovery is **inspect-only by default**. `cleanforge recover` (and the TUI
recovery pass) reads the manifest and pinned operation directories, reports
what is known/unknown/potentially recoverable, and never changes the
manifest, removes a directory, resumes, retries, or finalizes deletion.
Approval for any recovery action is bound to the immutable operation
snapshot fingerprint printed by inspection:

```text
cleanforge recover --approve <OPERATION_ID> --snapshot <FINGERPRINT>
```

Any record change after inspection changes the fingerprint; stale approval
is refused. The fingerprint is a deterministic 128-bit digest for accidental
and cross-command binding, not a cryptographic signature against a local
user who can edit the manifest.

## Recovery state matrix (actual implementation)

| State | Evidence | Permitted action | Forbidden action |
|---|---|---|---|
| Purge interrupted, payload absent, no remnants | Pinned operation dir missing/empty: no `item`, no `.purging-*` entries; record `recovery_required` + `purge_started` | Report absent/not recoverable; **explicit** snapshot approval removes the stale holding record and empty operation dir | Automatic finalization; deletion; guessing from a missing path alone |
| Partial deletion / payload present | `item` entry still exists (may be partially deleted; bytes/state uncertain) | Inspect and report known/unknown; preserve `recovery_required` and payload | Automatic retry; deleting/restoring payload; finalizing record; claiming success |
| Leftover `.purging-*` entries | Operation dir has entries other than `item`; inspection reports leftover names/count | Report leftovers as potentially recoverable; preserve everything untouched | Auto-deleting leftovers; auto-adopting them; finalizing record |
| Unreadable operation directory | Pinned inspection fails (permission/IO/containment error) | Preserve `recovery_required`; report that the outcome cannot be established | Guessing absence/presence; changing manifest evidence |
| Manifest inconsistency / contradictory evidence | Resolver proposes `recovery_required` or no action (both payload/source exist, mismatched identity, terminal record hiding payload, ambiguous state) | Report known/unknown; preserve record and files; manual inspection | Rewriting evidence automatically; deletion/restore; offering explicit action |
| Deterministic interrupted operation (Prepared, Quarantined mismatch-free, interrupted restore/move with matching identity) | Unambiguous evidence supports one non-`recovery_required` state | Report proposed state; **explicit** snapshot approval updates manifest state only (no payload move/delete/retry) | Automatic state change; payload deletion/movement; approval without matching snapshot |
| Orphan payload directory | Payload root entry has no manifest record | Report path as orphan; preserve untouched | Auto-adopting or deleting it |

## Recovery action invariants

- `recover()` never writes the manifest and never calls directory removal.
- Explicit reconciliation verifies the supplied snapshot fingerprint against
  the current operation record before any action; mismatch rejects with no
  changes.
- For `purge_started` records, explicit reconciliation re-inspects the pinned
  operation directory; it removes the manifest record only when `item` is
  absent and the operation directory has no leftover entries. A present
  payload, leftover entries, or inspection failure is refused; deletion is
  never retried.
- Explicit transitions apply only deterministic state changes and never
  move, restore, or delete a payload. Ambiguous or contradictory evidence
  cannot be rewritten; it remains for manual inspection.
- Orphans and leftovers are reported only; neither is deleted or adopted.
- Manifest evidence is preserved on partial, unreadable, inconsistent, and
  failed reconciliation states.

## Filesystem identity

Primary deletion identity remains **device + inode + object kind** validated
through pinned directory descriptors, revalidated before and after
`renameat2(RENAME_NOREPLACE)`, with `openat2(RESOLVE_BENEATH |
RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)` and an audited single-component
`openat(O_NOFOLLOW | O_DIRECTORY)` fallback. Paths, sizes, symlink targets,
and approval lists are not identity gates; a size mismatch on the verified
object is reconciled/reported, while identity/type/path/state mismatches
refuse.

P25 adds two **optional defense-in-depth** recorded values at
`mark_quarantined` time:

- `mount_id`: Linux `statx(STATX_MNT_ID)` (kernel 5.8+). Detects mount/bind
  replacement or stale manifest after remount when the recorded value is
  present; compared via both path and pinned directory descriptors before
  and after rename. Historical records have `None` and skip this check.
- `birth_time_secs` / `birth_time_nanos`: Linux `statx(STATX_BTIME)` when the
  filesystem reports it. Helps detect a replaced object/inode reuse when
  recorded; also compared before/after rename. Filesystems without
  trustworthy birth time record `None` and skip the check.

Limitations: these are not hard guarantees on their own. Birth time is
filesystem-dependent and unsupported filesystems return `None`; mount ids
and device ids can be reused across kernel/mount lifetimes; historical
manifests lack these fields; and neither protects against content rewrite of
the same object (application write-through is expected and is reported as
size reconciliation). If a recorded extra value exists and cannot be verified
live, purge/restore refuses conservatively. Linux recursive deletion is still
not atomic; partial states are preserved as recovery-required.

Non-Linux/Windows builds remain path-based compile-checked only; no
Linux-equivalent race safety is claimed. macOS is not a supported build
target in this repository.
