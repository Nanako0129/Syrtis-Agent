# Syrtis Agent Report Source v1

## Purpose and boundary

This document fixes the product `ReportSource` (`report_peer::ReportSource`): where report bodies come from, what the owner's consent binds to, and what the agent claims about the scan. Implementation: `src/source.rs` (`EngineSource`, every target since `W3b`); the secure-root primitive `SecureRoot::private_subdir` in `src/secure_fs/unix.rs` and `src/secure_fs/windows.rs`; acceptance: `tests/runtime_source_v1.rs`, the engine and provenance checks in `tests/dependency_provenance_v1.rs`, and the `private_subdir` unit tests in `src/secure_fs/unix.rs`.

Every scan, parse, dedup, price and fold happens in the engine, `tokscale-core` (`aggregate_remote_usage_from_source_v1`). `EngineSource` builds the engine's context from owner inputs, checks the approved-scope record, copies the requested endpoint's records field by field into the frozen `report.rs` types, and encodes them with `ReportResponse::from_request` and `encode_response`. It never filters, re-aggregates or edits a value the engine returns.

Not in this slice: wiring the source into `Runtime` (the assembler injects it, `SA-2C`); the `status` scan fields (`SA-2C`); the producer cache (not wired, see the plan); install. Windows has the same `EngineSource` since `W3b` (section "Engine facts on Windows").

## Engine pin

`Cargo.toml` declares, under `[dependencies]` (every target since `W3b`; it was under `[target.'cfg(unix)'.dependencies]` before, and the lock gained no package from the move):

`tokscale-core = { git = "https://github.com/Nanako0129/tokscale-core", rev = "d7e181f83e164e198a55d3587624ee50ba3a664f" }`

The SHA is `Nanako0129/tokscale-core` `main` on 2027-01-01, the merge of its PR 131. Between `a8b30022` and `d7e181f8` the engine merged PRs 110, 112, 114, 115, 118, 119, 120, 111, 117, 121, 122, 123, 124, 125, 126, 127, 128, 129, 130 and 131. What they change for the agent: PRs 110 and 112 change estimated cost (LiteLLM off-peak rates by message time, Claude Haiku 5.5 long-prompt rates, a model vendor's own LiteLLM row for a provider-hinted lookup, Antigravity Gemini 4 aliases). PR 114 resolves each scanned directory once and does not sample an unchanged, already verified Grok session again. PR 115 holds a live-tail tick's cache writes for up to 5 minutes (30 from PR 128); the agent does not use this: its scans pass no `modified_after` (`src/lib.rs`:554-561), so they write at the end of each scan, and `src/` never calls `flush_pending_cache_writes`. PRs 118 and 120 keep unchanged Claude and Codex sources in memory and save them to `held-sources.bin`, only after `hold_unchanged_sources` and `save_held_sources`, which `src/` never calls (embedded agent: "Cached, held and unreadable sources" below). PR 119 answers a source it cannot read from the cached entry and prunes less (same section). PR 120 also raises the Antigravity parsed-database memo from 4,096 to 65,536 entries (`src/sessions/antigravity_cli.rs`:74), which the agent's scans fill, and drops a cache entry outside the scan roots whose turns are all cached under its real path. PR 111 divides Grok cost ticks by 1e10 and counts Grok reasoning once; the Grok parser version goes from 4 to 5, so those sources are parsed again. PR 117 keeps a message time near the end of the calendar from panicking in the off-peak check. PR 121 saves held sources only in the process's own cache folder. PR 122 does not open a named pipe with the name of a Kiro session file, and changes how an app reads and writes `held-sources.bin`. PR 123 takes file stamps on Windows (local NTFS): there `hold_unchanged_sources` now holds sources, a source is held only if its files still have the size that was read, and `held-sources.bin` has its own format number. `src/` calls neither that nor `save_held_sources`, but on Windows its scans now use the stamps for Grok sessions ("Cached, held and unreadable sources" below). PR 124 changes a test only. PR 125 counts an empty `-wal` file as absent, so a database that another program only opened and closed is answered from what was read before; one with frames is read as before. PR 126 changes only when an app uses a `held-sources.bin` that another engine version saved; `src/` neither reads nor writes that file. PR 128 leaves held writes out of the saves of other scans. With `hold_unchanged_sources` on, which the embedding app does, a full scan holds appends too; the scan of a remote context still writes all of them when it ends, so nothing is written into `source-cache/` after an uninstall deleted it. PR 129 changes estimated cost: a record that sums several requests (Hermes, Zed, Goose and Mux sessions, Reasonix and Droid rows with more than one message, Copilot Desktop sessions) is priced at the base rates and not at the long-prompt ones; and a compressed Codex rollout whose plain file is there too is not read. PR 130 adds a report of usage per project folder, which `src/` does not call: its module reads project folders and writes `project-folders.json`, and no scan or remote report reaches it. PR 131 changes that module only. PR 127 counts Grok Build 2.x sessions: a scan that visits a Grok `sessions` root also visits `agent-host/sessions` beside it (gated by `admits_scan_root` and the exclusions) and reads `usage.json`, `meta.json` and `grok-session-model` there; a turn that the older Grok logs already hold is not counted again. An owner who excluded only the Grok `sessions` folder has these sessions counted; excluding the Grok home covers both. The remote records gain no field. The engine's `Cargo.toml`, `Cargo.lock`, `src/clients.rs`, `src/paths.rs` and `src/remote_report.rs` are unchanged, and `src/source_context.rs` differs only in `RESOLVER_CONTRACT_VERSION` (7 to 8) and its tests, so the lock gains no package (`NEW_PACKAGE_ALLOWLIST` stays empty), and `CLIENTS` and the remote records are unchanged; the engine fingerprint changes, the consent does not (D1); `RemotePricingSnapshot::from_cache_root` is at `src/pricing/mod.rs`:69. The D1 scan roots gain one entry, the Grok `agent-host/sessions` root; the environment keys are the same. Citations were moved to the new SHA through the engine diff. The Syrtis macOS app moves its `vendor/tokscale-core` to the same commit when it takes this crate's new revision, and its build checks that the two agree. A pin change is a reviewed change: SEC-R4 (the engine's remote tests at the new SHA, and a security review of the engine's `src/` diff) and the D1 list below are redone for it. For `6c4f9f22` the security review of `a8b30022..f7b49108` passed (`0 P0 / 0 P1 / 0 P2`, five P3). Of these, PRs 117, 121 and 122 fixed the panic, the save into the agent's cache folder and the scan that a named pipe could block, and two are stated in "Cached, held and unreadable sources". The diff `f7b49108..f684ddbf` (PRs 117 and 121) had a code review without findings, and `f684ddbf..e35c98f0` (PR 122) one whose two findings were fixed in it, and `e35c98f0..2d9d8ec9` (PR 123) one whose finding (a source that grew after it was read) was fixed in it, and `2d9d8ec9..d8892692` (PRs 124 and 125) one whose two findings that applied (the order of two time reads, an unreadable empty `-wal` of Copilot Desktop) were fixed in it, and `d8892692..6c4f9f22` (PR 126) one without findings, and `6c4f9f22..c336ad60` (PR 127) a security review that passed (`0 P0 / 0 P1 / 0 P2`, five P3: a model file that is not one short line, fixed; the exclusion above, stated; the Grok unified log beside a custom `agent-host/sessions` root, the size of `usage.json` and the turn matching of very large sessions, accepted as in the older Grok files), and `3d635f89..6158b341` (PRs 129 and 130) two independent reviews: PR 129 without findings that block, PR 130 with findings in the project report alone, which were fixed in it, `6158b341..d7e181f8` (PR 131) the same, and `c336ad60..3d635f89` (PR 128) a code review whose one P2 (a write that failed was not repeated by the next scan) was fixed in it, as was the write into a deleted `source-cache/` that this pin's review found, and `tests/remote_source_report.rs` was run locally at this engine tree. Earlier pins had SEC-R4 met by their CI suites, fresh-context verifiers and read-only security reviews.

Provenance (`tests/dependency_provenance_v1.rs`): `tokscale-core` is the only dependency that may come from git, and only as exactly `{ git = "https://github.com/Nanako0129/tokscale-core", rev = "<40 lowercase hex>" }` (no `version`, `branch`, `tag` or other key). Every other dependency is still refused a `git` or `rev` key and needs an exact `=x.y.z` registry pin. The lock must hold exactly one `tokscale-core`, with source `git+https://github.com/Nanako0129/tokscale-core?rev=<SHA>#<SHA>` and the manifest's SHA in both places. Every package the engine brings is in `tests/fixtures/v1/runtime/storage/cargo-lock-baseline.json` with name, version, source and checksum; `NEW_PACKAGE_ALLOWLIST` stays empty, so a later `rev` change fails as a changed baseline package. (`spec/state-store-v1.md`, in its provenance paragraph, names this `tokscale-core` exception to the exact-pin rule and points here.)

The engine's `reqwest`, `tokio`, `rusqlite` (bundled SQLite) and `zstd` are not optional in the engine and so are in the agent's dependency graph. The remote seam does not use the network by the engine's contract; this crate makes no claim about it beyond the engine's own tests (SEC-R4). Removing the HTTP client from the agent binary needs a feature gate in the fork, a follow-up.

## Secure-root layout

| Name | Kind | Purpose |
|---|---|---|
| `source-scope.json` | File | The approved-scope record (below) |
| `.source-scope.json.tmp` | File | Commit temp file; removed by `EngineSource::new` |
| `source-cache/` | Directory, `0700` | The engine's source (message) cache (`source_cache_dir`) |
| `pricing/` | Directory, `0700` | The engine's pricing root (`RemotePricingSnapshot::from_cache_root`) |

`SecureRoot::private_subdir(name)` opens `name` directly below the root, no-follow and relative to the root's descriptor, creating it `0700` (exact mode set on the descriptor, ACL cleared on macOS) when missing; it must be a directory owned by the effective UID, exactly `0700`, with no extended ACL on macOS. An existing directory is checked as found and never repaired: a symlink or a mode other than `0700` is `UnsafeState`. It returns the directory's path, because the engine takes paths. The stub on other platforms is uncallable (no root can exist there).

`SecureRoot::clear_private_subdir(name)` (`SA-2C2a`; called only by `Agent::uninstall` with `source-cache`) opens `name` the same way and with the same checks, but never creates or chmods it; absent is success. It empties the directory and keeps it: each entry is classified by a no-follow `fstatat` on its parent's descriptor; a directory is opened `O_DIRECTORY|O_NOFOLLOW` relative to that descriptor, emptied the same way and removed with `unlinkat(AT_REMOVEDIR)`; every other entry, a symlink included, is removed with `unlinkat`, which removes the link, never its target. More than 32 nested levels, or any failed call, is `UnsafeState`, and what was removed before it stays removed. The entry list is not capped (a same-UID process can grow it; same-UID non-claim). The stub on other platforms is uncallable.

Nothing in this crate writes pricing files; an embedding app does (`spec/agent-v1.md`). With `pricing/` empty the engine prices every record at zero cost (the engine's fail-soft rule, its test `pricing_snapshot_absence_zeroes_cost_and_changes_nothing_else`, which passed at the pin; this crate's tests observe zero cost only for a model missing from a non-empty pricing root); filling it is out of this slice. One `EngineSource` per root.

## Owner inputs and the approved scope

The owner inputs are: `home`, `config_dir`, `data_dir` (absolute paths the assembler supplies), the optional separate XDG data root `xdg_data_home` (below), the source cache directory (`<root>/source-cache`), and the complete `ScannerSettings`. Custom roots are the absolute paths in `ScannerSettings.extraScanPaths` and `ScannerSettings.opencodeDbPaths`; there is no separate custom-root input. `ownerInputsSha256` (`source::owner_inputs_sha256`) is SHA-256, lowercase hex, over the CanonicalJsonV1 encoding of an object whose keys and encoding this crate fixes: `{configDir, dataDir, excludedScanPaths, extraScanPaths, home, opencodeDbPaths, sourceCacheDir, xdgDataHome}`, where `xdgDataHome` is present only when a separate XDG data root is given (`#[serde(skip_serializing_if = "Option::is_none")]`): without one the encoded bytes, and so the digest, are exactly those of the seven-key object, and the golden below is unchanged. Paths are UTF-8 strings; each path list is sorted (bytewise) and deduplicated; the two maps are keyed by client id in key order. The engine's serde form of `ScannerSettings` is not hashed: an engine pin that adds or renames a settings field would otherwise change the digest of unchanged owner inputs, deny every report and force a re-consent, which D1 rules out. The settings are read by an exhaustive destructuring with no `..`, so a pin that adds a `ScannerSettings` field does not compile until the field is either added to the hashed object (a consent change: every owner re-approves after a `source_change_commit`) or stated here as not an owner input. `ScannerSettings` at the pin is not `#[non_exhaustive]`. A golden test (`engine::the_owner_inputs_digest_is_fixed_by_this_crate`) fixes the digest of one input set as a literal, so any change to the encoding shows in review; `engine::a_separate_xdg_data_home_is_in_the_owner_inputs_digest` fixes one with `xdgDataHome` set.

**Separate XDG data root (W3a).** `EngineSource::new_with_xdg_data_home(root, home, config_dir, data_dir, xdg_data_home, settings)` takes an optional absolute path X; `EngineSource::new` is that with `None`. With `Some(X)` every engine call (`preview_fingerprint_with_xdg_data_home` at construction and per scan, `RemoteSourceContextV1::new_with_xdg_data_home`) gets X: the engine resolves `XDG_DATA_HOME` to X instead of `data_dir`, so the XdgData clients and the OpenCode, Synthetic and Crush databases are read below X, and the engine admits scan roots below X; `data_dir` still feeds the engine's platform data root (`LOCALAPPDATA` on Windows). X is hashed as `xdgDataHome` by `owner_inputs_sha256_with_xdg_data_home` (`owner_inputs_sha256` is that with `None`, signature unchanged), with the same value the engine calls get: both come from one private field set only by the constructor, and `EngineSource::xdg_data_home()` returns it for a disclosure. `Some(X)` is hashed even when X equals `data_dir`, so it is a different scope from `None` although the engine would scan the same roots. A relative or empty X is `Refused(Invalid)` (the engine refuses it). Adding, removing or changing X is a consent change: the record no longer matches until it is approved after a `source_change_commit`. `None` is the scan, fingerprint and digest from before this input existed. A path that is not UTF-8 or not NFC, or any input the engine's `preview_fingerprint` refuses (a relative root or setting path), makes `EngineSource::new` return `Refused(Invalid)`.

`source-scope.json` is one CanonicalJsonV1 object, no trailing newline: `{generation, ownerInputsSha256, schema}`, `schema` the integer `1`; `spec/v1.md` registers these fields as the "Source scope record" surface (`localOnlyFields`, `SA-0G`). The control command `scopeApprove` carries the `ownerInputsSha256` the owner was shown (`spec/v1.md`, "Control bodies and results"). It is written only by `EngineSource::approve(&StateStore)` (macOS and Linux; not public on Windows, `W4`) or `EngineSource::approve_for(&StateStore, digest)` (every platform: a `digest` other than the source's `owner_inputs_sha256` is `Refused(Invalid)` and nothing is written; an equal one runs the same steps), with `stage` then `publish`, under a per-source mutex:

1. The store must be over the same root (`Arc` identity), else `Refused(Invalid)`.
2. `generation` is the store's current `sourceScopeGeneration`.
3. If a record exists for different inputs, `generation` must be strictly greater than the record's, else `Refused(Conflict)` and nothing is written. So an owner who changes an input first runs the frozen `source_change_commit` (the generation advances and every grant bound to the old one stops authorizing), then `approve`. A crash between the two leaves a record with a smaller generation than the state, which denies.
4. A record that cannot be read or decoded is returned as that error (`UnsafeState`, `Corrupt`, `Incompatible`); nothing is written.

The same inputs may be approved again at any generation (after a reset, for example).

D1: consent binds `ownerInputsSha256`, not the engine's fingerprint. The engine's fingerprint also hashes its client table and resolver version, so it changes with every pin; binding it would make every app update re-ask. An engine pin change therefore keeps the existing consent, including clients the new engine supports; an owner change to a setting or custom root needs a new approval. So does a change to the default roots an assembler supplies (`config_dir`, `data_dir`, for example `cli::default_dirs`): it changes the owner inputs and their digest, so it is a consent change, not an engine-pin (D1) case. The owner approves the scope again after a `source_change_commit`, and every existing grant, bound to the old generation, stops authorizing.

## `report(request, node_label, deadline)`

0. If `Instant::now()` is already past `deadline`, `SourceError` before anything is read (`SA-2C2a`). Such a call is not a scan (below).
1. The endpoint must be one of the four; else `SourceError`.
2. Deny (`SourceError`) unless `source-scope.json` exists, decodes, has `schema` 1, its `generation` equals `request.sourceScopeGeneration` (which the producer's admission already checked against the durable counter), and its `ownerInputsSha256` equals this source's.
3. Build `RemoteSourceScopeTokenV1` from the engine's `preview_fingerprint_with_xdg_data_home` of the same inputs (X included) and the request's generation, then `RemoteSourceContextV1::new_with_xdg_data_home`.
4. Call `aggregate_remote_usage_from_source_v1` with the request's clients, dates, timezone and tzdb revision, and the pricing snapshot of `pricing/`.
5. Take the requested endpoint's records and the bundle's `saturated`, copy each record field by field, encode. `DR-2b`: the response's `nodeLabel` is `node_label` (the producer passes its stored label, `None` when it fails `security::valid_node_label`), and `costIncomplete` is true when the step 4 snapshot's `RemotePricingSnapshot::diagnostic()` is `Missing` or `Corrupt`, false when it is `Stale` or none; only that boolean leaves the source. The other three endpoints are dropped: each endpoint request is one engine scan. The engine's source cache is meant to make repeat scans cheaper; that is not measured here.
6. If `Instant::now()` is past `deadline` when the body is ready, `SourceError`.

Every failure is `SourceError`; no path, engine message or file content leaves this module.

### Scan record and scope read (`SA-2C2a`)

A scan is a `report` call that reached the engine, step 3. A call refused before it (step 0, an unknown endpoint, or a scope denial at step 2) is not a scan and leaves the record unchanged, so pulls before the owner approves do not read as a broken engine. `EngineSource::scan_status()` returns what control `status` shows (`spec/control-v1.md`): `scanStatus` is `ok` when the last scan returned a body and `error` when it failed at any of steps 3–6 (an engine or encoding failure, or a late body); `never` until the first scan of this process. `lastScanAt` is the OS wall clock (`SystemTime`, whole seconds) when the last successful scan finished; `sourceFamilies` is the set of `client` values in all four endpoints of that scan's engine bundle, sorted, at most 128. A failed scan changes only `scanStatus`. The record is in memory only; a restart starts at `never`.

`EngineSource::scope_record()` reads `source-scope.json` without writing: `None` when absent, otherwise its `generation` and whether its digest equals this source's inputs; a record that cannot be read or decoded is that error.

## Cached, held and unreadable sources

Read from the engine at `d7e181f8`; the agent's tests do not cover these.

- **Unreadable sources.** A source that fails to read for any reason other than not being found is answered from its cached entry when it has one (`settle_parse`, `src/lib.rs`:1062-1084, and the Claude, Codex and shared load paths). Removing read permission from a transcript therefore no longer takes its usage out of what is sent; `excludedScanPaths` does. The OpenCode, Kilo, Hermes, Goose, Kiro CLI, Crush, Gjc, Trae and Antigravity lanes have no stand-in: an unreadable source there is missing from that scan. In both cases the report succeeds, `scanStatus` is `ok`, and the remote bundle carries no marker (`src/lib.rs`:552-562).
- **Pruning.** A cached entry of a missing source is dropped only while its scan root exists and can be listed (`source_is_deleted`, `src/message_cache.rs`:2279-2303). After a whole root is deleted, its entries (session ids, workspace paths) stay in `source-cache/`, unreported, until the root is back or the agent is uninstalled.
- **Held sources in an embedding app.** The standalone agent turns neither on and writes no `held-sources.bin`. The Syrtis macOS app links the agent and the engine into one binary and, from the app revision that takes `e35c98f0` or later, turns `hold_unchanged_sources` on for the whole process, so the embedded agent's scans are held too (`hold`, `src/lib.rs`:5672), and what they read stays in memory until the process ends. The app's `save_held_sources` on quit writes `held-sources.bin` only to the app's own cache folder, never to the agent's `source-cache/` (`save`, `src/hot_store.rs`). Parsed Antigravity databases are remembered per process, so that file can also have those the embedded agent read.
- **Unchanged Grok sessions.** Without `hold_unchanged_sources`, a scan still does not sample a Grok session that this process has verified while the stamps of its files are unchanged (`check_grok_path_at`, `src/message_cache.rs`:511-546): on local APFS on macOS and, from this pin, on local NTFS on Windows (`src/file_stamp_windows.rs`, which opens files and folders for their attributes only). On NTFS a store through a memory map moves neither the change time nor the modification time, and a program can set the change time back; a session changed only in one of these ways, keeping its size, is answered from the cached entry until a stamp moves or the process ends.

## D1 containment (per pin)

`tests/fixtures/v1/source/default-roots.json` is the frozen list of default scan locations at the pinned SHA: every `CLIENTS` entry (id, root kind, env var and fallback, relative path) and every hard-coded extra root of the engine's remote scan (`scan_all_clients_resolved_inner` and its helpers), each with its engine `file:line`. Tests: every relative path is non-empty, not absolute, has no `~`, `\`, `:` or `..` component; the client part equals the live `tokscale_core::clients::CLIENTS` table; and the list's `engineSha` equals the `tokscale-core` rev in `Cargo.lock`, so a pin change fails until the list is derived again. The extra-root part is compared with nothing live (the engine exposes no list of it); it is kept current by the per-pin review.

The escape test is a smoke test, not a detector: a cc-mirror variant below the temp home whose `configDir` points at session data outside every approved root yields nothing on any endpoint, and the same pointer aimed inside the home yields the data. With a separate XDG data root the approved roots include X (`admits_scan_root` reads it back from the fingerprinted environment paths). Lanes that do not pass through the engine's `admits_scan_root` (the OpenCode, Kilo, Hermes, Goose, Zed, Kiro CLI, ZCode, Copilot desktop and synthetic databases, the Grok unified log, the Copilot exporter path, the Copilot `session-state` event files) rely on the per-pin review only; the list marks them (from reading the engine at the pin, not from a test).

`tests/fixtures/v1/source/environment-keys.json` lists every environment key the engine names at the pin (with `file:line`), plus `XDG_STATE_HOME` and `TMPDIR`; a test checks it covers every client env root of the live table. The environment test sets every key to a decoy tree holding session data and moves the working directory into it, in a child process, and requires the four bodies to be byte-identical to those produced before.

## Engine facts on Windows (`W3b`, read in the engine at `2378f31a`, not measured unless a test is named)

Environment and known folders. A remote scan goes `aggregate_remote_usage_from_source_v1` (`src/lib.rs`:519) → `scan_messages_streaming_with_context` (`src/lib.rs`:5190-5211, forwarding `StreamingScanPolicy::full()` through `scan_messages_streaming_with_context_and_policy`, `src/lib.rs`:5213-5239) → `scan_messages_streaming_inner(Some(context), …)` (`src/lib.rs`:5459) → `scan_messages_streaming_from_scan_result` (`src/lib.rs`:5498), which uses `scan_all_clients_with_source_context` (`src/scanner.rs`:1696, body `scan_all_clients_resolved_inner` :1724-2176), `headless_roots_with_source_context` (:1671) and `SourceMessageCache::open_from_root(context.source_cache_dir())` (`src/message_cache.rs`:2332). Every root there comes from the context: `resolve_client_root` (`src/source_context.rs`:851-908) and `source_env_path`, which `from_remote_explicit` (from :472) fills from the four injected roots only (on Windows `APPDATA` = the config root and `LOCALAPPDATA` = the data root, :563-573). The `std::env::var`, `dirs::` and `temp_dir` reads of the engine sit in paths the remote scan does not take: the env-strategy scanner (`src/scanner.rs`:2220 onward, including `hermes_home_candidates` :888 and the Zed `dirs::data_local_dir` at :2588), `clients.rs`:27-138 (`resolve_with_env_strategy`, called only from that scanner and from `message_cache.rs`:6698 (a test) with env roots off), `paths.rs` (`get_config_dir` and the cache dirs, reached from `SourceMessageCache::open`/`load` and the OpenCode migration cache, which only tests call), `SourceResolutionInputs::capture` (`src/source_context.rs`:326-338, the local capture). No registry read exists in the engine's `src/`. The pricing snapshot reads only its given root. Test: `engine::a_decoy_below_the_real_appdata_known_folders_is_never_scanned` (Windows) plants a decoy below the real LocalAppData and RoamingAppData known folders and finds it in none of the four bodies, with a control that the same files below the scanned roots are reported; `engine::environment_and_cwd_do_not_change_the_output` also sets `TMP`, `TEMP`, `USERPROFILE`, `APPDATA`, `LOCALAPPDATA`, `HOMEDRIVE` and `HOMEPATH` on Windows. SQLite itself (bundled) asks Windows for its temp directory (`GetTempPathW`, which reads `TMP`/`TEMP`) when a query needs a temporary file; such files are deleted on close; `engine_caches_stay_below_the_secure_root` checks that nothing is left in `TMP`/`TEMP` on Windows.

Junctions and reparse points. Directory lanes walk with `walkdir` 2.5.0 defaults (`walk_directory`, `src/scanner.rs`:557): `follow_links(false)`, `follow_root_links(true)`. On Windows `std` reports a junction or symbolic link (a name-surrogate reparse point) as a symlink, so a junction inside a scan root is not entered; a file symlink is read (`is_listed_file` follows it); the scan root itself is followed when it is a junction. A walk error (a denied or looping entry) is skipped and the walk goes on; a root that does not exist or cannot be stat'ed yields nothing. A denied or busy one is counted in the engine's `ScanHealth`, which the remote report drops. A denied or looping junction therefore does not fail the scan. Paths that are opened directly (database files, cc-mirror `configDir` pointers, which `admits_scan_root` checks lexically, `src/source_context.rs`:775-804) follow junctions and links. Other reparse points (cloud-file placeholders, deduplicated files) are read as ordinary files, which can make the cloud provider fetch the file; not measured.

SQLite. Every client database is opened `SQLITE_OPEN_READ_ONLY | SQLITE_OPEN_NO_MUTEX` (`src/sessions/utils.rs`:170-177 for OpenCode, Kilo, Crush, Synthetic, ZCode, MiCode and the Antigravity CLI; the same flags inline in `zed.rs`:38, `hermes.rs`:37, `goose.rs`:74, `kiro.rs`:1353, `copilot_desktop.rs`:36), without `immutable`. The engine sets no busy timeout of its own; `rusqlite` 0.32.1 sets 5 s on every connection it opens. A read-only connection never creates a `-journal`; for a cleanly closed WAL database whose `-shm` is absent, opening with `SQLITE_OPEN_READ_ONLY` in a writable parent directory creates `-shm` and a 0-byte `-wal` (only failing with `SQLITE_READONLY_DIRECTORY`, and yielding no messages, when the parent directory is read-only). For Antigravity CLI and extension databases, `ParsedDbMemo` (`src/sessions/antigravity_cli.rs`:74-283, at most 65,536 entries) avoids re-opening unchanged databases and re-creating `-shm` on warm scans. Locks are SQLite's shared read locks (`LockFileEx` byte ranges on Windows), held only while a statement reads; each connection is dropped when its parser returns. A database still locked by its writer after that wait is `SQLITE_BUSY`: the Zed, Synthetic, Copilot desktop, MiCode and ZCode databases are then answered from their cached entry when there is one, and the others yield no messages for that scan. Not measured on Windows.

## Non-claims

- Symlink TOCTOU (SEC-SPLIT-03): a process running as the same UID that replaces an approved source root, or a directory above one, with a symlink after approval is outside this design; the engine resolves paths as it finds them. On Windows the same holds for a junction or any other reparse point (`W3b`): a same-user process can plant one inside or above a scan root. Approved roots, or directories above them, writable by another UID are outside the guarantee as well.
- Environment variables that name a tool's data directory (`CODEX_HOME`, `XDG_DATA_HOME`, `TOKSCALE_CONFIG_DIR`, `APPDATA` and the rest) are not followed by a remote scan on any platform: a tool moved there is not scanned.
- The engine has no cancellation hook: a scan runs to completion, and a body ready after the deadline is dropped, not interrupted.
- The engine's memory use during a scan is not charged to the agent's `MemoryLedger`.
- The paths `private_subdir` returns are resolved again by the engine when it opens them.
- The source cache and pricing directories are not removed on revoke or uninstall in this slice.

## Added packages at the pin

Licenses as `cargo metadata` reports them. "Lock only" packages are recorded in `Cargo.lock` but are not built for any target with the enabled features (optional dependencies of the engine's dependencies).

| Package | Version | License |
|---|---|---|
| `ahash` | 0.8.12 | MIT OR Apache-2.0 |
| `allocator-api2` | 0.2.21 | MIT OR Apache-2.0 |
| `android_system_properties` | 0.1.6 | MIT OR Apache-2.0 |
| `atomic-waker` | 1.1.2 | Apache-2.0 OR MIT |
| `autocfg` | 1.5.1 | Apache-2.0 OR MIT |
| `aws-lc-rs` | 1.19.0 | ISC AND (Apache-2.0 OR ISC) |
| `aws-lc-sys` | 0.47.0 | ISC AND (Apache-2.0 OR ISC) AND Apache-2.0 AND MIT AND BSD-3-Clause AND (Apache-2.0 OR ISC OR MIT) AND (Apache-2.0 OR ISC OR MIT-0) |
| `base64` | 0.23.1 | MIT OR Apache-2.0 |
| `bincode` | 1.3.3 | MIT |
| `bitflags` | 1.3.2 | MIT/Apache-2.0 (lock only: not built for any target) |
| `bitflags` | 2.13.2 | MIT OR Apache-2.0 |
| `bumpalo` | 3.20.3 | MIT OR Apache-2.0 |
| `bytes` | 1.12.1 | MIT |
| `cc` | 1.11.1 | MIT OR Apache-2.0 |
| `cfg_aliases` | 0.2.2 | MIT (lock only: not built for any target) |
| `chacha20` | 0.10.2 | MIT OR Apache-2.0 (lock only: not built for any target) |
| `chrono` | 0.4.45 | MIT OR Apache-2.0 |
| `cmake` | 0.1.58 | MIT OR Apache-2.0 |
| `combine` | 4.6.9 | MIT |
| `core-foundation` | 0.10.1 | MIT OR Apache-2.0 |
| `core-foundation-sys` | 0.8.7 | MIT OR Apache-2.0 |
| `cpufeatures` | 0.3.1 | MIT OR Apache-2.0 (lock only: not built for any target) |
| `crossbeam-deque` | 0.8.8 | MIT OR Apache-2.0 |
| `crossbeam-epoch` | 0.9.21 | MIT OR Apache-2.0 |
| `crossbeam-utils` | 0.8.23 | MIT OR Apache-2.0 |
| `defmt` | 1.2.0 | MIT OR Apache-2.0 (lock only: not built for any target) |
| `defmt-macros` | 1.2.0 | MIT OR Apache-2.0 (lock only: not built for any target) |
| `defmt-parser` | 1.1.0 | MIT OR Apache-2.0 (lock only: not built for any target) |
| `dirs` | 5.0.1 | MIT OR Apache-2.0 |
| `dirs-sys` | 0.4.1 | MIT OR Apache-2.0 |
| `displaydoc` | 0.2.7 | MIT OR Apache-2.0 |
| `dunce` | 1.0.5 | CC0-1.0 OR MIT-0 OR Apache-2.0 |
| `either` | 1.19.0 | MIT OR Apache-2.0 |
| `fallible-iterator` | 0.3.0 | MIT/Apache-2.0 |
| `fallible-streaming-iterator` | 0.1.9 | MIT/Apache-2.0 |
| `find-msvc-tools` | 0.1.15 | MIT OR Apache-2.0 |
| `float-cmp` | 0.10.0 | MIT |
| `form_urlencoded` | 1.2.2 | MIT OR Apache-2.0 |
| `fs2` | 0.4.3 | MIT/Apache-2.0 |
| `fs_extra` | 1.3.0 | MIT |
| `futures-channel` | 0.3.34 | MIT OR Apache-2.0 |
| `futures-core` | 0.3.34 | MIT OR Apache-2.0 |
| `futures-task` | 0.3.34 | MIT OR Apache-2.0 |
| `futures-util` | 0.3.34 | MIT OR Apache-2.0 |
| `getrandom` | 0.2.17 | MIT OR Apache-2.0 |
| `getrandom` | 0.4.3 | MIT OR Apache-2.0 |
| `halfbrown` | 0.2.5 | Apache-2.0/MIT |
| `hashbrown` | 0.14.5 | MIT OR Apache-2.0 |
| `hashlink` | 0.9.1 | MIT OR Apache-2.0 |
| `http` | 1.5.0 | MIT OR Apache-2.0 |
| `http-body` | 1.1.0 | MIT |
| `http-body-util` | 0.1.5 | MIT |
| `httparse` | 1.10.1 | MIT OR Apache-2.0 |
| `hyper` | 1.12.0 | MIT |
| `hyper-rustls` | 0.27.10 | Apache-2.0 OR ISC OR MIT |
| `hyper-util` | 0.1.21 | MIT |
| `iana-time-zone` | 0.1.65 | MIT OR Apache-2.0 |
| `iana-time-zone-haiku` | 0.1.2 | MIT OR Apache-2.0 |
| `icu_collections` | 2.1.1 | Unicode-3.0 |
| `icu_locale_core` | 2.1.1 | Unicode-3.0 |
| `icu_normalizer` | 2.1.1 | Unicode-3.0 |
| `icu_normalizer_data` | 2.1.1 | Unicode-3.0 |
| `icu_properties` | 2.1.2 | Unicode-3.0 |
| `icu_properties_data` | 2.1.2 | Unicode-3.0 |
| `icu_provider` | 2.1.1 | Unicode-3.0 |
| `idna` | 1.1.0 | MIT OR Apache-2.0 |
| `idna_adapter` | 1.2.1 | Apache-2.0 OR MIT |
| `ipnet` | 2.12.2 | MIT OR Apache-2.0 |
| `jiff` | 0.2.32 | Unlicense OR MIT |
| `jiff-static` | 0.2.32 | Unlicense OR MIT |
| `jiff-tzdb` | 0.1.8 | Unlicense OR MIT |
| `jni` | 0.22.4 | MIT OR Apache-2.0 |
| `jni-macros` | 0.22.4 | MIT OR Apache-2.0 |
| `jni-sys` | 0.4.1 | MIT OR Apache-2.0 |
| `jni-sys-macros` | 0.4.1 | MIT OR Apache-2.0 |
| `jobserver` | 0.1.35 | MIT OR Apache-2.0 |
| `js-sys` | 0.3.107 | MIT OR Apache-2.0 |
| `libredox` | 0.1.25 | MIT |
| `libsqlite3-sys` | 0.30.1 | MIT |
| `litemap` | 0.8.3 | Unicode-3.0 |
| `log` | 0.4.35 | MIT OR Apache-2.0 |
| `lru-slab` | 0.1.3 | MIT OR Apache-2.0 OR Zlib (lock only: not built for any target) |
| `mio` | 1.2.4 | MIT |
| `num-traits` | 0.2.19 | MIT OR Apache-2.0 |
| `once_cell` | 1.21.4 | MIT OR Apache-2.0 |
| `openssl-probe` | 0.2.2 | MIT OR Apache-2.0 |
| `option-ext` | 0.2.0 | MPL-2.0 |
| `percent-encoding` | 2.3.2 | MIT OR Apache-2.0 |
| `pin-project-lite` | 0.2.17 | Apache-2.0 OR MIT |
| `pkg-config` | 0.3.34 | MIT OR Apache-2.0 |
| `portable-atomic` | 1.15.0 | Apache-2.0 OR MIT |
| `portable-atomic-util` | 0.2.8 | Apache-2.0 OR MIT |
| `potential_utf` | 0.1.6 | Unicode-3.0 |
| `quinn` | 0.11.12 | MIT OR Apache-2.0 (lock only: not built for any target) |
| `quinn-proto` | 0.11.19 | MIT OR Apache-2.0 (lock only: not built for any target) |
| `quinn-udp` | 0.5.16 | MIT OR Apache-2.0 (lock only: not built for any target) |
| `r-efi` | 6.0.0 | MIT OR Apache-2.0 OR LGPL-2.1-or-later |
| `rand` | 0.10.3 | MIT OR Apache-2.0 (lock only: not built for any target) |
| `rand_core` | 0.10.1 | MIT OR Apache-2.0 (lock only: not built for any target) |
| `rand_pcg` | 0.10.2 | MIT OR Apache-2.0 (lock only: not built for any target) |
| `rayon` | 1.12.0 | MIT OR Apache-2.0 |
| `rayon-core` | 1.13.0 | MIT OR Apache-2.0 |
| `redox_users` | 0.4.6 | MIT |
| `ref-cast` | 1.0.27 | MIT OR Apache-2.0 |
| `ref-cast-impl` | 1.0.27 | MIT OR Apache-2.0 |
| `reqwest` | 0.13.5 | MIT OR Apache-2.0 |
| `ring` | 0.17.14 | Apache-2.0 AND ISC (lock only: not built for any target) |
| `rusqlite` | 0.32.1 | MIT |
| `rustc-hash` | 2.1.3 | Apache-2.0 OR MIT (lock only: not built for any target) |
| `rustls` | 0.23.46 | Apache-2.0 OR ISC OR MIT |
| `rustls-native-certs` | 0.8.5 | Apache-2.0 OR ISC OR MIT |
| `rustls-pki-types` | 1.16.0 | MIT OR Apache-2.0 |
| `rustls-platform-verifier` | 0.7.1 | MIT OR Apache-2.0 |
| `rustls-platform-verifier-android` | 0.2.0 | MIT OR Apache-2.0 |
| `rustls-webpki` | 0.103.16 | ISC |
| `rustversion` | 1.0.23 | MIT OR Apache-2.0 |
| `ryu` | 1.0.23 | Apache-2.0 OR BSL-1.0 |
| `same-file` | 1.0.6 | Unlicense/MIT |
| `schannel` | 0.1.30 | MIT |
| `security-framework` | 3.7.0 | MIT OR Apache-2.0 |
| `security-framework-sys` | 2.17.0 | MIT OR Apache-2.0 |
| `sha2-asm` | 0.6.4 | MIT |
| `shlex` | 2.0.1 | MIT OR Apache-2.0 |
| `simd-json` | 0.14.3 | Apache-2.0 OR MIT |
| `simd_cesu8` | 1.2.0 | Apache-2.0 OR MIT |
| `simdutf8` | 0.1.5 | MIT OR Apache-2.0 |
| `slab` | 0.4.12 | MIT |
| `smallvec` | 1.16.5 | MIT OR Apache-2.0 |
| `socket2` | 0.6.5 | MIT OR Apache-2.0 |
| `stable_deref_trait` | 1.2.1 | MIT OR Apache-2.0 |
| `sync_wrapper` | 1.0.2 | Apache-2.0 |
| `synstructure` | 0.14.0 | MIT |
| `thiserror` | 1.0.69 | MIT OR Apache-2.0 |
| `thiserror` | 2.0.21 | MIT OR Apache-2.0 |
| `thiserror-impl` | 1.0.69 | MIT OR Apache-2.0 |
| `thiserror-impl` | 2.0.21 | MIT OR Apache-2.0 |
| `tinystr` | 0.8.5 | Unicode-3.0 |
| `tokio` | 1.54.1 | MIT |
| `tokio-macros` | 2.7.2 | MIT |
| `tokio-rustls` | 0.26.6 | MIT OR Apache-2.0 |
| `tokscale-core` | 3.0.0 | MIT |
| `tower` | 0.5.3 | MIT |
| `tower-http` | 0.6.11 | MIT |
| `tower-layer` | 0.3.3 | MIT |
| `tower-service` | 0.3.3 | MIT |
| `tracing` | 0.1.44 | MIT |
| `tracing-attributes` | 0.1.31 | MIT |
| `tracing-core` | 0.1.36 | MIT |
| `try-lock` | 0.2.5 | MIT |
| `untrusted` | 0.9.0 | ISC |
| `url` | 2.5.8 | MIT OR Apache-2.0 |
| `utf8_iter` | 1.1.0 | Apache-2.0 OR MIT |
| `utf_types` | 1.0.0 | Apache-2.0 OR MIT |
| `value-trait` | 0.10.1 | Apache-2.0/MIT |
| `vcpkg` | 0.2.15 | MIT/Apache-2.0 |
| `walkdir` | 2.5.0 | Unlicense/MIT |
| `want` | 0.3.2 | MIT |
| `wasi` | 0.11.1+wasi-snapshot-preview1 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| `wasm-bindgen` | 0.2.130 | MIT OR Apache-2.0 |
| `wasm-bindgen-futures` | 0.4.80 | MIT OR Apache-2.0 |
| `wasm-bindgen-macro` | 0.2.130 | MIT OR Apache-2.0 |
| `wasm-bindgen-macro-support` | 0.2.130 | MIT OR Apache-2.0 |
| `wasm-bindgen-shared` | 0.2.130 | MIT OR Apache-2.0 |
| `web-sys` | 0.3.107 | MIT OR Apache-2.0 |
| `web-time` | 1.1.0 | MIT OR Apache-2.0 (lock only: not built for any target) |
| `webpki-root-certs` | 1.0.12 | CDLA-Permissive-2.0 |
| `winapi` | 0.3.9 | MIT/Apache-2.0 |
| `winapi-i686-pc-windows-gnu` | 0.4.0 | MIT/Apache-2.0 |
| `winapi-util` | 0.1.11 | Unlicense OR MIT |
| `winapi-x86_64-pc-windows-gnu` | 0.4.0 | MIT/Apache-2.0 |
| `windows-core` | 0.62.2 | MIT OR Apache-2.0 |
| `windows-implement` | 0.60.2 | MIT OR Apache-2.0 |
| `windows-interface` | 0.59.3 | MIT OR Apache-2.0 |
| `windows-link` | 0.2.1 | MIT OR Apache-2.0 |
| `windows-result` | 0.4.1 | MIT OR Apache-2.0 |
| `windows-strings` | 0.5.1 | MIT OR Apache-2.0 |
| `windows-sys` | 0.48.0 | MIT OR Apache-2.0 |
| `windows-sys` | 0.52.0 | MIT OR Apache-2.0 (lock only: not built for any target) |
| `windows-sys` | 0.61.2 | MIT OR Apache-2.0 |
| `windows-targets` | 0.48.5 | MIT OR Apache-2.0 |
| `windows-targets` | 0.52.6 | MIT OR Apache-2.0 (lock only: not built for any target) |
| `windows_aarch64_gnullvm` | 0.48.5 | MIT OR Apache-2.0 |
| `windows_aarch64_gnullvm` | 0.52.6 | MIT OR Apache-2.0 (lock only: not built for any target) |
| `windows_aarch64_msvc` | 0.48.5 | MIT OR Apache-2.0 |
| `windows_aarch64_msvc` | 0.52.6 | MIT OR Apache-2.0 (lock only: not built for any target) |
| `windows_i686_gnu` | 0.48.5 | MIT OR Apache-2.0 |
| `windows_i686_gnu` | 0.52.6 | MIT OR Apache-2.0 (lock only: not built for any target) |
| `windows_i686_gnullvm` | 0.52.6 | MIT OR Apache-2.0 (lock only: not built for any target) |
| `windows_i686_msvc` | 0.48.5 | MIT OR Apache-2.0 |
| `windows_i686_msvc` | 0.52.6 | MIT OR Apache-2.0 (lock only: not built for any target) |
| `windows_x86_64_gnu` | 0.48.5 | MIT OR Apache-2.0 |
| `windows_x86_64_gnu` | 0.52.6 | MIT OR Apache-2.0 (lock only: not built for any target) |
| `windows_x86_64_gnullvm` | 0.48.5 | MIT OR Apache-2.0 |
| `windows_x86_64_gnullvm` | 0.52.6 | MIT OR Apache-2.0 (lock only: not built for any target) |
| `windows_x86_64_msvc` | 0.48.5 | MIT OR Apache-2.0 |
| `windows_x86_64_msvc` | 0.52.6 | MIT OR Apache-2.0 (lock only: not built for any target) |
| `writeable` | 0.6.4 | Unicode-3.0 |
| `yoke` | 0.8.4 | Unicode-3.0 |
| `yoke-derive` | 0.8.4 | Unicode-3.0 |
| `zerocopy` | 0.8.63 | BSD-2-Clause OR Apache-2.0 OR MIT |
| `zerocopy-derive` | 0.8.63 | BSD-2-Clause OR Apache-2.0 OR MIT |
| `zerofrom` | 0.1.8 | Unicode-3.0 |
| `zerofrom-derive` | 0.1.8 | Unicode-3.0 |
| `zerotrie` | 0.2.5 | Unicode-3.0 |
| `zerovec` | 0.11.9 | Unicode-3.0 |
| `zerovec-derive` | 0.11.7 | Unicode-3.0 |
| `zstd` | 0.13.4 | BSD-3-Clause |
| `zstd-safe` | 7.4.0 | BSD-3-Clause |
| `zstd-sys` | 2.1.2+zstd.1.5.7 | BSD-3-Clause |
