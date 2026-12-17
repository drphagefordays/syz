# Audit findings tracker (backend + crypto pillars)

Transcribed from Gemini's `codebase_evaluation_plan.pdf` (audit of `0803e6b`), so later
sessions do not need the PDF. UI findings (U1–U10, Part 1) belong to the UI work and are
not tracked here except where a backend change pairs with them.

Status: ✓ fixed · ◐ partly fixed (see note) · ○ open · ✗ not fixed by design (see note)

## Backend — Critical
| ID | Finding | Status | Fix / test |
|----|---------|--------|------------|
| C1 | `record_activity` hardcodes visibility='space'; restricted UUIDs + actor ids leak via GET /activity | | |
| C2 | `circle_memberships` lacks composite FKs; `approve_membership` inserts unvalidated `target_circle_ids`; `syz_is_in_circle` ignores space | | |
| C3 | PG16 SELECT policy makes `DELETE FROM key_envelopes` delete 0 rows; select policy ignores circle membership | | |
| C4 | Revoked steward breaks `INNER JOIN signer_sm` in `list_my_envelopes`; revoked members' objections hidden | | |
| C5 | `soft_delete_objection` has no author check / audit / trash | | |
| C6 | `clone_batch` skips resource RLS & batch-reference checks; cycle-check bypass; 409/500 reachability oracle | | |
| C7 | `create_objection` doesn't verify target; auto-route ignores is_restricted; no payload_scope | | |
| C8 | `purge_item` deletes live rows, no steward-or-creator check | | |
| C9 | `init-roles.sql` hardcodes password; compose doesn't pass `SYZ_APP_DB_PASSWORD` to postgres | | |

## Backend — High
| ID | Finding | Status | Fix / test |
|----|---------|--------|------------|
| H1 | `reencrypt_space_and_prune` NOT EXISTS omits tables, soft-deleted rows, scope filter; no graph lock | | |
| H2 | `rotate_epoch` recipients unvalidated (omit/foreign/revoked/duplicate → 500; non-member steward rotates circle) | | |
| H3 | Sharing a restricted goal's resource keeps/returns `scope_goal_id`/`produced_by_goal_id` | | |
| H4 | Any member overwrites objection payload; no state machine; client-controlled `review_due_at` | | |
| H5 | Quorum races (no lock), stale votes count, only RemoveSteward cleans up, DemoteSteward new_role unbound, target unvalidated, steward promote/invite bypass | | |
| H6 | `restore_item` skips produced_by / incoming / restricted edges; methods/resources no parent checks | | |
| H7 | Shred/purge 500 (CHECK on local resources), include_deleted missing for circle goals, orphaned objections | | |
| H8 | No rate limiting; no cleanup of expired challenges/sessions | | |
| H9 | Challenge DELETE inside tx → replay after failed verify; passkeys select lacks FOR UPDATE | | |
| H10 | `Option<Option<T>>` can't clear nullable fields; capacity_min/max in separate statements | | |
| H11 | SECURITY DEFINER graph helpers don't assert `p_space_id = syz_current_space_id()`; O(V²) HashSet per node | | |
| H12 | App holds superuser `SYZ_MIGRATION_DATABASE_URL`; no `rolsuper/rolbypassrls` startup assert | | |
| H13 | `initial_member_ids`, `membership_id`, `parent_circle_id`, envelope scope/suite/epoch not validated | | |
| H14 | Draft→Archived→Active bypasses publish-strict; dropping last method leaves Active goal Ready; Completed while ObjectionHeld/BlockedUpstream | | |

## Backend — Medium / Low
| ID | Finding | Status | Fix / test |
|----|---------|--------|------------|
| M1 | `memberships_update_self_or_steward` lets a member edit own `role`/`status` at DB layer; helpers lack REVOKE FROM PUBLIC | | |
| M2 | No Origin / Sec-Fetch-Site CSRF check; no `__Host-` cookie; `SYZ_COOKIE_SECURE` defaults false | | |
| M3 | GET /objections mutates DB (marks overdue) | | |
| M4 | `update_backups` lacks step-up auth and size bounds; `decode_b64` unbounded | | |
| M5 | Missing `Cache-Control: no-store` on /api, HSTS, CORP, X-Robots-Tag; unused camera=(self); SPA fallback serves 200 for missing /api/* and /assets/* | | |
| — | webauthn `user_verification`: set Required explicitly (defense in depth) | | |
| M6 | Unbounded batch arrays / SELECTs, N+1 loops, no Timeout/ConcurrencyLimit layers | | |
| M7 | Unmapped SQLSTATEs → 500 (FK existence oracle) | | |
| M8 | TOCTOU between epoch check and `lock_space_graph` | | |
| M9 | 32-bit `hashtext` advisory lock key | | |
| M10 | Docker/CI supply chain: lockfile fallbacks, unpinned images/actions, no `permissions`, no audit jobs, compose hardening | | |
| M11 | `downstream_impact` counts hidden descendants; stub_salt never rotates; stub `is_done` ignores resource availability | | |
| M12 | Only SIGINT handled (no SIGTERM graceful shutdown) | | |
| M13 | `list_trash` omits payload_scope / payload_scope_id | | |
| M14 | `change_goal_visibility` doesn't verify all children re-encrypted or `expected_version` | | |
| M15 | `upsert_contribution` skips transitions, allows dropped/superseded methods, doesn't lock capacity, can't clear note_ct | | |
| M16 | Test gaps: no HTTP-level tests for keys/memberships/approvals/circles/trash/clone/objections/auth/activity | | |
| L1 | `logout` 401 on expired cookie instead of clearing | | |
| L2 | `register_finish` leaks raw webauthn-rs error | | |
| L3 | `auth::me` opens a tx for one SELECT | | |
| L4 | `promote_to_goal` forces Restricted for Circle-visible goals | | |
| L5 | `share_resource` returns 409 instead of 404 when missing | | |
| L6 | `get_upstream_skeleton` CTE differs from `syz_has_unreadable_upstream` | | |
| L7 | Several DELETE handlers return 204 on 0 rows | | |
| L8 | `syz_claim_invite` misleading for revoked members; `perform_revoke` leaves restricted circle_memberships | | |
| L9 | `shred_method`/`shred_resource` allow any member; unused Cargo deps (hex, tower, axum/macros, tower-http/limit) | | |

## Crypto
| ID | Finding | Status | Fix / test |
|----|---------|--------|------------|
| C-1 | Envelope signer verified against server-supplied key; no TOFU pin / self-key / role check | | |
| H-1 | Recipient `identity_enc_pub` unpinned on wrap | | |
| H-2 | No envelope binding / monotonic epoch checks; one bad envelope aborts keyring load | | |
| H-3 | Payload AAD omits scopeType/scopeId/version/parent/visibility; approvals use membership/space as entityId | | |
| H-4 | `?? spaceKeyring` fallback in graph decrypt | | |
| H-5 | Empty/short HKDF IKM accepted | | |
| H-6 | Identity backups not bound to user_id; restored pubkeys not checked | | |
| H-7 | PBKDF2 310k, no versioned header, no NFC, silent <12-char drop, passphrase recommended over PRF | | |
| H-8 | No rotation prompt after revoke; no circle rotation UI; stale member list on rotate | | |
| H-9 | `lockVault()` leaves pendingRecoveryKey, query cache, URL | | |
| M-1/M-2 | Envelope HKDF omits ephPub/recipientPub; `|`-joined framing; `deriveBackupKek` fallthrough | | |
| M-3 | PRF enabled without results.first → dead end (updateBackups never called) | | |
| M-4 | Incomplete zeroization; PKCS#8 strings in JS | | |
| M-5/M-6 | No forward secrecy (manual rotation only); recovery bundle lacks cipherSuite/schema validation + restore UI | | |
| M-7 | `${spaceId}:snapshot` shared across users; poisoned `dbPromise` | | |
| M-8 | `syz-last-visit-*` survives sign-out; idle timer vs OS sleep; no cross-tab lock; invite token in URL path | | |
| M-9 | Safety codes ~79.7-bit, single SHA-256, SPKI not validated | | |
| M-10 | `secret-guard.ts` O(N²) ReDoS; misses recovery key / modern token formats | | |
| L-1 | uint32 % 10000 modulo bias (negligible) | | |
| L-2 | `padPayload` no MAX cap; random trailing pad bytes | | |
| L-3 | `ScopeKeyring.setKey` no epoch/algorithm validation, silent overwrite | | |
| L-4 | `signOut` awaits logout before `clearVolatileKeys`; P1363 + tagLength docs; compareBytes not constant-time | | |
| I-1 | Multi-writer AES-GCM 2^32 random-nonce bound | | |
| I-2 | Web-delivered E2EE trust model; PWA autoUpdate | | |
| I-3 | Crypto test gaps (IndexedDbKeyCache, padPayload, delimiter injection, tampered envelopes, empty IKM, recovery bundle, secret-guard) | | |
