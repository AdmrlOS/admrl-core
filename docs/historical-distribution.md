# Historical original admission and distribution — activation OFF

The importer requires independent release evidence, boot/application authority,
expected full release identity and --compatible. It enforces the actual agent's
single binary v4 RSA/SHA256 packet grammar and structural FDT predicate before
invoking a signer. Never repair historical bytes or dearmor them in place.

Dispatch/v1 signed bytes remain unchanged. HistoricalOriginal is additive wire
transport (UpdateOperation CBOR 14) with a complete admission signature under
running-channel application trust. New purpose admiral-historical-admission/v1
binds exact catalog (dispatch statement plus signature), compatible, archive path,
archive hash/size/signature, selector path and retained original evidence hash/
size/signature. URLs and key IDs are not authority. No key material in envelopes.

Offline `cmd/historical-admit` requires independently configured policy file with
operator, application keys, exact catalog/board/revision/target/version/release/
DTB path/compatible. Default is validate-only with no Mongo/network writes.
Execution requires explicit staging environment/bucket and a persisted UUID
--reservation-token reused on retries. It reserves all seven physical companions
before any PUT, checks bounded exact readback, then immutable insert/consume in
one guarded replica-set transaction. Whole-set reservation generation only; do
not edit a frozen record during retry. Same-ID differing record refuses.

A read-only in-process historical resolver uses configured RELEASE_SIGNING_KEYS
and exact signed tuple identity. It is wired into actual comms update-check and
push builders, not an HTTP JSON upload/signing oracle. Existing device/tenant
comms authorization applies before egress; no request selects application keys.
All seven companion coordinates enter durable delivery protection before send,
insertion claim guards and conservative collector reachability. Original DTB
remains required local bytes, not an object that the service reconstructs.

Agent first validates new target pair under independently admitted installed
loader/key; then validates complete historical admission using running-channel
application keys. It reads original local DTB/archive into private staging,
fetches only bounded missing sidecars, rechecks binary boot signatures/selector,
full FDT/compatible and exact original archive digest. It never downloads a
replacement original DTB/kernel. Root/boot layouts are explicit; ambiguity and
incomplete/mismatching forms refuse. Only then publish missing companions and
catalog, fd/no-follow/fsync/rename/readback; no inactive invalidation beforehand.
Offline verification repeats admission, exact bytes, archive and installed-anchor
checks. Dispatch-only originals pass inherited install, repair, rollback target
preflight/arm and health EFI-sync checks. Raw original bytes never become aliases
for a new release; first-trial alias uses separately authenticated installed menu.

Qualification uses ephemeral TEST-only authorities and explicitly labelled
installed-loader/mount/kernel/verity/EFI writer seams. Real generated distinct
R1/R2 DTBs/archives and real gpgv traverse importer -> offline admission -> Mongo
resolver -> real comms builders -> agent fetch -> public installer/offline/both
slot checks. It is not real firmware boot or physical power-cut proof.

Activation gates: actual independently reviewed exact installed EFI loader hash,
embedded boot-key hash and SignedDTB+SlotDispatch admission; independently
configured channel application admission authority and real fielded authenticated
historical inventory; released agent floors/all fallbacks; full selected kernel/
initramfs/verity SecureBoot chain; loader replacement/torn-entry and physical
R1/R2 trial/health/sync/rollback/power-cut qualification. No target/floor/key/CI or
destructive GC enablement is included. The baseline blacklist host-FS flake is
untouched and not solved; rereview matched tmpfs evidence remains separate.
