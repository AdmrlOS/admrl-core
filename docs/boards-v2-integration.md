# V2 integration software candidate — NOT activation

Adopts existing admiral-board-dispatch/v1 from Shipwright 4af21caf and BSP
DISPATCH-CONTRACT at 38936716. No new selector grammar or boot freshness claim.
Core BoardDispatchTuple/Blob/Dispatch are shared exact types. OTA operation
board_dispatch is CBOR 13; original catalog telemetry CBOR 8 and active-slot 9;
BoardArtifact.dispatch is CBOR/BSON/JSON additive field 12. Existing v1/v2
statement bytes are unchanged; consumers authenticate dispatch separately.

Signer: existing release/application keys, same run/target/channel policy as
BoardStatementV2, PLUS complete boot-key-authenticated current producer receipt.
No historical device-byte signing oracle, downloaded trust key, version floor
or admission row. V2 source gates remain OFF. Original historical unsigned slots
without admitted original signatures and authenticated kernel hash evidence are
unsupported; a separately reviewed historical importer is not delivered.

Actual producer cpio hash:
c2248c39e83c148e815c08ea21d9513e59fad5f93d2c79236fc4e64c03aa08cd.
The opaque BUILD_ID is checked in actual cpio and the exact archive hash is
verified through the original signed producer receipt or detached archive
signature under the independently admitted installed loader key.

Transport: publish/store/presign complete pair+selector signatures; immutable
original statement+signature resolves exact physical selector coordinates,
never mutable index or inferred generation. Actual ClaimBuild/update-check
exercise uses an EXPLICIT TEST-ONLY source-gate Go overlay, never committed.
Shipwright actual FAT A/B output feeds agent offline/repair/rollback/partial
and retained preflight. Loader admission, mounts/kernel/verity/arm are labelled
seams; this is not persistent firmware/hardware lifecycle qualification.

Retention implementations are uncommitted owner WIP. Exact combined snapshot
patches and Mongo tests are separate artifacts, not silently absorbed into this
feature's production sources. Both-slot selector/DTB signature inventories must
merge with owner admission/insertion/delivery/collector guards before activation.
No destructive GC permission is implied. Preserve BOTH checkUpload and OFF gates.

Remaining gates: immutable retention integration commit; published staging
kernel inventory/object readback; actual media/loader/embedded-key admission,
loader replacement/torn-entry recovery; released per-channel agent floor and
ALL supervisor fallbacks; independent production rebuild/equivalence/full boot
trust and SecureBoot; symmetric Nano/J4012 two-distinct-release OTA, retained
original rollback, NVIDIA fixups/NIC loss and physical power cuts.
