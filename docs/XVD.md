# XVD and XVC native reader

`Xvd::open(path, XvdKeys::default())` reads container metadata without changing
the input. `header()`, `layout()`, `xvc_info()`, and `regions()` expose the
parsed fields. `virtual_disk()` returns an `Arc<dyn ReadAt>` suitable for the
native filesystem bridge. `region_source(id)` returns decoded XVC region bytes;
regions are container sections, not necessarily individual files.

No adapter method starts threads or extracts a disk image. Payload reads use
positional I/O and decrypt only requested 4096-byte pages. Fixed disks map to
the backing data directly. Dynamic disks read a bounded BAT (at most 16 MiB),
handle the initial static prefix, translate reordered allocation blocks, and
return zeroes for unallocated blocks. Partial reads at EOF follow normal Rust
`Read` behavior. Container-controlled arithmetic and physical ranges are
checked before access.

## Caller keys

`XvdKeys` accepts these optional, caller-supplied values:

- `cik: Option<[u8; 32]>`: plaintext non-XVC content instance key.
- `odks: HashMap<u32, [u8; 32]>`: AES-256 ODKs indexed by header slot. An ODK
  decrypts the header's wrapped CIK using ECB without padding.
- `xvc_ciks: HashMap<[u8; 16], [u8; 32]>`: plaintext XVC CIKs indexed by the
  exact on-disk GUID bytes, including Windows GUID byte ordering.

The first CIK half is the AES-128 tweak key; the second is the data key.
The page tweak is the little-endian data-unit number, little-endian region ID
(1 for the supported non-XVC variant), and the first eight VDUID bytes. With
integrity enabled the data-unit number comes from the leaf hash entry; otherwise
it is the page index within the encrypted section. The adapter does not obtain
keys from services, binaries, or licenses. Key debugging
output is redacted. Missing keys produce `PermissionDenied` with a typed
`XvdError::MissingKey` payload, never a decoded view of ciphertext.

## Support and validation limits

Supported paths are format-v3 fixed/dynamic XVD and XVC descriptor versions 1/2.
Encrypted XVC requires the `RegionIdInXts` flag and page-aligned encrypted
regions. Resilient copies, unknown volume flags, other cipher variants, modern
MSIXVC2 containers, and metadata larger than the explicit bounds are rejected.
Region descriptors must have unique IDs and nonoverlapping ranges. Missing
physical data and mutable region-presence flags produce explicit errors.

The dynamic static boundary uses the filesystem-stream mapping:
lowest allocated BAT page minus rounded XVC/BAT lengths. An all-unallocated BAT
uses the initial partial block implied by total metadata-page alignment. These
paths have synthetic fixture coverage; a decrypted real dynamic image was not
available to verify the mapping against actual file content.

`verify_top_hash()` checks the SHA-256 of the top hash page only. It returns
`None` when no hash tree exists. It does not authenticate the RSA signature,
lower hash-tree pages, or payload; ordinary reads do not perform those checks.
Wrong caller keys cannot be detected from ciphertext hashes alone.

One private encrypted XVD sample was checked read-only: format 3, dynamic disk,
flags `0x1`, virtual size 512 MiB, 825 hash pages over three levels. Its top
hash matches the header. Its BAT and disk are encrypted, so an empty key set
correctly produces `MissingKey`; no filesystem-content claim is made. No real
XVC sample was available. Unit tests cover plaintext and encrypted fixtures,
ODK unwrapping, encrypted BATs, sparse/partial reads, XVC key selection and
presence, malformed ranges, and an IEEE 1619 XTS known-answer vector.

Format research provenance and the source of the IEEE 1619-2007 known-answer
vector are documented in [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md).
