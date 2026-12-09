# PNG preflight validator (GE05-A)

`src/png/preflight.ts`: `validatePngPreflight(bytes, limits?) -> {ok,info} | {ok:false,error}`.
Pure, no I/O, no logging, no decoding (IDAT never inflated), independent of crypto/stego/GhostPay.

Checks: signature; IHDR first/len 13/dims/depth-vs-colortype/method fields; CRC of every chunk; length vs remaining (subtraction form, no overflow); chunk type chars; IHDR/PLTE singleton + order; palette sanity; IDAT contiguous; IEND last, length 0, no trailing data; unknown critical chunk rejected; APNG (acTL/fcTL/fdAT) rejected.
Limits (defaults): 16 MiB file, 8192x8192, 16 Mpx, 128 MiB decoded (exact raw size incl. Adam7, BigInt math, + RGBA8 copy), 1024 chunks. Overrides must be safe integers <= `HARD_PNG_LIMITS` else `RangeError`.
Errors: `code` in UNSUPPORTED_FORMAT | MALFORMED_CARRIER | RESOURCE_LIMIT (per PROTOCOL.md) + `reason` + static `message` + optional `offset`.

Out of scope: decoding, ICC/gAMA policy, ancillary metadata policy, tRNS/ancillary content validation.
Known limits: preflight pass != safe decode; downstream decoder must still enforce limits. CRC is bytewise (~6 MB/s worst case; 16 MiB cap bounds it).

[GE05-B bounded image-data checks](PNG_DECODING.md) add actual capped IDAT
inflation, exact scanline/filter checks and a cancellable worker boundary. Their
success still does not establish normalized pixel or envelope validity.
