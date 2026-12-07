# profit 1.23.2

This branch merges upstream 1.23.2 into profit. It retains profit's disabled
role filter and quiet legacy key-path loading. New callers should use
`keyBuffers`, `certBuffers`, `algo.hashes` and an explicit signing `hash`.

The retained PFX integration parses PKCS#12 v3 MacData and exposes it to the
algorithm provider. Kupyna/Kalyna containers require authenticated MacData.
PBES2 work is limited to 100000 iterations, nonempty salts up to 1024 bytes,
16 protected stores and 300000 total KDF iterations. Providers must validate
the MAC before decryption; `algo.storeloadall` allows shared authentication
to run once. The service uses its guarded gost89 provider and Uint32 Kupyna.

Protected Kupyna keys retain the `signAlgorithm` metadata used by the service
to select `hash: 'Dstu7564-256'`; other keys retain the GOST default.

Certificate references use IssuerSerial/GeneralNames as specified by
RFC 5126 section 6.2.1, rather than PKCS#7 IssuerAndSerialNumber.

Run the complete suite with `npm test`. Set `JKURWA_GOST89_PROVIDER` to the
absolute `gost89/lib/compat.js` path to include the authenticated-PFX provider
integration test. Build CJS/ESM bundles with `npm run build` on Node 18 or newer;
the generated CJS targets Node 14.18. The builtin crypto import is unprefixed
so older Node 14 pkg runtimes do not require a generated-code patch.
