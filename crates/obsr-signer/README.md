# Signer upgrade: project certificates

The signer automatically issues missing public X.509 certificates for active,
unexpired signing keys, including keys inherited from ancestor projects and the
global key. It uses the existing signing key without changing its fingerprint
or OpenPGP expiration. An expired key is not backfilled; renewing it updates the
OpenPGP and X.509 certificates together.

1. Keep the existing signer envelope KEK available and unchanged.
2. Roll out the new signer to **all** replicas. During a mixed-version rollout,
   an older replica can still clear the certificate on renewal.
3. Allow an initial pass plus up to five minutes before the next pass starts.
   A large database or busy signer may take longer to finish a pass. Readiness
   does not wait for backfill, so builds that require `_projectcert.crt` can
   still fail until the effective signing key has a certificate.

If the certificate remains unavailable, check signer warnings for
`cannot scan for missing signing certificates` or
`cannot backfill signing certificate`. For a per-key warning, use `key_id` to
locate the effective signing key and verify that its envelope is present and
readable with the configured KEK. Do not rotate a key just to repair a missing
certificate; rotation changes the signing identity.
