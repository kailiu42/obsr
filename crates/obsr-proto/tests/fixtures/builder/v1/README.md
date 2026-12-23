# Private builder v1 wire fixtures

The `.hex` files store exact bytes in wire order. Whitespace and `#` comments
are not part of the bytes. Each transcript frame starts with a four-byte
big-endian body length; `spec.hex` is the raw BuildSpec without a prefix.
The vectors were constructed from the field numbers and protobuf wire types,
not from the production codec. Encoder byte comparisons apply only to selected
frames; protobuf does not promise canonical encoding.

- `success.hex` interleaves both directions for readability. Sequence numbers
  start at 1 independently for each direction and stream. Hello, Capabilities,
  Start, Accepted, and all other metadata and acknowledgements use control.
  Only Log and File use their separate data streams. Sequence numbers are not
  shared across those streams.
- `spec.hex` is the exact payload inside Start, including an unknown future
  field and deliberately out-of-order tags. The reported SHA-256 is over these
  raw bytes, not a re-encoded message. The spec names resolved inputs on the
  read-only object disk; there is no boot credential or session secret in it.
  The handshake bytes in the transcript are illustrative challenge and proof
  values, not credentials.
- `terminals.hex` contains two alternative continuations after the first four
  frames of `success.hex`: host cancellation and guest recipe failure.
- `compat.hex` is a set of standalone wire examples, not a valid stream. It
  contrasts absent and explicit-zero samples, additive fields at a newer minor,
  and sequences, file IDs, and offsets that exceed 32 bits.

Cross-frame rules belong to the session and host, not to the frame codec:

- Repeating Start with the same run ID and digest only replays current status.
  A different digest for that run, a sequence gap, or a data offset gap is
  rejected.
- Success requires a VerifiedAck for the complete frozen Manifest before
  Finished. VerifiedAck references the guest control sequence of the Manifest;
  receipt of all bytes or a WindowAck alone is not verification. Failure may
  end without a manifest or any files.
- Cancellation or lease expiry wins over a late Finished. Stopping does not
  certify cleanup. Reaped is a host-only lifecycle event, never a guest frame.

Replay from the repository root on x86_64, aarch64, s390x, or ppc64le with a
native Rust toolchain or a cross-target runner that can execute test binaries:

```sh
cargo test -p obsr-proto --test builder_codec
```

For a cross-target runner, add `--target` with the appropriate Rust target
triple (for example, `s390x-unknown-linux-gnu` or
`powerpc64le-unknown-linux-gnu`). These instructions do not imply that the
fixtures have been run on every listed architecture.
