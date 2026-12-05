# Parser fuzzing and differential testing

Most parser bugs found in review were Hyperion reading bytes differently from the real
server. This directory, together with the `differential_*` tests and the `parsers` bench,
finds them automatically.

## Fuzzing (cargo-fuzz)

A standalone crate. It is excluded from the workspace and depends only on `hyperion-core`.

```sh
cargo install cargo-fuzz
cargo +nightly fuzz build -O
cargo +nightly fuzz run -O redis_scrubber corpus/redis_scrubber -- -max_total_time=60
FUZZ_SECONDS=60 scripts/run_all.sh          # every target, one at a time, at low priority
python3 scripts/gen_seeds.py                # regenerate the checked-in seed-* corpora
```

| Target | Parser | Invariants beyond "never panics" |
| --- | --- | --- |
| `sni` | TLS ClientHello SNI peek | A strict prefix of a complete hello is `NeedMoreData`. A found host is lowercase ASCII of at most 253 bytes. |
| `sni_structured` | The same parser, on well-formed ClientHellos split across up to 32 records | Returns exactly the lowercased host when it is valid and `Malformed` when it is not. Every strict prefix is `NeedMoreData`. Replaces the bounded Kani proof that was dropped. |
| `pg_sql` | SQL risk classifier | A destructive statement is never `Safe`. The COPY-in gate is on whenever `COPY` appears or the SQL is indeterminate. |
| `pg_wire` | Startup packets and frontend frames | Frames are self-delimiting and prefix-consistent. |
| `redis_command` | RESP and inline command framer, classifier | Frames are prefix-consistent. Re-encoding gives back the same arguments. The verdict ignores the case of the command name. |
| `redis_reply` | Incremental reply framer | Any chunking gives the same reply boundaries and the same verdict. |
| `redis_scrubber` | `RespSecretScrubber` | If the real password is in the input, it never reaches the client: the scrubber removes it or returns an error. |
| `git_push` | pkt-line, receive-pack commands, push-cert, commit parents, ref names | Updates have well-formed object ids and valid ref names. Parents are hex of the repository's object-id width. |
| `ssh_agent_wire` | Agent frames, requests, identities, userauth sign data | Frames are prefix-consistent. Identities round-trip. Userauth sign data is accepted only when its embedded key is the signing key. |
| `aws_classify` | AWS request classifier and `[aws]` evaluate | `evaluate` never returns `Defer` when the action is unknown or uncertain. |
| `aws_sigv4` | Authorization, canonical URI and query, percent-decoding, x-amz-date | The Authorization header and the date round-trip. Canonical queries are sorted. Decoding inverts encoding. |
| `policy` | Policy compile and evaluate | Evaluation is deterministic. Malformed metadata is denied. Method and host are case-insensitive. A matched rule's action is reported. |

Crashes land in `artifacts/<target>/`. When a crash is real, minimise it with
`cargo +nightly fuzz tmin`, add a regression unit test in the crate that owns the parser,
and copy the input to `corpus/<target>/seed-regression-*`.

## Differential tests (real implementations as oracles)

These are `#[ignore]`d, so a plain `cargo test` stays hermetic. A test whose tool is missing
prints `SKIPPED` and passes. `HYP_DIFF_CASES` sets the number of random cases and
`HYP_DIFF_SEED` makes a run reproducible.

```sh
cargo test -p hyperion-core --test differential_git --test differential_openssh -- --ignored
HYP_DIFF_REDIS_ADDR=127.0.0.1:6379 cargo test -p hyperion-core --test differential_redis -- --ignored
HYP_DIFF_PG_URL=postgres://postgres:postgres@127.0.0.1:5432/postgres \
  cargo test -p hyperion-core --features differential-pg --test differential_pg -- --ignored
cargo test -p hyperion-proxy --features differential-sigv4 --test differential_sigv4 -- --ignored
```

| Oracle | What is compared |
| --- | --- |
| `git hash-object --literally` + `git rev-list --parents` | Commit parent extraction (SHA-1 and SHA-256) from odd commits. |
| `git receive-pack --stateless-rpc` + recording `pre-receive` hook | The ref updates Git would run, for plain and signed (`push-cert`) pushes. |
| `redis-server` | Command framing, reply counts, `ECHO` arguments, reply boundaries. |
| libpg_query (`pg_query`, feature `differential-pg`) | Destructive and server-side COPY statements, `COPY FROM STDIN` gating, and statement boundaries. |
| A live Postgres (`HYP_DIFF_PG_URL` + `psql`) | SQL rated `Safe` runs in a rolled-back transaction and never drops a table or column or deletes a row. |
| `aws-sigv4` (feature `differential-sigv4`) | Requests that `aws-sigv4` signs with the ghost key verify in the broker. The broker's real re-signature equals `aws-sigv4`'s. |
| `ssh-keygen` | Key type, SHA-256 fingerprint, userauth acceptance for ed25519, ecdsa and rsa keys, and the ed25519 private-key loader. |

The oracles accept some inputs that Hyperion rejects. Rejecting them is deliberate (fail
closed) and does not change what gets executed:

- **git:** Hyperion rejects uppercase-hex parent ids, a CRLF command inside a push certificate, and `push-cert-end` without a trailing LF. Git accepts all three.
- **Redis:** Hyperion rejects `*0` / `*-1` arrays, quoted inline arguments, and a bulk string whose 2 trailing bytes are not CRLF. Redis skips those 2 bytes without checking them.
- **SigV4:** Hyperion collapses tabs in signed header values, as botocore and the Java SDK do. `aws-sigv4` and the Go SDK collapse only spaces. A tab-bearing signed header from a Rust or Go SDK is rejected rather than mis-verified, so the generator leaves tabs out.

## Performance baseline

```sh
cargo install iai-callgrind-runner --version 0.16.2   # needs valgrind
cargo bench -p hyperion-core --bench parsers
```

The `nightly` workflow runs every fuzz target for 10 minutes, the differential job with
`postgres` and `redis` services, and these benches.
