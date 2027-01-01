# Rust application dependency inventory

The [review](README.md#dependency-review) covers 154 active registry packages
on Linux AMD64. The [lockfile](Cargo.lock) contains 171 registry entries.
This table records the normal and build graph. License expressions come
from Cargo metadata. A dash indicates no enabled features or no listed
build hook. The ring build script compiles C and assembly. The libsqlite3-sys build
script compiles the bundled SQLite C source.

See the [Chrono migration plan](CHRONO-MIGRATION.md) for the application
inventory and the upstream IMAP follow-up.

Regenerate the inputs from this directory after any dependency change.

```sh
cargo tree --frozen --target x86_64-unknown-linux-gnu -e normal,build --no-dedupe --prefix none --format '{p} {f}' | LC_ALL=C sort -u
cargo metadata --frozen --format-version 1 --filter-platform x86_64-unknown-linux-gnu
```

| Package | Features | License | Build hooks and native linkage |
| --- | --- | --- | --- |
| abnf-core 0.6.1 | – | MIT OR Apache-2.0 | – |
| atomic-waker 1.1.2 | – | Apache-2.0 OR MIT | – |
| autocfg 1.5.2 | – | Apache-2.0 OR MIT | – |
| base64 0.22.1 | – | MIT OR Apache-2.0 | – |
| base64 0.23.1 | alloc | MIT OR Apache-2.0 | – |
| bitflags 2.13.2 | – | MIT OR Apache-2.0 | – |
| bounded-static 0.8.0 | alloc | Apache-2.0 | – |
| bounded-static-derive 0.8.0 | – | Apache-2.0 | proc-macro |
| bytes 1.12.2 | default, std | MIT | – |
| cc 1.14.0 | – | MIT OR Apache-2.0 | – |
| cfg-if 1.0.5 | – | MIT OR Apache-2.0 | – |
| charset 0.1.5 | – | Apache-2.0 OR MIT | – |
| chrono 0.4.46 | alloc | MIT OR Apache-2.0 | – |
| core_detect 1.0.0 | default | MIT/Apache-2.0 | – |
| cssparser 0.38.0 | default, fast_match_byte, fast_match_color | MPL-2.0 | – |
| cssparser-macros 0.7.1 | – | MPL-2.0 | proc-macro |
| data-encoding 2.11.1 | alloc, default, std | MIT | – |
| derive_more 2.1.1 | add, add_assign, default, std | MIT | – |
| derive_more-impl 2.1.1 | add, add_assign, default | MIT | proc-macro |
| displaydoc 0.2.7 | – | MIT OR Apache-2.0 | proc-macro |
| dtoa 1.0.11 | – | MIT OR Apache-2.0 | – |
| dtoa-short 0.3.5 | – | MPL-2.0 | – |
| ego-tree 0.11.1 | – | ISC | – |
| encoding_rs 0.8.44 | alloc, default | (Apache-2.0 OR MIT) AND BSD-3-Clause | custom-build |
| errno 0.3.15 | default, std | MIT OR Apache-2.0 | – |
| fallible-iterator 0.3.0 | alloc, default | MIT/Apache-2.0 | – |
| fallible-streaming-iterator 0.1.9 | – | MIT/Apache-2.0 | – |
| fastrand 2.5.0 | – | Apache-2.0 OR MIT | – |
| find-msvc-tools 0.1.18 | – | MIT OR Apache-2.0 | – |
| form_urlencoded 1.2.3 | alloc | MIT OR Apache-2.0 | – |
| futures-core 0.3.34 | alloc, default, std | MIT OR Apache-2.0 | – |
| getrandom 0.2.17 | – | MIT OR Apache-2.0 | – |
| html5ever 0.40.1 | – | MIT OR Apache-2.0 | – |
| http 1.6.0 | default, std | MIT OR Apache-2.0 | – |
| http-body 1.1.0 | – | MIT | – |
| http-body-util 0.1.5 | – | MIT | – |
| httparse 1.10.1 | default, std | MIT OR Apache-2.0 | custom-build |
| httpdate 1.0.4 | – | MIT OR Apache-2.0 | – |
| hyper 1.13.1 | client, default, http1, server | MIT | – |
| hyper-util 0.1.22 | tokio | MIT | – |
| ical-rs 0.7.3 | parser | MIT OR Apache-2.0 | – |
| icu_casemap 2.2.0 | compiled_data | Unicode-3.0 | – |
| icu_casemap_data 2.2.0 | – | Unicode-3.0 | custom-build |
| icu_collections 2.2.0 | alloc | Unicode-3.0 | – |
| icu_locale_core 2.4.0 | alloc, zerovec | Unicode-3.0 | – |
| icu_normalizer 2.2.0 | compiled_data | Unicode-3.0 | – |
| icu_normalizer_data 2.2.0 | – | Unicode-3.0 | custom-build |
| icu_properties 2.2.0 | compiled_data | Unicode-3.0 | – |
| icu_properties_data 2.2.0 | – | Unicode-3.0 | custom-build |
| icu_provider 2.4.0 | alloc, baked | Unicode-3.0 | – |
| idna 1.1.0 | alloc, compiled_data | MIT OR Apache-2.0 | – |
| idna_adapter 1.2.2 | compiled_data | Apache-2.0 OR MIT | – |
| imap-codec 2.0.0-alpha.10 | default, quirk, quirk_always_normalize_sequence_sets, quirk_body_fld_enc_nil_to_empty, quirk_body_fld_param_value_nil, quirk_crlf_relaxed, quirk_empty_continue_req, quirk_excessive_space_quota_resource, quirk_missing_text, quirk_rectify_numbers, quirk_spaces_between_addresses, quirk_trailing_space_capability, quirk_trailing_space_id, quirk_trailing_space_search, quirk_trailing_space_status | MIT OR Apache-2.0 | – |
| imap-next 0.3.4 | – | MIT OR Apache-2.0 | – |
| imap-types 2.0.0-alpha.8 | – | MIT OR Apache-2.0 | – |
| itoa 1.0.19 | – | MIT OR Apache-2.0 | – |
| jiff 1.1.1 | alloc, tzdb-bundle-always | Unlicense OR MIT | – |
| jiff-core 1.1.1 | alloc | Unlicense OR MIT | – |
| jiff-tzdb 1.0.0 | – | Unlicense OR MIT | – |
| libc 0.2.191 | default, std | MIT OR Apache-2.0 | custom-build |
| libsqlite3-sys 0.41.0 | bundled, bundled_bindings, cc, default, min_sqlite_version_3_45_3, pkg-config, vcpkg | MIT | custom-build, links sqlite3 |
| litemap 0.8.3 | alloc | Unicode-3.0 | – |
| lock_api 0.4.14 | atomic_usize, default | MIT OR Apache-2.0 | – |
| log 0.4.35 | – | MIT OR Apache-2.0 | – |
| mailparse 0.19.0 | – | 0BSD | – |
| markup5ever 0.40.0 | – | MIT OR Apache-2.0 | – |
| memchr 2.8.4 | alloc, default, std | Unlicense OR MIT | – |
| mime 0.3.18 | – | MIT OR Apache-2.0 | – |
| minicbor 2.3.1 | – | BlueOak-1.0.0 | – |
| minimal-lexical 0.2.1 | – | MIT/Apache-2.0 | – |
| mio 1.2.6 | net, os-ext, os-poll | MIT | – |
| multiversion_no_op 1.0.0 | – | Apache-2.0 OR MIT | proc-macro |
| new_debug_unreachable 1.0.6 | – | MIT | – |
| nom 7.1.3 | alloc | MIT | – |
| num-traits 0.2.19 | – | MIT OR Apache-2.0 | custom-build |
| once_cell 1.21.4 | alloc, race, std | MIT OR Apache-2.0 | – |
| parking_lot 0.12.5 | default | MIT OR Apache-2.0 | – |
| parking_lot_core 0.9.12 | – | MIT OR Apache-2.0 | custom-build |
| percent-encoding 2.3.2 | alloc | MIT OR Apache-2.0 | – |
| phf 0.14.0 | default, macros, phf_macros, std | MIT | – |
| phf_codegen 0.14.0 | – | MIT | – |
| phf_generator 0.14.0 | – | MIT | – |
| phf_macros 0.14.0 | – | MIT | proc-macro |
| phf_shared 0.14.0 | default, std | MIT | – |
| pin-project-lite 0.2.19 | – | Apache-2.0 OR MIT | – |
| pkg-config 0.3.34 | – | MIT OR Apache-2.0 | – |
| potential_utf 0.1.6 | alloc, writeable, zerovec | Unicode-3.0 | – |
| precomputed-hash 0.1.1 | – | MIT | – |
| proc-macro2 1.0.107 | default, proc-macro | MIT OR Apache-2.0 | custom-build |
| quote 1.0.47 | default, proc-macro | MIT OR Apache-2.0 | custom-build |
| quoted_printable 0.5.2 | default, std | 0BSD | – |
| ring 0.17.14 | alloc, default, dev_urandom_fallback | Apache-2.0 AND ISC | custom-build, links ring_core_0_17_14_ |
| roxmltree 0.21.3 | – | MIT OR Apache-2.0 | – |
| rusqlite 0.44.0 | bundled, modern_sqlite, serialize | MIT | – |
| rustc-hash 2.1.5 | default, std | Apache-2.0 OR MIT | – |
| rustc_version 0.4.1 | – | MIT OR Apache-2.0 | – |
| rustls 0.23.49 | ring, std, tls12 | Apache-2.0 OR ISC OR MIT | custom-build |
| rustls-pki-types 1.16.0 | alloc, default, std | MIT OR Apache-2.0 | – |
| rustls-webpki 0.103.17 | alloc, ring, std | ISC | – |
| rustversion 1.0.23 | – | MIT OR Apache-2.0 | custom-build, proc-macro |
| scopeguard 1.2.0 | – | MIT OR Apache-2.0 | – |
| scraper 0.29.0 | – | ISC | – |
| selectors 0.41.0 | – | MPL-2.0 | – |
| semver 1.0.28 | default, std | MIT OR Apache-2.0 | – |
| serde 1.0.230 | derive, serde_derive, std | MIT OR Apache-2.0 | custom-build |
| serde_core 1.0.230 | result, std | MIT OR Apache-2.0 | custom-build |
| serde_derive 1.0.230 | default | MIT OR Apache-2.0 | proc-macro |
| serde_json 1.0.157 | default, float_roundtrip, std | MIT OR Apache-2.0 | custom-build |
| servo_arc 0.5.0 | default, track_alloc_size | MIT OR Apache-2.0 | – |
| shlex 2.0.1 | default, std | MIT OR Apache-2.0 | – |
| signal-hook-registry 1.4.9 | – | MIT OR Apache-2.0 | – |
| simdutf8 0.1.5 | aarch64_neon, public_imp | MIT OR Apache-2.0 | – |
| siphasher 1.0.5 | default, std | MIT OR Apache-2.0 | – |
| smallvec 1.16.6 | const_generics, const_new | MIT OR Apache-2.0 | – |
| socket2 0.6.7 | all | MIT OR Apache-2.0 | – |
| stable_deref_trait 1.2.1 | alloc, default, std | MIT OR Apache-2.0 | – |
| string_cache 0.11.0 | – | MIT OR Apache-2.0 | – |
| string_cache_codegen 0.11.2 | – | MIT OR Apache-2.0 | – |
| subtle 2.6.1 | – | BSD-3-Clause | – |
| syn 2.0.119 | clone-impls, default, derive, extra-traits, full, parsing, printing, proc-macro, visit | MIT OR Apache-2.0 | – |
| syn 3.0.10 | clone-impls, default, derive, extra-traits, fold, full, parsing, printing, proc-macro, visit, visit-mut | MIT OR Apache-2.0 | – |
| synstructure 0.14.0 | default, proc-macro | MIT | – |
| tendril 0.5.1 | – | MIT OR Apache-2.0 | – |
| thiserror 2.0.21 | default, std | MIT OR Apache-2.0 | custom-build |
| thiserror-impl 2.0.21 | – | MIT OR Apache-2.0 | proc-macro |
| tinystr 0.8.5 | alloc, zerovec | Unicode-3.0 | – |
| tinyvec 1.13.3 | alloc, default | Zlib OR Apache-2.0 OR MIT | – |
| tokio 1.54.2 | bytes, default, io-util, libc, macros, mio, net, rt, signal, signal-hook-registry, socket2, sync, time, tokio-macros | MIT | – |
| tokio-macros 2.7.2 | – | MIT | proc-macro |
| tokio-rustls 0.26.6 | ring, tls12 | MIT OR Apache-2.0 | – |
| tracing 0.1.45 | attributes, default, std, tracing-attributes | MIT | – |
| tracing-attributes 0.1.32 | – | MIT | proc-macro |
| tracing-core 0.1.37 | std | MIT | – |
| try-lock 0.2.5 | – | MIT | – |
| unicode-ident 1.0.27 | – | (MIT OR Apache-2.0) AND Unicode-3.0 | – |
| unicode-normalization 0.1.25 | – | MIT OR Apache-2.0 | – |
| unicode-properties 0.1.4 | general-category | MIT/Apache-2.0 | – |
| untrusted 0.9.0 | – | ISC | – |
| url 2.5.9 | – | MIT OR Apache-2.0 | – |
| utf8_iter 1.1.0 | – | Apache-2.0 OR MIT | – |
| utf_types 1.0.0 | – | Apache-2.0 OR MIT | – |
| vcpkg 0.2.15 | – | MIT/Apache-2.0 | – |
| want 0.3.2 | – | MIT | – |
| web_atoms 0.3.0 | – | MIT OR Apache-2.0 | custom-build |
| writeable 0.6.4 | alloc | Unicode-3.0 | – |
| yoke 0.8.4 | alloc, derive, zerofrom | Unicode-3.0 | – |
| yoke-derive 0.8.4 | – | Unicode-3.0 | proc-macro |
| zerofrom 0.1.8 | alloc, derive | Unicode-3.0 | – |
| zerofrom-derive 0.1.8 | – | Unicode-3.0 | proc-macro |
| zeroize 1.9.2 | alloc, default | Apache-2.0 OR MIT | – |
| zerotrie 0.2.5 | alloc, yoke, zerofrom | Unicode-3.0 | – |
| zerovec 0.11.9 | alloc, derive, yoke | Unicode-3.0 | – |
| zerovec-derive 0.11.7 | – | Unicode-3.0 | proc-macro |
| zmij 1.0.23 | – | MIT | custom-build |
