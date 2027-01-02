# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [semantic versioning](https://semver.org/). Syncloom is a public preview until 1.0.

## [0.8.0] - 2027-01-02

### Added
- Sync folders are watched (feature `watch`): local changes upload within seconds instead of at the next rescan.

### Fixed
- Live updates no longer stop for good when the connection dies without notice (after sleep or a network change): a silent change stream is reopened.
- The sync daemon no longer waits for the server's first heartbeat before it rescans the local folder.

## [0.7.0] - 2027-01-01

### Changed
- Version 0.7.0, released with server and web 0.7.0.

## [0.6.2] - 2027-01-01

### Changed
- Downloads fetch 16 parts of a file at once instead of one at a time, which is many times faster where the server is not close.

## [0.6.1] - 2027-01-01

### Added
- Public downloads carry a random ID so that the link's owner can follow them.

## [0.6.0] - 2026-12-31

### Fixed
- A top-level folder shared with a running client can be opened without restarting it.
- The list of shares carries the owner's username.

## [0.5.0] - 2026-12-31

### Added
- Symbolic links (`upload_link`, `NodeMeta.link`) and `set_executable`; a new content keeps the executable permission.
- `bundle` (UniFFI `pack_bundle`, `unpack_bundle`, `upload_new_package`): packages (documents, developer files) as one file, keeping permissions and links.

## [0.4.2] - 2026-12-31

### Added
- `Client::delete` (UniFFI `delete`): moves to the trash, or removes for good what is already in it.

### Fixed
- Listing the trash no longer asks the server about every entry.

## [0.4.1] - 2026-12-31

### Changed
- Uploads send up to 8 chunks at once, which is much faster on connections with a noticeable round-trip time.

## [0.4.0] - 2026-12-31

### Added
- `Client::upload_new_file` resumes an interrupted upload instead of creating a second file.
- Upload and download progress (`upload_version_with`, UniFFI `*_reporting` calls).

### Changed
- Content chunks are encrypted deterministically per file, so a resumed upload skips chunks the server has. The server can see which chunks of a file are unchanged between versions.
- Names are unique within a folder: create, rename and move pick `name (2)`; existing duplicates are renamed when the folder is listed.

## [0.2.0] - 2026-12-15

### Added
- `MeResp` carries the server version (`server_version`, empty for older servers).
- Hybrid post-quantum sealed boxes for sharing: X25519 + ML-KEM-768 combined with HKDF-SHA256 (format `SLH2`). The ML-KEM key is derived from the master key; the bundle gains an optional `pq_public_key`. Legacy accounts get classic shares until they publish it, and all old shares still open. WASM: `share_key_with` takes the recipient's PQ key, new `vault_pq_upgrade`.
- C ABI operations `versions` and `hash_file` (BLAKE3 of a local file, the same hash the versions carry), so a client can tell whether a local file equals a version on the server.
- C ABI operations `upload_version`, `move_to` and `changes`, for the Windows on-demand files engine.

## [0.1.0] - 2026-11-02

First public preview.

### Added
- Protocol types, content-defined chunking and hashing.
- End-to-end encryption: key hierarchy, vault, recovery key, public-key sharing, link keys.
- Three-way text merge with conflict-copy fallback, and name normalisation across operating systems.
- Local state database and sync engine.
- Bindings: UniFFI (Swift, Kotlin), WebAssembly, and a C ABI.

### Known limits
- Share-key rotation on revoke is not implemented.
