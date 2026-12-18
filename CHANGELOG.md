# Changelog


## [0.2.6] - 2026-12-18

- Add support for the WisePlay DRM system, which is distinguished from the ChinaDRM system (with
  which it shares the same System ID, for some obscure reason) by the fact that its PSSH data is
  encoded as JSON.
  
- Updated crate dependencies.


## [0.2.5] - 2026-07-24

- UTF-16 content in a PlayReady PSSH will be auto-detected from the BOM or the XML declaration and
  decoded to UTF-8, thanks to new support in the quick-xml crate.

- Updated crate dependencies. This update resolves two RUSTSEC advisories affecting the quick-xml
  dependency: RUSTSEC-2026-0194 and RUSTSEC-2026-0195.


## [0.2.4] - 2026-03-28

It is now possible to use the fully Rust-based `protox` crate to compile the protobuf interface
definitions for Widevine PSSH data into Rust structs, instead of requiring the protoc compiler to be
installed on the build host, or building protoc at compile time on the build host. This build-time
option can be selected using the new `protox` crate feature.


## [0.2.3] - 2026-02-15

- Updated crate dependencies and tests. No functional changes.


## [0.2.2] - 2026-01-25

- Updated crate dependencies. No functional changes.


## [0.2.1] - 2025-11-15

- Function `find_boxes_stream`: replace the large stack allocation of the read buffer by heap
  allocation of a smaller buffer. Fix provided by @lvzhenbo.

- Implement basic pretty-printing support for MobiDRM PSSH boxes.

- Fix the System ID used for the Marlin DRM system. The value previously used was the urn:uuid code
  for the Marlin DRM system, which (unlike most DRM systems) is different from the System ID.


## [0.2.0] - 2025-11-08

- Fix potential array out of bounds exception in `find_iter`. Issue reported by @lvzhenbo.

- New function `find_boxes_buffer` which searches for PSSH boxes in a `[u8]` slice and returns an
  iterator over the boxes.

- New function `find_boxes_stream` which lazily searches for PSSH boxes in a stream of octets (an
  object that implements `Read`, such as a file or a network stream). Each item returned by the
  iterator is either a `PsshBox` or an `io::Error`. The input is read in streaming mode (chunk by
  chunk), without storing the entire contents in memory. The search is undertaken lazily: successive
  chunks of octets are read only as needed for the iterator to provide the next `PsshBox`.


## [0.1.11] - 2025-04-26

- Implement `to_string` for `PsshData` objects.


## [0.1.10] - 2024-10-21

- Updated crate dependencies. No functional changes.


## [0.1.9] - 2024-07-28

- Change the default configuration to use a preinstalled protobuf compiler, instead of attempting to
  build the `protobuf-src` crate, which causes many headaches on less common platforms. This means
  that the `vendored-protoc` feature is no longer included in the default features.


## [0.1.8] - 2024-07-26

- New method `contains()` on `PsshBoxVec`.

- Replace some debugging printfs by trace logging.


## [0.1.7] - 2024-07-22

- Update protobuf-src crate which was causing builds to fail.


## [0.1.6] - 2024-06-13

- Update to v2 of the `protobuf-src` crate.

- Parsing: additional diagnostics information is logged at the `trace` level.


## [0.1.5] - 2024-02-27

- Generation of a Widevine PSSH: fix bug related to spurious inclusion of an empty string for the
  `policy` field when the field is not set explicitly (reported by ElCap).


## [0.1.4] - 2024-02-21

- Add support for the FairPlay DRM system, and in particular the mystery FairPlay PSSH boxes that
  are reported to be used by Netflix for DASH-like streaming.

- Add support for UUID-style strings in `DRMKeyId::try_from(&str)`.


## [0.1.3] - 2024-02-14

- New example `fetch-pssh-data`, a commandline utility which fetches an initialization segment from
  a DASH stream that uses ContentProtection (DRM) and displays the content of any DRM initialization
  data (PSSH boxes) it may contain.

- Release builds optimize for space.


## [0.1.2] - 2024-02-05

- Add feature `vendored-protoc` to pull in the `protobuf-src` crate. With this feature, which
  defaults to being enabled, the protobuf compiler is built from C sources at build time, instead of
  using a locally installed protoc compiler. This is intended to make it easier for users of our
  crate (it turns out to be very difficult to ensure that protoc is installed on build machines when
  using Github actions such as the upload-rust-binary-action, which depends on cross-rs running in a
  container).


## [0.1.1] - 2024-02-04

- Add a compact `to_string()` method on `PsshBox` and `PsshBoxVec`.

- Add a `to_string()` method on `DRMSystemId` and `DRMKeyId`, in addition to the more basic Debug
  printer.

- Add a `to_json()` method on `WidevinePsshData`.
