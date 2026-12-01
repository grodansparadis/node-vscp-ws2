# Changes in node-vscp-ws2

Every change that goes into a release is listed here, newest release first.
Add each change under **Unreleased** when it is made. When a release is
tagged, rename **Unreleased** to the version and date, and start a new
**Unreleased** section above it.

## v1.0.0 - 2026-12-01

- Depends on node-vscp ^1.3.3.
- `timestamp_ns` is always sent, also with `legacyEventKeys`.
- A numeric `timestamp_ns` in a received event keeps its full
  precision (it was rounded by `JSON.parse`).
- Added ws2 websocket client implementation (src/vscpws2.js) with
  promise based API, automatic AES-128 challenge/response
  authentication, event emitter interface and full command set
  (NOOP, CHALLENGE, AUTH, OPEN, CLOSE, SETFILTER, CLRQUEUE,
  VERSION, COPYRIGHT, send event).
- Events are sent/received as JSON objects. Both modern
  (head/class/type/...) and legacy (vscpHead/vscpClass/...) key
  names are supported.
- Added mocha unit tests that run against a built in mock ws2
  server (test/).
- Added usage example (examples/simple.js).
- Added full documentation (README.md).
- Added npm package metadata; package is ready to be published
  on npm.
- Changed license (1fd284d)
- Updated dependencies (4d7e739)
- Initial commit (77bc0a1)

No release has been tagged yet.
