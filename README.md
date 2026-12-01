[![License](https://img.shields.io/badge/license-MIT-blue.svg)](http://choosealicense.com/licenses/mit/)

<img src="https://raw.githubusercontent.com/grodansparadis/node-vscp-ws2/master/logo.png" width="100">

# node-vscp-ws2

VSCP **ws2** websocket client functionality for node.js.

This package lets you connect to a VSCP server or node that exports the JSON based **ws2** websocket interface, such as the [VSCP daemon](https://github.com/grodansparadis/vscp) with the [vscpl2drv-websocksrv](https://github.com/grodansparadis/vscpl2drv-websocksrv) driver, or embedded VSCP nodes that implement the interface.

The ws2 protocol is documented in the [VSCP specification](https://docs.vscp.org/spec/latest/#/./vscp_websocket).

If you prefer the string based protocol use [node-vscp-ws1](https://github.com/grodansparadis/node-vscp-ws1) which talks to the **ws1** interface instead. For the tcp/ip link interface use [node-vscp-tcp](https://github.com/grodansparadis/node-vscp-tcp).

Full documentation for VSCP is available at [https://docs.vscp.org](https://docs.vscp.org) and downloads can be found at [https://download.vscp.org](https://download.vscp.org)

## Install

```bash
npm install node-vscp-ws2
```

The package exports the client class directly and also some helpers

```javascript
const Client = require('node-vscp-ws2');
// or
const {Client, encryptCredentials, eventToWs2Obj, ws2ObjToEvent, errorCodes} = require('node-vscp-ws2');
```

[node-vscp](https://github.com/grodansparadis/node-vscp) is used for VSCP event handling and is installed as a dependency. The constant packages [node-vscp-class](https://github.com/grodansparadis/node-vscp-class) and [node-vscp-type](https://github.com/grodansparadis/node-vscp-type) are handy companions.

## Quick start

```javascript
const vscp = require('node-vscp');
const Client = require('node-vscp-ws2');

const client = new Client({
  host: 'localhost',
  port: 8884,
  username: 'admin',
  password: 'secret',
  vscpkey: '2DBB079A38985AF00EBEEFE22F9FFA0E'
});

client.on('event', (ev) => {
  console.log(`class=${ev.vscpclass} type=${ev.vscptype} data=[${ev.data}]`);
});

(async () => {
  await client.connect();      // connect + authenticate
  await client.open();         // start receiving events

  await client.sendEvent(new vscp.Event({
    vscpclass: 30,             // CLASS1.CONTROL
    vscptype: 5,               // TurnOn
    guid: 'FF:FF:FF:FF:FF:FF:FF:F5:00:00:00:00:00:02:00:00',
    data: [0, 0, 0]
  }));

  // ... later
  await client.disconnect();
})();
```

A runnable example is available in [examples/simple.js](./examples/simple.js).

## Security

The ws2 interface is protected by a username/password pair. Credentials are never sent in the clear: when the client connects, the server sends a challenge

```json
{"type": "+", "args": ["AUTH0", "sid"]}
```

where _sid_ is a random 128-bit session id. The client uses the sid as iv and AES-128-CBC encrypts the string `username:password` with a shared 128-bit secret key (the **vscpkey**, configured on the server, often stored in `/etc/vscp` on a VSCP daemon host) and replies with

```json
{
  "type": "CMD",
  "command": "AUTH",
  "args": {
    "iv": "sid",
    "crypto": "encrypted-credentials-in-hex"
  }
}
```

This handshake is performed automatically by `connect()`. In addition TLS can be used on the websocket itself (`ssl: true` or a `wss://` url).

## API

### new Client([options])

Creates a client. All options can alternatively be passed to `connect()`.

| Option | Default | Description |
| ------ | ------- | ----------- |
| `host` | `'localhost'` | Server host name or ip address. |
| `port` | `8884` | Server port. |
| `ssl` | `false` | Use `wss://` (TLS) if `true`. |
| `url` | - | Full websocket url (e.g. `'ws://192.168.1.10:8884/ws2'`). Overrides host/port/ssl. |
| `username` | `''` | Username. |
| `password` | `''` | Password. |
| `vscpkey` | `''` | Shared secret key as hex string (32 hex characters for AES-128). |
| `timeout` | `5000` | Command/connect response timeout in milliseconds. |
| `legacyEventKeys` | `false` | Send events with the legacy `vscpHead`/`vscpClass`/... JSON key names. Enable for old servers that only accept the legacy names. `timestamp_ns` is always sent as well. |

### client.connect([options])

Connects to the server and authenticates. Resolves on successful authentication.

Pass `{authenticate: false}` to just establish the websocket connection; authentication can then be done manually with `challenge()`/`auth()`.

### client.disconnect()

Closes the websocket connection. Resolves when the connection is down. All pending commands are rejected.

### client.isConnected()

Returns `true` if the websocket connection is established.

### client.open()

Opens the communication channel. After this, incoming events are delivered through the `'event'` emitter event.

### client.close()

Closes the communication channel. Events are still queued server side and delivered when the channel is opened again.

### client.sendEvent(event)

Sends a VSCP event as a ws2 event frame

```json
{"type": "EVENT", "event": { ... }}
```

`event` can be

* a [vscp.Event](https://github.com/grodansparadis/node-vscp) object,
* an options object accepted by the `vscp.Event` constructor (an additional `note` field is passed through),
* an event string on the form `head,class,type,obid,,timestamp_ns,guid,data...` (the legacy form `head,class,type,obid,datetime,timestamp,guid,data...` is also accepted).

Resolves on a positive reply, rejects with an `Error` (carrying `errCode`/`errStr`) on a negative reply.

```javascript
await client.sendEvent({
  vscpclass: 10,     // CLASS1.MEASUREMENT
  vscptype: 6,       // Temperature
  data: [0x89, 0x82, 0xFE, 0x4B],
  note: 'Temperature reading'
});
```

By default events are sent with the modern JSON key names (`head`, `obid`, `timestamp_ns`, `class`, `type`, `guid`, `data`, `note`). Set the `legacyEventKeys` option to use the legacy `vscpHead`/`vscpObId`/`vscpDateTime`/`vscpTimeStamp`/`vscpClass`/`vscpType`/`vscpGuid`/`vscpData`/`vscpNote` names instead; `timestamp_ns` is sent with them as well. Received events are accepted in both forms, with the time as `timestamp_ns` (a hex or decimal string, or a number; a number keeps its full precision) or as the legacy `datetime`/`timestamp`.

### client.setFilter(filter)

Sets the filter/mask for incoming events. All fields are optional and default to zero / an all zero GUID:

```javascript
await client.setFilter({
  filterPriority: 0,
  filterClass: 10,
  filterType: 6,
  filterGuid: '00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00',
  maskPriority: 0,
  maskClass: 0xffff,
  maskType: 0xffff,
  maskGuid: '00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00'
});
```

The filter is sent with the `filter_priority`/`filter_class`/`filter_type`/`filter_guid` and `mask_priority`/`mask_class`/`mask_type`/`mask_guid` argument names defined by the ws2 protocol.

### client.clearQueue()

Clears the server side input queue (`CLRQUEUE`).

### client.noop()

Sends a no-operation command (`NOOP`).

### client.version()

Resolves with the ws2 protocol version of the server as a string.

### client.copyright()

Resolves with the copyright string of the remote firmware/software/driver.

### client.challenge()

Requests a new authentication challenge (`CHALLENGE`). Resolves with the new session id (sid). Mostly useful after a failed authentication, since the server generates a new sid in that case.

### client.auth([options])

Authenticates manually using the sid from the last challenge. Accepts `username`, `password`, `vscpkey` and `sid` options (all default to the client/stored values). Normally not needed as `connect()` authenticates automatically.

### client.sendCommand(command[, args[, timeout[, rawMessage]]])

Low level helper that sends any ws2 command object

```json
{"type": "CMD", "command": "...", "args": null}
```

and waits for its `+`/`-` reply. Resolves with

```javascript
{
  command: 'NOOP',    // reply command
  args: {...},        // reply arguments (or null)
  msg: {...}          // full parsed reply object
}
```

and rejects with an `Error` carrying `errCode` and `errStr` on a negative reply.

### client.send(obj)

JSON encodes and sends a raw ws2 message without waiting for a reply.

### Emitted events

The client is an [EventEmitter](https://nodejs.org/api/events.html):

| Event | Argument | Description |
| ----- | -------- | ----------- |
| `'connect'` | - | Websocket connection established. |
| `'challenge'` | sid (string) | Authentication challenge received. |
| `'auth'` | - | Successfully authenticated. |
| `'event'` | `vscp.Event` | VSCP event received. |
| `'message'` | parsed message (object) | Any ws2 message received. |
| `'error'` | `Error` | An error occurred. |
| `'disconnect'` | - | Websocket connection closed. |

`addEventListener(fn)`/`removeEventListener(fn)` are provided as shortcuts for `on('event', fn)`/`removeListener('event', fn)` for compatibility with [node-vscp-tcp](https://github.com/grodansparadis/node-vscp-tcp).

### Helpers

* `Client.encryptCredentials(username, password, vscpkey, sid)` - AES-CBC encrypts `username:password` for the AUTH command. Returns uppercase hex.
* `Client.eventToWs2Obj(event[, legacyKeys])` - converts a `vscp.Event` to a ws2 event JSON object.
* `Client.ws2ObjToEvent(obj)` - converts a ws2 event JSON object (modern or legacy key names) to a `vscp.Event`.
* `Client.errorCodes` - the ws2 error code constants.

## Error codes

Error codes are the same as for the ws1 interface.

| Code | Description |
| :--: | ----------- |
| 0 | No error. |
| 1 | Syntax error. |
| 2 | Unknown command. |
| 3 | Transmit buffer full. |
| 4 | Problem allocating memory. |
| 5 | Not authorized. |
| 6 | Not authorized to send events. |
| 7 | Not allowed to do that. |
| 8 | Parse error, invalid format. |
| 9 | Unknown message type. |

## Debugging

Debug output can be enabled with

```bash
export NODE_DEBUG=node-vscp-ws2
```

## Testing

```bash
npm test
```

The unit tests run against a built in mock ws2 server so no real VSCP server is needed.

---
Copyright © 2000-2026 Åke Hedman, [Grodans Paradis AB](https://www.grodansparadis.com)
