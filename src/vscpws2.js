// VSCP ws2 websocket client library for node.js
//
// Copyright © 2012-2026 Ake Hedman, Grodans Paradis AB
// <akhe@grodansparadis.com>
//
// Licence:
// The MIT License (MIT)
// [OSI Approved License]
//
// The MIT License (MIT)
//
// Copyright © 2012-2026 Ake Hedman, Grodans Paradis AB (Paradise of the Frog)
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in
// all copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
// THE SOFTWARE.
//
// Alternative licenses for VSCP & Friends may be arranged by contacting
// Grodans Paradis AB at info@grodansparadis.com, http://www.grodansparadis.com
//

'use strict';

const util = require('util');
const events = require('events');
const crypto = require('crypto');
const WebSocket = require('ws');
const vscp = require('node-vscp');

// To display debug messages:
// export NODE_DEBUG=node-vscp-ws2
const debuglog = util.debuglog('node-vscp-ws2');

/**
 * ws2 websocket interface error codes (same as for ws1)
 * @enum {number}
 */
const errorCodes = {
  SUCCESS: 0,
  SYNTAX_ERROR: 1,
  UNKNOWN_COMMAND: 2,
  TX_BUFFER_FULL: 3,
  MEMORY_ALLOCATION: 4,
  NOT_AUTHORISED: 5,
  NOT_AUTHORISED_TO_SEND_EVENT: 6,
  NOT_ALLOWED_TO_DO_THAT: 7,
  PARSE_ERROR: 8,
  UNKNOWN_TYPE: 9
};

/*
 * Commands can be given both in long and short form and the
 * server may answer with either form. This table maps a sent
 * command to the reply identifiers that acknowledge it.
 */
const replyAliases = {
  'NOOP': ['NOOP'],
  'CHALLENGE': ['CHALLENGE'],
  'AUTH': ['AUTH'],
  'OPEN': ['OPEN'],
  'CLOSE': ['CLOSE'],
  'SETFILTER': ['SETFILTER', 'SF'],
  'SF': ['SF', 'SETFILTER'],
  'CLRQUEUE': ['CLRQUEUE', 'CLRQ'],
  'CLRQ': ['CLRQ', 'CLRQUEUE'],
  'VERSION': ['VERSION', 'VER'],
  'VER': ['VER', 'VERSION'],
  'COPYRIGHT': ['COPYRIGHT'],
  'EVENT': ['EVENT']
};

/**
 * Encrypt "username:password" with AES-CBC using the shared
 * secret key (vscpkey) and the session id (sid) as iv.
 *
 * The result is used as the crypto argument of the ws2 AUTH
 * command.
 *
 * @param {string} username - Username
 * @param {string} password - Password
 * @param {string} vscpkey  - Shared secret key as hex string
 *                            (16/24/32 bytes for AES-128/192/256,
 *                            normally 16 bytes/AES-128).
 * @param {string} sid      - Session id from the server AUTH0
 *                            challenge. Used as iv (hex string).
 * @return {string} Encrypted credentials as uppercase hex string.
 */
function encryptCredentials(username, password, vscpkey, sid) {
  const key = Buffer.from(vscpkey, 'hex');
  const iv = Buffer.from(sid, 'hex');
  const algorithm = 'aes-' + (key.length * 8) + '-cbc';

  const cipher = crypto.createCipheriv(algorithm, key, iv);
  cipher.setAutoPadding(false);

  // Zero pad the credentials to a multiple of the AES block size
  const credentials = Buffer.from(username + ':' + password, 'utf8');
  const padded = Buffer.alloc(Math.ceil(credentials.length / 16) * 16);
  credentials.copy(padded);

  return Buffer.concat([cipher.update(padded), cipher.final()])
      .toString('hex')
      .toUpperCase();
}

/**
 * Convert a vscp.Event (or compatible object) to the JSON object
 * used by the ws2 event frame.
 *
 * @param {vscp.Event} ev - Event to convert.
 * @param {boolean} [legacyKeys=false] - Use the legacy
 *     vscpHead/vscpClass/... key names instead of the modern
 *     head/class/... names.
 * @return {object} ws2 event object.
 */
function eventToWs2Obj(ev, legacyKeys) {
  const timestampNs = '0x' +
      (('bigint' === typeof ev.timestamp_ns) ? ev.timestamp_ns :
                                               BigInt(ev.timestamp_ns || 0))
          .toString(16);

  if (legacyKeys) {
    return {
      vscpHead: ev.head & 0xffff,
      vscpObId: ev.obid,
      vscpDateTime: (ev.datetime instanceof Date) ?
          ev.datetime.toISOString() :
          new Date().toISOString(),
      vscpTimeStamp: ev.timestamp || 0,
      timestamp_ns: timestampNs,
      vscpClass: ev.vscpclass,
      vscpType: ev.vscptype,
      vscpGuid: ev.guid,
      vscpData: ev.data,
      vscpNote: ev.note || ''
    };
  }

  return {
    head: ev.head & 0xffff,
    obid: ev.obid,
    timestamp_ns: timestampNs,
    class: ev.vscpclass,
    type: ev.vscptype,
    guid: ev.guid,
    data: ev.data,
    note: ev.note || ''
  };
}

/**
 * Convert a ws2 event object (modern or legacy key names) to a
 * vscp.Event.
 *
 * @param {object} obj - ws2 event object.
 * @return {vscp.Event} Event.
 */
function ws2ObjToEvent(obj) {
  const options = {
    head: (undefined !== obj.head) ? obj.head : (obj.vscpHead || 0),
    vscpclass: (undefined !== obj.class) ? obj.class : (obj.vscpClass || 0),
    vscptype: (undefined !== obj.type) ? obj.type : (obj.vscpType || 0),
    obid: (undefined !== obj.obid) ? obj.obid : (obj.vscpObId || 0),
    guid: obj.guid || obj.vscpGuid ||
        '00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00',
    data: obj.data || obj.vscpData || []
  };

  const timestampNs = (undefined !== obj.timestamp_ns) ?
      obj.timestamp_ns :
      obj.vscpTimeStamp_ns;
  if (undefined !== timestampNs) {
    options.timestamp_ns = timestampNs;
  } else {
    // Legacy datetime/timestamp form
    const datetime = obj.datetime || obj.vscpDateTime;
    if (datetime) {
      options.datetime = datetime;
    }
    const timestamp = (undefined !== obj.timestamp) ? obj.timestamp :
                                                      obj.vscpTimeStamp;
    if (undefined !== timestamp) {
      options.timestamp = timestamp;
    }
  }

  const ev = new vscp.Event(options);

  const note = obj.note || obj.vscpNote;
  if (note) {
    ev.note = note;
  }

  return ev;
}

/**
 * VSCP ws2 websocket client. Used to connect to a VSCP
 * server/node that exports the JSON based ws2 websocket
 * interface.
 *
 * Emits the following events
 *
 *  - 'connect'    - Websocket connection is established.
 *  - 'challenge'  - Authentication challenge (sid) received.
 *  - 'auth'       - Successfully authenticated.
 *  - 'event'      - VSCP event received. Argument is a
 *                   vscp.Event object.
 *  - 'message'    - Parsed ws2 message received (object).
 *  - 'error'      - Error occurred.
 *  - 'disconnect' - Websocket connection closed.
 *
 * @class
 */
class Client extends events.EventEmitter {
  /**
   * Create a new ws2 client.
   *
   * @param {object} [options]            - Connection options. May
   *     also be given later in connect().
   * @param {string} [options.host]       - Server host (default: 'localhost').
   * @param {number} [options.port]       - Server port (default: 8884).
   * @param {boolean} [options.ssl]       - Use wss:// if true (default: false).
   * @param {string} [options.url]        - Full websocket url. Overrides
   *     host/port/ssl. Example: 'ws://192.168.1.10:8884/ws2'
   * @param {string} [options.username]   - Username.
   * @param {string} [options.password]   - Password.
   * @param {string} [options.vscpkey]    - Shared secret key as hex string.
   * @param {number} [options.timeout]    - Response timeout in
   *     milliseconds (default: 5000).
   * @param {boolean} [options.legacyEventKeys] - Send events with
   *     the legacy vscpHead/vscpClass/... JSON key names (default:
   *     false). Enable for old servers that only accept the
   *     legacy names. timestamp_ns is always sent as well.
   */
  constructor(options) {
    super();

    options = options || {};

    this.host = options.host || 'localhost';
    this.port = options.port || 8884;
    this.ssl = options.ssl || false;
    this.url = options.url || null;
    this.username = options.username || '';
    this.password = options.password || '';
    this.vscpkey = options.vscpkey || '';
    this.timeout = options.timeout || 5000;
    this.legacyEventKeys = options.legacyEventKeys || false;

    /**
     * Websocket connection
     * @member {object}
     */
    this.ws = null;

    /**
     * Session id (sid) received in the AUTH0 challenge.
     * @member {string}
     */
    this.sid = null;

    /**
     * True when the client has been authenticated.
     * @member {boolean}
     */
    this.authenticated = false;

    /*
     * Queue with pending commands waiting for a +/- reply.
     * Replies are delivered in order so the head of the queue
     * is matched first.
     */
    this._pending = [];
  }

  /**
   * Get the websocket url to connect to.
   * @private
   * @return {string} url
   */
  _getUrl() {
    if (this.url) {
      return this.url;
    }
    return (this.ssl ? 'wss' : 'ws') + '://' + this.host + ':' + this.port +
        '/ws2';
  }

  /**
   * Connect to the remote ws2 interface and authenticate.
   *
   * The returned promise resolves after successful
   * authentication (or, if connect is called with
   * {authenticate: false}, when the websocket connection has
   * been established).
   *
   * @param {object} [options]  - Same options as for the
   *     constructor. Values given here override constructor
   *     values.
   * @param {boolean} [options.authenticate=true] - Set to false
   *     to connect without authenticating. Use the auth() method
   *     to authenticate later.
   * @return {Promise} Resolves on successful authentication.
   */
  connect(options) {
    options = options || {};

    if ('string' === typeof options.host) this.host = options.host;
    if ('number' === typeof options.port) this.port = options.port;
    if ('boolean' === typeof options.ssl) this.ssl = options.ssl;
    if ('string' === typeof options.url) this.url = options.url;
    if ('string' === typeof options.username) this.username = options.username;
    if ('string' === typeof options.password) this.password = options.password;
    if ('string' === typeof options.vscpkey) this.vscpkey = options.vscpkey;
    if ('number' === typeof options.timeout) this.timeout = options.timeout;
    if ('boolean' === typeof options.legacyEventKeys) {
      this.legacyEventKeys = options.legacyEventKeys;
    }

    const bAuthenticate = (false !== options.authenticate);

    return new Promise((resolve, reject) => {
      if (null !== this.ws) {
        reject(new Error('Already connected.'));
        return;
      }

      const url = this._getUrl();
      debuglog('Connecting to ' + url);

      this.ws = new WebSocket(url, {perMessageDeflate: false});

      const connTimer = setTimeout(() => {
        this._connPending = null;
        if (this.ws) {
          this.ws.terminate();
          this.ws = null;
        }
        reject(new Error('Connection timeout.'));
      }, this.timeout);

      /*
       * Save resolve/reject so that the AUTH0/AUTH handling in
       * _onMessage can finish the connect sequence.
       */
      this._connPending = {
        resolve: (value) => {
          clearTimeout(connTimer);
          this._connPending = null;
          resolve(value);
        },
        reject: (err) => {
          clearTimeout(connTimer);
          this._connPending = null;
          reject(err);
        },
        authenticate: bAuthenticate
      };

      this.ws.on('open', () => {
        debuglog('Websocket connection open');
        this.emit('connect');
        if (!bAuthenticate && this._connPending) {
          this._connPending.resolve();
        }
      });

      this.ws.on('message', (data) => {
        this._onMessage(data);
      });

      this.ws.on('error', (err) => {
        debuglog('Websocket error: ' + err.message);
        this.emit('error', err);
        if (this._connPending) {
          this._connPending.reject(err);
        }
      });

      this.ws.on('close', () => {
        debuglog('Websocket connection closed');
        this.ws = null;
        this.authenticated = false;
        this._rejectAllPending(new Error('Connection closed.'));
        this.emit('disconnect');
      });
    });
  }

  /**
   * Disconnect from the remote server.
   * @return {Promise} Resolves when the connection is closed.
   */
  disconnect() {
    return new Promise((resolve) => {
      if (null === this.ws) {
        resolve();
        return;
      }
      this.once('disconnect', () => {
        resolve();
      });
      this.ws.close();
    });
  }

  /**
   * True if the websocket connection is established.
   * @return {boolean}
   */
  isConnected() {
    return (null !== this.ws) && (WebSocket.OPEN === this.ws.readyState);
  }

  /**
   * Reject all pending commands.
   * @private
   * @param {Error} err - Rejection error
   */
  _rejectAllPending(err) {
    while (this._pending.length) {
      const cmd = this._pending.shift();
      clearTimeout(cmd.timer);
      cmd.reject(err);
    }
  }

  /**
   * Handle an incoming ws2 message.
   * @private
   * @param {(string|Buffer)} data - Incoming raw message.
   */
  _onMessage(data) {
    const str = (data instanceof Buffer) ? data.toString('utf8') : String(data);
    debuglog('RX: ' + str);

    let msg;
    try {
      // A numeric timestamp_ns is quoted first so that JSON.parse does
      // not round it (it does not fit in a double)
      msg = JSON.parse(str.replace(
          /("(?:timestamp_ns|timeStamp_ns|vscpTimeStamp_ns)"\s*:\s*)(\d+)/g,
          '$1"$2"'));
    } catch (err) {
      this.emit('error', new Error('Failed to parse ws2 message: ' + str));
      return;
    }

    this.emit('message', msg);

    const type = String(msg.type || '').toUpperCase();

    // VSCP event
    if (('E' === type) || ('EVENT' === type)) {
      try {
        this.emit('event', ws2ObjToEvent(msg.event || {}));
      } catch (err) {
        this.emit('error', err);
      }
      return;
    }

    if (('+' !== type) && ('-' !== type)) {
      debuglog('Unknown ws2 message type: ' + type);
      return;
    }

    const command = String(msg.command || '').toUpperCase();

    // Authentication challenge:
    // {"type":"+", "args":["AUTH0", "sid"]}
    if (('+' === type) && Array.isArray(msg.args) &&
        ('AUTH0' === String(msg.args[0]).toUpperCase())) {
      this.sid = msg.args[1] || '';
      this.emit('challenge', this.sid);

      // Part of the connect sequence: authenticate automatically
      if (this._connPending && this._connPending.authenticate &&
          !this.authenticated) {
        this.auth().catch((err) => {
          if (this._connPending) {
            this._connPending.reject(err);
          }
        });
      }
      return;
    }

    // CHALLENGE reply carries the sid in args
    if (('+' === type) && ('CHALLENGE' === command) && msg.args &&
        ('string' === typeof msg.args.sid)) {
      this.sid = msg.args.sid;
      this.emit('challenge', this.sid);
    }

    // Authentication reply
    if ('AUTH' === command) {
      if ('+' === type) {
        this.authenticated = true;
        this.emit('auth');
        this._resolveReply(type, command, msg);
        if (this._connPending) {
          this._connPending.resolve();
        }
      } else {
        this._resolveReply(type, command, msg);
        if (this._connPending && this._connPending.authenticate) {
          this._connPending.reject(new Error(
              'Authentication failed: ' + (msg.errstr || 'Not authorised') +
              ' (' + (msg.errcode || 0) + ')'));
        }
      }
      return;
    }

    if (!this._resolveReply(type, command, msg)) {
      debuglog('Unexpected reply: ' + str);
    }
  }

  /**
   * Try to resolve/reject the pending command at the head of the
   * queue with the received reply.
   *
   * @private
   * @param {string} type    - '+' or '-'
   * @param {string} command - Reply command
   * @param {object} msg     - Parsed reply object.
   * @return {boolean} True if a pending command was finished.
   */
  _resolveReply(type, command, msg) {
    if (0 === this._pending.length) {
      return false;
    }

    const pending = this._pending[0];
    const aliases = replyAliases[pending.command] || [pending.command];

    if (-1 === aliases.indexOf(command)) {
      return false;
    }

    this._pending.shift();
    clearTimeout(pending.timer);

    if ('+' === type) {
      pending.resolve({
        command: command,
        args: ('undefined' !== typeof msg.args) ? msg.args : null,
        msg: msg
      });
    } else {
      const errCode = parseInt(msg.errcode) || 0;
      const errStr = msg.errstr || 'Unknown error';
      const err = new Error(
          'Command ' + pending.command + ' failed: ' + errStr + ' (' +
          errCode + ')');
      err.errCode = errCode;
      err.errStr = errStr;
      pending.reject(err);
    }

    return true;
  }

  /**
   * Send a ws2 JSON message.
   * @param {object} obj - Object to send (will be JSON encoded).
   */
  send(obj) {
    if (!this.isConnected()) {
      throw new Error('Not connected.');
    }
    const json = JSON.stringify(obj);
    debuglog('TX: ' + json);
    this.ws.send(json);
  }

  /**
   * Send a command object and wait for its +/- reply.
   *
   * @param {string} command      - Command ('NOOP', 'OPEN', ...).
   * @param {object} [args]       - Command arguments or null.
   * @param {number} [timeout]    - Reply timeout in milliseconds.
   * @param {object} [rawMessage] - Optional full message to send
   *     instead of the generated command object (used to send
   *     event frames).
   * @return {Promise} Resolves with {command, args, msg} on a
   *     positive reply, rejects with an Error that carries
   *     errCode/errStr on a negative reply.
   */
  sendCommand(command, args, timeout, rawMessage) {
    return new Promise((resolve, reject) => {
      if (!this.isConnected()) {
        reject(new Error('Not connected.'));
        return;
      }

      command = command.toUpperCase();

      const obj = rawMessage || {
        type: 'CMD',
        command: command,
        args: args || null
      };

      const pending = {
        command: command,
        resolve: resolve,
        reject: reject,
        timer: setTimeout(() => {
          const idx = this._pending.indexOf(pending);
          if (-1 !== idx) {
            this._pending.splice(idx, 1);
          }
          reject(new Error('Command timeout: ' + command));
        }, timeout || this.timeout)
      };

      this._pending.push(pending);
      this.send(obj);
    });
  }

  /**
   * Authenticate using the sid from the last AUTH0 challenge.
   *
   * Normally this is done automatically by connect() but the
   * method can be used together with challenge() for manual
   * authentication.
   *
   * @param {object} [options]
   * @param {string} [options.username] - Username.
   * @param {string} [options.password] - Password.
   * @param {string} [options.vscpkey]  - Shared secret key (hex).
   * @param {string} [options.sid]      - Session id (hex). Defaults
   *     to the sid from the last challenge.
   * @return {Promise}
   */
  auth(options) {
    options = options || {};

    const username = options.username || this.username;
    const password = options.password || this.password;
    const vscpkey = options.vscpkey || this.vscpkey;
    const sid = options.sid || this.sid;

    if (!sid) {
      return Promise.reject(
          new Error('No session id (sid). Use challenge() first.'));
    }

    let cryptoStr;
    try {
      cryptoStr = encryptCredentials(username, password, vscpkey, sid);
    } catch (err) {
      return Promise.reject(err);
    }

    return this.sendCommand('AUTH', {iv: sid, crypto: cryptoStr});
  }

  /**
   * Send a NOOP command.
   * @return {Promise}
   */
  noop() {
    return this.sendCommand('NOOP');
  }

  /**
   * Request a new authentication challenge (sid).
   * @return {Promise} Resolves with the new sid as a string.
   */
  challenge() {
    return this.sendCommand('CHALLENGE').then(() => {
      return this.sid;
    });
  }

  /**
   * Get the ws2 protocol version of the server.
   * @return {Promise} Resolves with the version string.
   */
  version() {
    return this.sendCommand('VERSION').then((reply) => {
      return (reply.args && reply.args.version) ? reply.args.version :
                                                  reply.args;
    });
  }

  /**
   * Get copyright information for the remote firmware/software.
   * @return {Promise} Resolves with the copyright string.
   */
  copyright() {
    return this.sendCommand('COPYRIGHT').then((reply) => {
      return (reply.args && reply.args.copyright) ? reply.args.copyright :
                                                    reply.args;
    });
  }

  /**
   * Open the communication channel. After this call incoming
   * events are delivered through the 'event' emitter event.
   * @return {Promise}
   */
  open() {
    return this.sendCommand('OPEN');
  }

  /**
   * Close the communication channel. Events are still queued on
   * the server side and delivered when the channel is opened
   * again.
   * @return {Promise}
   */
  close() {
    return this.sendCommand('CLOSE');
  }

  /**
   * Clear the server side input queue.
   * @return {Promise}
   */
  clearQueue() {
    return this.sendCommand('CLRQ');
  }

  /**
   * Set filter/mask for incoming events.
   *
   * @param {object} filter - Filter definitions. All fields are
   *     optional and default to zero/all zero GUID.
   * @param {number} [filter.filterPriority=0]
   * @param {number} [filter.filterClass=0]
   * @param {number} [filter.filterType=0]
   * @param {string} [filter.filterGuid='00:...:00']
   * @param {number} [filter.maskPriority=0]
   * @param {number} [filter.maskClass=0]
   * @param {number} [filter.maskType=0]
   * @param {string} [filter.maskGuid='00:...:00']
   * @return {Promise}
   */
  setFilter(filter) {
    const zeroGuid = '00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00';
    filter = filter || {};

    return this.sendCommand('SETFILTER', {
      filter_priority: filter.filterPriority || 0,
      filter_class: filter.filterClass || 0,
      filter_type: filter.filterType || 0,
      filter_guid: filter.filterGuid || zeroGuid,
      mask_priority: filter.maskPriority || 0,
      mask_class: filter.maskClass || 0,
      mask_type: filter.maskType || 0,
      mask_guid: filter.maskGuid || zeroGuid
    });
  }

  /**
   * Send a VSCP event.
   *
   * @param {(vscp.Event|object|string)} event - Event to send.
   *     Can be a vscp.Event object, an options object accepted by
   *     the vscp.Event constructor or an event on string form
   *     ("head,class,type,obid,datetime,timestamp,guid,data...").
   * @return {Promise}
   */
  sendEvent(event) {
    let ev;

    if (event instanceof vscp.Event) {
      ev = event;
    } else {
      try {
        ev = new vscp.Event(event);
        if (('object' === typeof event) && event.note) {
          ev.note = event.note;
        }
      } catch (err) {
        return Promise.reject(err);
      }
    }

    return this.sendCommand('EVENT', null, undefined, {
      type: 'EVENT',
      event: eventToWs2Obj(ev, this.legacyEventKeys)
    });
  }

  /**
   * Add a listener for received VSCP events. Same as
   * on('event', listener) and provided for compatibility with
   * node-vscp-tcp.
   * @param {function} eventListener - Listener function.
   */
  addEventListener(eventListener) {
    if ('function' !== typeof eventListener) {
      throw new Error('Event listener is not a function!');
    }
    this.on('event', eventListener);
  }

  /**
   * Remove a listener added with addEventListener.
   * @param {function} eventListener - Listener function.
   */
  removeEventListener(eventListener) {
    this.removeListener('event', eventListener);
  }
}

module.exports = Client;
module.exports.Client = Client;
module.exports.encryptCredentials = encryptCredentials;
module.exports.eventToWs2Obj = eventToWs2Obj;
module.exports.ws2ObjToEvent = ws2ObjToEvent;
module.exports.errorCodes = errorCodes;
