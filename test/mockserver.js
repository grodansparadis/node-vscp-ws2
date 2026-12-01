// Mock ws2 websocket server used by the unit tests.
//
// Implements a small subset of the VSCP ws2 websocket protocol
// as described in https://docs.vscp.org and implemented by
// vscpl2drv-websocksrv.

'use strict';

const crypto = require('crypto');
const WebSocket = require('ws');

const VSCPKEY = '2DBB079A38985AF00EBEEFE22F9FFA0E';
const USERNAME = 'admin';
const PASSWORD = 'secret';

/**
 * Decrypt the AUTH crypto argument and return the credential
 * string ("username:password").
 */
function decryptCredentials(cryptoHex, sidHex) {
  const key = Buffer.from(VSCPKEY, 'hex');
  const iv = Buffer.from(sidHex, 'hex');
  const decipher = crypto.createDecipheriv('aes-128-cbc', key, iv);
  decipher.setAutoPadding(false);
  const decrypted = Buffer.concat([
    decipher.update(Buffer.from(cryptoHex, 'hex')),
    decipher.final()
  ]);
  // Strip zero padding
  let end = decrypted.length;
  while (end > 0 && 0 === decrypted[end - 1]) {
    end--;
  }
  return decrypted.slice(0, end).toString('utf8');
}

function positive(command, args) {
  return JSON.stringify({
    type: '+',
    command: command,
    args: ('undefined' !== typeof args) ? args : null
  });
}

function negative(command, errcode, errstr) {
  return JSON.stringify(
      {type: '-', command: command, errcode: errcode, errstr: errstr});
}

/**
 * Start a mock ws2 server on an ephemeral port.
 * @return {Promise} Resolves with {server, port}.
 */
function start() {
  return new Promise((resolve) => {
    const server = new WebSocket.Server({port: 0}, () => {
      resolve({server: server, port: server.address().port});
    });

    server.on('connection', (ws) => {
      const sid = crypto.randomBytes(16).toString('hex').toUpperCase();
      let authenticated = false;

      // Authentication challenge
      ws.send(JSON.stringify({type: '+', args: ['AUTH0', sid]}));

      ws.on('message', (data) => {
        let msg;
        try {
          msg = JSON.parse(data.toString('utf8'));
        } catch (err) {
          ws.send(negative('', 8, 'Parse error, invalid format'));
          return;
        }

        const type = String(msg.type || '').toUpperCase();

        if (('C' === type) || ('CMD' === type) || ('COMMAND' === type)) {
          const cmd = String(msg.command || '').toUpperCase();
          const args = msg.args || {};

          switch (cmd) {
            case 'NOOP':
              ws.send(positive('NOOP'));
              break;

            case 'CHALLENGE':
              ws.send(positive('CHALLENGE', {sid: sid}));
              break;

            case 'AUTH': {
              let credentials = '';
              try {
                credentials = decryptCredentials(args.crypto, args.iv);
              } catch (err) {
                ws.send(negative('AUTH', 1, 'Syntax error'));
                return;
              }
              if ((USERNAME + ':' + PASSWORD) === credentials) {
                authenticated = true;
                ws.send(positive('AUTH'));
              } else {
                ws.send(negative('AUTH', 5, 'Not authorised'));
              }
              break;
            }

            case 'VERSION':
              ws.send(positive('VERSION', {version: '1.0.0-0'}));
              break;

            case 'COPYRIGHT':
              ws.send(positive(
                  'COPYRIGHT',
                  {copyright: 'Copyright (C) 2026 Grodans Paradis AB'}));
              break;

            case 'OPEN':
              if (!authenticated) {
                ws.send(negative('OPEN', 5, 'Not authorised'));
              } else {
                ws.send(positive('OPEN'));
              }
              break;

            case 'CLOSE':
              ws.send(positive('CLOSE'));
              break;

            case 'CLRQ':
            case 'CLRQUEUE':
              ws.send(positive('CLRQ'));
              break;

            case 'SF':
            case 'SETFILTER':
              if (msg.args && Object.keys(msg.args).length) {
                ws.send(positive('SF'));
              } else {
                ws.send(negative('SF', 1, 'Syntax error'));
              }
              break;

            default:
              ws.send(negative(cmd, 2, 'Unknown command'));
              break;
          }
        } else if (('E' === type) || ('EVENT' === type)) {
          if (!authenticated) {
            ws.send(negative('EVENT', 6, 'Not authorized to send events'));
            return;
          }
          ws.send(positive('EVENT'));
          // Echo the event back to the client
          ws.send(JSON.stringify({type: 'EVENT', event: msg.event}));
        } else {
          ws.send(negative('', 9, 'Unknown ws2 message type'));
        }
      });
    });
  });
}

module.exports = {
  start: start,
  VSCPKEY: VSCPKEY,
  USERNAME: USERNAME,
  PASSWORD: PASSWORD
};
