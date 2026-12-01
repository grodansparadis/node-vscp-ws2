// Unit tests for node-vscp-ws2
//
// The tests run against a local mock ws2 server (see
// mockserver.js) so no real VSCP server is needed.

'use strict';

const assert = require('assert');
const vscp = require('node-vscp');
const Client = require('../src/vscpws2.js');
const mockserver = require('./mockserver.js');

describe('encryptCredentials', function() {
  it('should encrypt credentials with AES-128-CBC and zero padding',
     function() {
       const result = Client.encryptCredentials(
           'admin', 'secret', '2DBB079A38985AF00EBEEFE22F9FFA0E',
           '000102030405060708090A0B0C0D0E0F');
       assert.strictEqual(result, '7D72DF617991191FDCA64D3EB343010F');
     });
});

describe('event conversion', function() {
  it('should convert a vscp.Event to a ws2 event object', function() {
    const ev = new vscp.Event({
      vscpclass: 10,
      vscptype: 6,
      obid: 11,
      guid: 'FF:FF:FF:FF:FF:FF:FF:F5:00:00:00:00:00:02:00:00',
      timestamp_ns: 1234n,
      data: [1, 2, 3]
    });

    const obj = Client.eventToWs2Obj(ev);
    assert.strictEqual(obj.class, 10);
    assert.strictEqual(obj.type, 6);
    assert.strictEqual(obj.obid, 11);
    assert.strictEqual(obj.timestamp_ns, '0x4d2');
    assert.strictEqual(
        obj.guid, 'FF:FF:FF:FF:FF:FF:FF:F5:00:00:00:00:00:02:00:00');
    assert.deepStrictEqual(obj.data, [1, 2, 3]);
  });

  it('should convert a vscp.Event to legacy ws2 key names', function() {
    const ev = new vscp.Event({vscpclass: 20, vscptype: 3, data: [9]});
    const obj = Client.eventToWs2Obj(ev, true);
    assert.strictEqual(obj.vscpClass, 20);
    assert.strictEqual(obj.vscpType, 3);
    assert.deepStrictEqual(obj.vscpData, [9]);
    assert.ok('string' === typeof obj.vscpDateTime);
  });

  it('should always send timestamp_ns, also with legacy key names',
     function() {
       const ev = new vscp.Event(
           {vscpclass: 20, vscptype: 3, timestamp_ns: 1796083200123456789n});
       const obj = Client.eventToWs2Obj(ev, true);
       assert.strictEqual(obj.timestamp_ns, '0x18ecf8278a67cd15');
     });

  it('should keep the precision of a numeric timestamp_ns', function() {
    const client = new Client();
    let got = null;
    client.on('event', (ev) => {
      got = ev;
    });
    client._onMessage(
        '{"type":"E","event":{"head":0,"obid":0,' +
        '"timestamp_ns":1796083200123456789,"class":10,"type":6,' +
        '"guid":"FF:FF:FF:FF:FF:FF:FF:F5:00:00:00:00:00:02:00:00",' +
        '"data":[1,2,3]}}');
    assert.ok(got);
    assert.strictEqual(got.timestamp_ns, 1796083200123456789n);
    assert.strictEqual(got.vscpclass, 10);
  });

  it('should convert a modern ws2 event object to a vscp.Event', function() {
    const ev = Client.ws2ObjToEvent({
      head: 0,
      obid: 5,
      timestamp_ns: '0x10',
      class: 20,
      type: 3,
      guid: 'FF:FF:FF:FF:FF:FF:FF:F5:00:00:00:00:00:05:00:00',
      data: [15, 14, 13],
      note: 'A note'
    });

    assert.ok(ev instanceof vscp.Event);
    assert.strictEqual(ev.vscpclass, 20);
    assert.strictEqual(ev.vscptype, 3);
    assert.strictEqual(ev.obid, 5);
    assert.strictEqual(ev.timestamp_ns, 16n);
    assert.deepStrictEqual(ev.data, [15, 14, 13]);
    assert.strictEqual(ev.note, 'A note');
  });

  it('should convert a legacy ws2 event object to a vscp.Event', function() {
    const ev = Client.ws2ObjToEvent({
      vscpHead: 0,
      vscpObId: 5,
      vscpDateTime: '2020-01-27T20:47:55Z',
      vscpTimeStamp: 42,
      vscpClass: 20,
      vscpType: 3,
      vscpGuid: 'FF:FF:FF:FF:FF:FF:FF:F5:00:00:00:00:00:05:00:00',
      vscpData: [15, 14, 13]
    });

    assert.strictEqual(ev.vscpclass, 20);
    assert.strictEqual(ev.vscptype, 3);
    assert.strictEqual(
        ev.guid, 'FF:FF:FF:FF:FF:FF:FF:F5:00:00:00:00:00:05:00:00');
    assert.deepStrictEqual(ev.data, [15, 14, 13]);
  });
});

describe('Client', function() {
  let mock = null;

  before(async function() {
    mock = await mockserver.start();
  });

  after(function() {
    mock.server.close();
  });

  function makeClient() {
    return new Client({
      host: 'localhost',
      port: mock.port,
      username: mockserver.USERNAME,
      password: mockserver.PASSWORD,
      vscpkey: mockserver.VSCPKEY,
      timeout: 2000
    });
  }

  it('should connect and authenticate', async function() {
    const client = makeClient();
    await client.connect();
    assert.strictEqual(client.authenticated, true);
    await client.disconnect();
  });

  it('should reject connect on invalid credentials', async function() {
    const client = makeClient();
    await assert.rejects(
        client.connect({password: 'wrong-password'}), /Authentication failed/);
    await client.disconnect();
  });

  it('should handle NOOP, VERSION and COPYRIGHT', async function() {
    const client = makeClient();
    await client.connect();

    const noopReply = await client.noop();
    assert.strictEqual(noopReply.command, 'NOOP');

    const version = await client.version();
    assert.strictEqual(version, '1.0.0-0');

    const copyright = await client.copyright();
    assert.ok(copyright.includes('Grodans Paradis'));

    await client.disconnect();
  });

  it('should open channel, send event and receive the echo',
     async function() {
       const client = makeClient();
       await client.connect();
       await client.open();

       const eventPromise = new Promise((resolve) => {
         client.once('event', resolve);
       });

       await client.sendEvent(new vscp.Event({
         vscpclass: 30,
         vscptype: 5,
         guid: 'FF:FF:FF:FF:FF:FF:FF:F5:00:00:00:00:00:02:00:00',
         data: [1, 2, 3, 4, 5]
       }));

       const rcvEvent = await eventPromise;
       assert.ok(rcvEvent instanceof vscp.Event);
       assert.strictEqual(rcvEvent.vscpclass, 30);
       assert.strictEqual(rcvEvent.vscptype, 5);
       assert.deepStrictEqual(rcvEvent.data, [1, 2, 3, 4, 5]);
       assert.strictEqual(
           rcvEvent.guid, 'FF:FF:FF:FF:FF:FF:FF:F5:00:00:00:00:00:02:00:00');

       await client.close();
       await client.disconnect();
     });

  it('should send events given as plain objects with a note',
     async function() {
       const client = makeClient();
       await client.connect();
       await client.open();

       const eventPromise = new Promise((resolve) => {
         client.once('event', resolve);
       });

       const reply = await client.sendEvent({
         vscpclass: 20,
         vscptype: 3,
         data: [1, 2],
         note: 'Test note'
       });
       assert.strictEqual(reply.command, 'EVENT');

       const rcvEvent = await eventPromise;
       assert.strictEqual(rcvEvent.vscpclass, 20);
       assert.strictEqual(rcvEvent.note, 'Test note');

       await client.disconnect();
     });

  it('should set filter', async function() {
    const client = makeClient();
    await client.connect();

    const reply = await client.setFilter({
      filterClass: 10,
      maskClass: 0xffff
    });
    assert.strictEqual(reply.command, 'SF');

    await client.disconnect();
  });

  it('should clear the input queue', async function() {
    const client = makeClient();
    await client.connect();

    const reply = await client.clearQueue();
    assert.strictEqual(reply.command, 'CLRQ');

    await client.disconnect();
  });

  it('should reject on negative reply with error code', async function() {
    const client = makeClient();
    await client.connect();

    await assert.rejects(client.sendCommand('BOGUS'), (err) => {
      assert.strictEqual(err.errCode, 2);
      assert.ok(err.message.includes('Unknown command'));
      return true;
    });

    await client.disconnect();
  });

  it('should request a new challenge', async function() {
    const client = makeClient();
    await client.connect();

    const sid = await client.challenge();
    assert.ok(/^[0-9A-F]{32}$/.test(sid));

    await client.disconnect();
  });

  it('should connect without authenticating when authenticate=false',
     async function() {
       const client = makeClient();
       await client.connect({authenticate: false});
       assert.strictEqual(client.authenticated, false);
       assert.strictEqual(client.isConnected(), true);

       // Manual authentication
       await new Promise((resolve) => setTimeout(resolve, 50));
       await client.auth();
       assert.strictEqual(client.authenticated, true);

       await client.disconnect();
     });
});
