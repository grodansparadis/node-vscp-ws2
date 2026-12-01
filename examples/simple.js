// Simple node-vscp-ws2 example
//
// Connects to a VSCP server/node exporting the ws2 websocket
// interface, authenticates, opens the channel, sends an event
// and prints incoming events.
//
// Set connection parameters in the environment or edit below:
//
//   VSCP_HOST     - server host (default: localhost)
//   VSCP_PORT     - server port (default: 8884)
//   VSCP_USERNAME - username (default: admin)
//   VSCP_PASSWORD - password (default: secret)
//   VSCP_KEY_HEX  - shared secret key as 32 char hex string

'use strict';

const vscp = require('node-vscp');
const Client = require('../src/vscpws2.js'); // require('node-vscp-ws2')

const client = new Client({
  host: process.env.VSCP_HOST || 'localhost',
  port: parseInt(process.env.VSCP_PORT) || 8884,
  username: process.env.VSCP_USERNAME || 'admin',
  password: process.env.VSCP_PASSWORD || 'secret',
  vscpkey: process.env.VSCP_KEY_HEX || '2DBB079A38985AF00EBEEFE22F9FFA0E'
});

// Print incoming events
client.on('event', (ev) => {
  console.log('Event: class=' + ev.vscpclass + ' type=' + ev.vscptype +
              ' guid=' + ev.guid + ' data=[' + ev.data + ']');
});

client.on('error', (err) => {
  console.error('Error: ' + err.message);
});

async function main() {
  // Connect and authenticate
  await client.connect();
  console.log('Authenticated');

  // Some housekeeping commands
  console.log('Server ws2 protocol version:', await client.version());
  console.log('Copyright:', await client.copyright());

  // Open the channel to start receiving events
  await client.open();
  console.log('Channel open - waiting for events...');

  // Send a test event (CLASS1.CONTROL, TurnOn)
  await client.sendEvent(new vscp.Event({
    vscpclass: 30,
    vscptype: 5,
    guid: 'FF:FF:FF:FF:FF:FF:FF:F5:00:00:00:00:00:02:00:00',
    data: [0, 0, 0]
  }));
  console.log('Event sent');

  // Receive events for ten seconds, then disconnect
  await new Promise((resolve) => setTimeout(resolve, 10000));

  await client.close();
  await client.disconnect();
  console.log('Done');
}

main().catch((err) => {
  console.error('Failed: ' + err.message);
  process.exit(1);
});
