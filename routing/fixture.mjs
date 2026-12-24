import dgram from 'node:dgram';
import http from 'node:http';
import { isIPv4 } from 'node:net';

const dns = dgram.createSocket('udp4');
function addressRecord(ip) {
  if (!isIPv4(ip)) throw new Error('The DNS fixture needs an IPv4 address');
  // Compressed question name, A/IN, TTL 60, and a four-byte IPv4 answer.
  return Buffer.from([
    0xc0,
    0x0c,
    0,
    1,
    0,
    1,
    0,
    0,
    0,
    60,
    0,
    4,
    ...ip.split('.').map(Number),
  ]);
}

const answer = addressRecord(process.env.FIXTURE_IP);
const mixedAnswer = addressRecord(process.env.MIXED_ANSWER_IP);
dns.on('message', (query, remote) => {
  if (query.length < 17 || query.readUInt16BE(4) !== 1) return;
  const end = query.indexOf(0, 12) + 5;
  if (end < 17 || end > query.length) return;
  const question = query.subarray(0, end);
  const isA = query.readUInt16BE(end - 4) === 1;
  const reply = Buffer.from(question);
  reply.writeUInt16BE(0x8180, 2);
  const name = [];
  for (let cursor = 12; query[cursor];) {
    const length = query[cursor++];
    name.push(query.toString('ascii', cursor, cursor + length));
    cursor += length;
  }
  const multiple = name.join('.') === 'mixed.by';
  const answers = !isA ? [] : multiple ? [answer, mixedAnswer] : [answer];
  reply.writeUInt16BE(answers.length, 6);
  reply.writeUInt16BE(0, 8);
  reply.writeUInt16BE(0, 10);
  dns.send(Buffer.concat([reply, ...answers]), remote.port, remote.address);
});
dns.bind(53);
for (const port of [80, 8080]) {
  http
    .createServer((req, res) => {
      res.end(req.socket.remoteAddress?.replace(/^::ffff:/, '') ?? '');
    })
    .listen(port, '0.0.0.0');
}

const udp = dgram.createSocket('udp4');
udp.on('message', (_message, remote) => {
  udp.send(remote.address, remote.port, remote.address);
});
udp.bind(80);
