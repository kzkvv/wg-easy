import dgram from 'node:dgram';
import http from 'node:http';

const dns = dgram.createSocket('udp4');
const ip = [172, 29, 219, 4];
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
  reply.writeUInt16BE(isA ? (multiple ? 2 : 1) : 0, 6);
  reply.writeUInt16BE(0, 8);
  reply.writeUInt16BE(0, 10);
  const answer = Buffer.from([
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
    ...ip,
  ]);
  const addresses = [answer];
  if (multiple) {
    // The second address is outside the allowlist. It must not be a dial candidate.
    const extra = Buffer.from(answer);
    extra[extra.length - 1] = 250;
    addresses.push(extra);
  }
  dns.send(
    isA ? Buffer.concat([reply, ...addresses]) : reply,
    remote.port,
    remote.address
  );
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
