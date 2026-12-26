import assert from 'node:assert/strict';
import fs from 'node:fs';
import http2 from 'node:http2';
import { Duplex } from 'node:stream';

assert.notEqual(process.getuid(), 0, 'container must run rootless');
const status = fs.readFileSync('/proc/self/status', 'utf8');
assert.match(status, /^CapEff:\s+0+$/m, 'container must drop all capabilities');
assert.match(status, /^NoNewPrivs:\s+1$/m, 'container must set no-new-privileges');
assert.deepEqual(fs.readdirSync('/sys/class/net'), ['lo'], 'container network must be isolated');
for (const [file, expected] of [['memory.max', '536870912'], ['pids.max', '64'], ['cpu.max', '100000 100000']]) {
  assert.equal(fs.readFileSync('/sys/fs/cgroup/' + file, 'utf8').trim(), expected, file);
}
assert.throws(() => fs.writeFileSync('/restricted/isolation-probe', 'x'), { code: 'EROFS' });
assert.equal(process.env.H2_ISOLATION_MARKER, 'p2-h2-marker-ok');

class StdioDuplex extends Duplex {
  constructor() {
    super({ allowHalfOpen: true });
    process.stdin.on('data', (chunk) => {
      if (!this.push(chunk)) process.stdin.pause();
    });
    process.stdin.on('end', () => this.push(null));
    process.stdin.on('error', (err) => this.destroy(err));
  }
  _read() { process.stdin.resume(); }
  _write(chunk, enc, cb) { process.stdout.write(chunk, cb); }
  _final(cb) { cb(); }
  _destroy(err, cb) { cb(err); }
  setNoDelay() { return this; }
  setTimeout() { return this; }
  setKeepAlive() { return this; }
  ref() { return this; }
  unref() { return this; }
}

const conn = new StdioDuplex();
const server = http2.createServer({
  settings: {
    maxConcurrentStreams: 100,
    maxHeaderListSize: 65536,
    maxFrameSize: 16384,
    initialWindowSize: 65535,
  },
});

function validBase64Header(value) {
  if (typeof value !== 'string' || !value.startsWith('=?base64?') || !value.endsWith('?=')) {
    return false;
  }
  const payload = value.slice('=?base64?'.length, -2);
  if (payload.length === 0) return false;
  const decoded = Buffer.from(payload, 'base64');
  return decoded.length > 0 && decoded.toString('base64') === payload;
}

function respondJSON(stream, status, body) {
  stream.respond({ ':status': status, 'content-type': 'application/json' });
  stream.end(JSON.stringify(body));
}

server.on('stream', (stream, headers) => {
  const chunks = [];
  stream.on('data', (chunk) => chunks.push(chunk));
  stream.on('end', () => {
    let envelope;
    try {
      envelope = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    } catch {
      respondJSON(stream, 400, { jsonrpc: '2.0', id: 1, error: { code: -32700, message: 'parse error' } });
      return;
    }
    const method = typeof envelope?.method === 'string' ? envelope.method : '';
    const params = envelope?.params && typeof envelope.params === 'object' ? envelope.params : {};
    const rejectHeader = () => respondJSON(stream, 400, {
      jsonrpc: '2.0',
      id: envelope?.id ?? 1,
      error: { code: -32020, message: 'header mismatch' },
    });
    if (headers['mcp-protocol-version'] !== '2027-draft' || headers['mcp-method'] !== method) {
      rejectHeader();
      return;
    }
    if (method === 'tools/call' && headers['mcp-name'] !== params.name) {
      rejectHeader();
      return;
    }
    for (const [key, value] of Object.entries(headers)) {
      if (key.toLowerCase().startsWith('mcp-param-') && !validBase64Header(value)) {
        rejectHeader();
        return;
      }
    }
    switch (method) {
      case 'server/discover':
        respondJSON(stream, 200, {
          jsonrpc: '2.0',
          id: envelope.id ?? 1,
          result: { protocolVersion: '2027-draft', capabilities: {} },
        });
        break;
      case 'tools/list':
        respondJSON(stream, 200, { jsonrpc: '2.0', id: envelope.id ?? 1, result: { tools: [] } });
        break;
      case 'resources/templates/list':
        respondJSON(stream, 200, { jsonrpc: '2.0', id: envelope.id ?? 1, result: { resourceTemplates: [] } });
        break;
      case 'prompts/list':
        respondJSON(stream, 200, { jsonrpc: '2.0', id: envelope.id ?? 1, result: { prompts: [] } });
        break;
      case 'resources/list':
        respondJSON(stream, 200, { jsonrpc: '2.0', id: envelope.id ?? 1, result: { resources: [] } });
        break;
      default:
        respondJSON(stream, 200, { jsonrpc: '2.0', id: envelope.id ?? 1, error: { code: -32601, message: 'method not found' } });
        break;
    }
  });
});

server.emit('connection', conn);
