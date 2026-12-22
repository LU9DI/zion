// Minimal RFC 6455 WebSocket codec (zero dependencies).
// Server side: client frames MUST be masked; control frames are not
// fragmented and carry <=125 bytes; reassembled messages are bounded by
// maxMessageBytes. One WS message = one Zion signed envelope (JSON text,
// no trailing newline; the TCP transport adds the newline framing).
import { createHash, randomBytes } from 'node:crypto';
import { MAX_FRAME_BYTES } from './core.mjs';

const GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
export const wsAcceptKey = (key) => createHash('sha1').update(key + GUID).digest('base64');

export const OP = { CONT: 0, TEXT: 1, BINARY: 2, CLOSE: 8, PING: 9, PONG: 10 };

export function encodeFrame(payload, { opcode = OP.TEXT, mask = false, fin = true } = {}) {
  const data = Buffer.isBuffer(payload) ? payload : Buffer.from(String(payload));
  const len = data.length;
  const headerLen = len < 126 ? 2 : len < 65536 ? 4 : 10;
  const maskLen = mask ? 4 : 0;
  const frame = Buffer.alloc(headerLen + maskLen + len);
  frame[0] = (fin ? 0x80 : 0) | opcode;
  const maskBit = mask ? 0x80 : 0;
  if (len < 126) frame[1] = maskBit | len;
  else if (len < 65536) { frame[1] = maskBit | 126; frame.writeUInt16BE(len, 2); }
  else { frame[1] = maskBit | 127; frame.writeBigUInt64BE(BigInt(len), 2); }
  if (mask) {
    const key = randomBytes(4);
    key.copy(frame, headerLen);
    for (let i = 0; i < len; i++) frame[headerLen + 4 + i] = data[i] ^ key[i % 4];
  } else {
    data.copy(frame, headerLen);
  }
  return frame;
}

/**
 * Incremental frame parser. push(chunk) returns events:
 * {kind:'message',data:Buffer} {kind:'ping'|'pong',data} {kind:'close'}
 * Throws on protocol violations; caller closes the connection.
 */
export class WsParser {
  constructor({ expectMasked = true, maxMessageBytes = MAX_FRAME_BYTES } = {}) {
    this.expectMasked = expectMasked;
    this.maxMessageBytes = maxMessageBytes;
    this.buffer = Buffer.alloc(0);
    this.fragments = [];
    this.fragmentBytes = 0;
    this.fragmentOpcode = null;
  }

  push(chunk) {
    this.buffer = Buffer.concat([this.buffer, chunk]);
    const events = [];
    for (;;) {
      const frame = this.#tryParseFrame();
      if (!frame) break;
      const { fin, opcode, data } = frame;
      if (opcode >= 8) {
        if (!fin || data.length > 125) throw new Error('invalid control frame');
        if (opcode === OP.CLOSE) events.push({ kind: 'close', data });
        else if (opcode === OP.PING) events.push({ kind: 'ping', data });
        else if (opcode === OP.PONG) events.push({ kind: 'pong', data });
        else throw new Error('unknown control opcode');
        continue;
      }
      if (opcode === OP.CONT) {
        if (this.fragmentOpcode === null) throw new Error('continuation without start');
      } else if (opcode === OP.TEXT || opcode === OP.BINARY) {
        if (this.fragmentOpcode !== null) throw new Error('new message during fragmentation');
        this.fragmentOpcode = opcode;
      } else {
        throw new Error('unknown opcode');
      }
      this.fragments.push(data);
      this.fragmentBytes += data.length;
      if (this.fragmentBytes > this.maxMessageBytes) throw new Error('message too large');
      if (fin) {
        events.push({ kind: 'message', data: Buffer.concat(this.fragments) });
        this.fragments = []; this.fragmentBytes = 0; this.fragmentOpcode = null;
      }
    }
    return events;
  }

  #tryParseFrame() {
    const buf = this.buffer;
    if (buf.length < 2) return null;
    const fin = (buf[0] & 0x80) !== 0;
    const rsv = buf[0] & 0x70;
    if (rsv) throw new Error('RSV bits set without extension');
    const opcode = buf[0] & 0x0f;
    const masked = (buf[1] & 0x80) !== 0;
    if (this.expectMasked && !masked) throw new Error('client frame not masked');
    let len = buf[1] & 0x7f;
    let offset = 2;
    if (len === 126) {
      if (buf.length < offset + 2) return null;
      len = buf.readUInt16BE(offset); offset += 2;
    } else if (len === 127) {
      if (buf.length < offset + 8) return null;
      const big = buf.readBigUInt64BE(offset); offset += 8;
      if (big > BigInt(this.maxMessageBytes)) throw new Error('message too large');
      len = Number(big);
    }
    if (len > this.maxMessageBytes && opcode < 8) throw new Error('message too large');
    let maskKey = null;
    if (masked) {
      if (buf.length < offset + 4) return null;
      maskKey = buf.subarray(offset, offset + 4); offset += 4;
    }
    if (buf.length < offset + len) return null;
    let data = buf.subarray(offset, offset + len);
    if (masked) {
      data = Buffer.from(data);
      for (let i = 0; i < data.length; i++) data[i] ^= maskKey[i % 4];
    } else {
      data = Buffer.from(data);
    }
    this.buffer = buf.subarray(offset + len);
    return { fin, opcode, data };
  }
}
