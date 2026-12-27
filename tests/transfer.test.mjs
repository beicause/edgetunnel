import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { compileFunction } from "node:vm";

// Keep the single-file Workers deployment entry unchanged.
const source = readFileSync(new URL("../_worker.js", import.meta.url), "utf8");
const load = compileFunction(source.replace("export default {", "const worker = {") +
  "\nif (resolveDNS) DoH查询 = resolveDNS;" +
  "\nreturn { 获取拨号配置, 创建DNS转发器, 查询DNS, 转发木马UDP数据, 创建上行写入队列, 创建下行Grain发送器, forwardataTCP, connectStreams };",
  ["WebSocket", "setTimeout", "clearTimeout", "resolveDNS"], { filename: "_worker.js" });
class Socket {
  static OPEN = 1;
  readyState = 1;
  sent = [];
  send(bytes) { this.sent.push(Uint8Array.from(bytes)); }
  close() { this.readyState = 3; }
}
const api = load(Socket, setTimeout, clearTimeout);
const bytes = (...values) => Uint8Array.of(...values);
const frame = id => bytes(0, 12, id, ...Array(11).fill(0));

test("dial settings are isolated and explicit values override CMCC", () => {
  const cmcc = { cf: { country: "CN", asn: 9808 } };
  assert.equal(api.获取拨号配置({}, cmcc).TCP并发拨号数, 1);
  assert.equal(api.获取拨号配置({ TCP_CONCURRENT_DIAL: "3" }, cmcc).TCP并发拨号数, 3);
  assert.deepEqual(api.获取拨号配置({}, {}), { TCP并发拨号数: 1, 预加载拨号上限: 1, 反代并发拨号数: 1, 预加载竞速拨号: false });
});

test("direct dial counts follow distinct preloaded addresses and explicit overrides", async () => {
  const host = "test.invalid", ip = "192.0.2.1", other = "192.0.2.2";
  const preload = { PRELOAD_RACE_DIAL: "true" };
  async function dial(env, ips = [], cf = {}, address = host) {
    const targets = [];
    const worker = load(Socket, setTimeout, clearTimeout, (_, type) =>
      type === "A" ? ips.map(data => ({ type: 1, data })) : []);
    const request = { cf, fetcher: { connect({ hostname }) {
      targets.push(hostname);
      return { opened: Promise.resolve(), close() {} };
    } } };
    const context = { 拨号配置: worker.获取拨号配置(env, request) };
    await worker.forwardataTCP(address, 443, bytes(), new Socket(), null, {}, "", request, context, false, null, true);
    return targets;
  }
  assert.deepEqual(await dial({}), [host]);
  assert.deepEqual(await dial(preload), [host]);
  assert.deepEqual(await dial(preload, [], {}, ip), [ip]);
  assert.deepEqual(await dial(preload, [ip, ip]), [ip]);
  assert.deepEqual(await dial(preload, [ip, ip, other]), [ip, other]);
  assert.deepEqual(await dial(preload, [ip, other], { country: "CN", asn: 9808 }), [ip]);
  assert.deepEqual(await dial({ TCP_CONCURRENT_DIAL: "2" }), [host, host]);
  assert.deepEqual(await dial({ ...preload, TCP_CONCURRENT_DIAL: "1" }, [ip, other]), [ip]);
});

function resolver(reply) {
  const queries = [], closed = [];
  const request = { fetcher: { connect() {
    let upstream;
    return {
      readable: new ReadableStream({ start(c) { upstream = c; } }),
      writable: new WritableStream({ write(query) { queries.push(query); reply(upstream, query); } }),
      close() { closed.push(true); try { upstream.close(); } catch {} }
    };
  } } };
  return { request, queries, closed };
}

test("DNS spans chunks, handles two queries, and finishes before upstream EOF", async () => {
  const { request, queries, closed } = resolver((stream, query) => {
    for (const byte of query) stream.enqueue(bytes(byte));
  });
  const forward = api.创建DNS转发器(request), ws = new Socket();
  await forward(bytes(), ws, bytes(1, 0));
  await forward(bytes(0), ws);
  await forward(frame(7).slice(1, 6), ws);
  assert.equal(queries.length, 0);
  await forward(bytes(...frame(7).slice(6), ...frame(9)), ws);
  assert.deepEqual(queries, [frame(7), frame(9)]);
  assert.deepEqual(ws.sent, [bytes(1, 0, ...frame(7)), frame(9)]);
  assert.equal(closed.length, 2);
});

test("DNS timeout and truncated upstream close the socket", async () => {
  const idle = resolver(() => {});
  await assert.rejects(api.查询DNS(frame(1), idle.request, 10), /timeout/);
  assert.equal(idle.closed.length, 1);
  const short = resolver(s => { s.enqueue(bytes(0, 12, 1)); s.close(); });
  await assert.rejects(api.查询DNS(frame(2), short.request), /Incomplete/);
  assert.equal(short.closed.length, 1);
});

test("failed writes do not replay application bytes on a new socket", async () => {
  let writes = 0, closes = 0, attempts = 0;
  const queue = api.创建上行写入队列({
    获取写入器: () => ({ async write() { if (++writes === 2) throw Error("lost"); } }),
    提交数据: () => attempts++, 关闭连接: () => closes++,
    重试连接: () => assert.fail("unexpected reconnect")
  });
  await queue.写入并等待(bytes(1));
  await assert.rejects(queue.写入并等待(bytes(2)), /lost/);
  assert.equal(queue.写入(bytes(3)), false);
  assert.deepEqual([writes, closes, attempts], [2, 1, 2]);
});

test("direct dial clears timers and never retries an ambiguous first write", async () => {
  const timers = new Set();
  const worker = load(Socket, () => { const id = {}; timers.add(id); return id; }, id => timers.delete(id));
  let connections = 0, writes = 0, closed = 0;
  const request = { fetcher: { connect() {
    connections++;
    return { opened: Promise.resolve(), close() { closed++; },
      writable: new WritableStream({ write() { writes++; throw Error("partial write"); } }) };
  } } };
  await assert.rejects(worker.forwardataTCP("test.invalid", 443, bytes(7), new Socket(), null, {}, "", request), /partial write/);
  assert.deepEqual([connections, writes, closed, timers.size], [1, 1, 1, 0]);
});

test("a silent EOF after the first write closes the session without redial", async () => {
  let connections = 0, writes = 0;
  const ws = new Socket();
  const request = { fetcher: { connect() {
    connections++;
    return { opened: Promise.resolve(), close() {},
      readable: new ReadableStream({ start(c) { c.close(); } }),
      writable: new WritableStream({ write() { writes++; } }) };
  } } };
  const context = { 拨号配置: api.获取拨号配置({ TCP_CONCURRENT_DIAL: 1 }, request) };
  await api.forwardataTCP("test.invalid", 443, bytes(1), ws, null, {}, "", request, context);
  await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual([connections, writes, ws.readyState], [1, 1, 3]);
});

test("Trojan DNS preserves the address and a transaction ID resembling a length", async () => {
  const { request, queries } = resolver((stream, query) => stream.enqueue(query));
  const packet = bytes(1, 1, 1, 1, 1, 0, 53, 0, 12, 13, 10, 0, 10, ...Array(10).fill(0));
  const ws = new Socket(), context = {};
  await api.转发木马UDP数据(packet.slice(0, 15), ws, context, request);
  await api.转发木马UDP数据(packet.slice(15), ws, context, request);
  assert.equal(queries[0].length, 14);
  assert.deepEqual(ws.sent, [packet]);
});

test("a pending flush cannot overwrite a slow bridge send", async () => {
  const started = Promise.withResolvers(), release = Promise.withResolvers();
  const sent = [];
  const bridge = { readyState: 1, async send(view) {
    started.resolve();
    await release.promise;
    sent.push(view);
  } };
  const sender = api.创建下行Grain发送器(bridge);
  await sender.发送(bytes(1, 2));
  const flush = sender.flush();
  await started.promise;
  await sender.发送(bytes(3, 4));
  release.resolve();
  await flush;
  await sender.发送(bytes(5));
  await sender.停止并刷新();
  assert.deepEqual(sent, [bytes(1, 2), bytes(3, 4), bytes(5)]);
});

for (const native of [true, false]) {
  test(`BYOB downlink preserves exact bytes and one header, native=${native}`, async () => {
    const blocks = [1, 2, 31000, 4000, 32768, 65536, 65536, 13, 2].map((size, i) => new Uint8Array(size).fill(i + 1));
    const expected = Buffer.concat([bytes(1, 0), ...blocks]);
    const ws = native ? new Socket() : { readyState: 1, sent: [], send(b) { this.sent.push(b); }, close() {} };
    const readable = new ReadableStream({ type: "bytes", pull(c) {
      const block = blocks.shift();
      const req = c.byobRequest;
      if (!block) { c.close(); req.respond(0); return; }
      req.view.set(block); req.respond(block.length);
    } });
    await api.connectStreams({ readable, close() {} }, ws, bytes(1, 0));
    assert.ok(Buffer.concat(ws.sent).equals(expected));
  });
}
