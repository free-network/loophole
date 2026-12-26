// Direct wasm harness for Freenet contracts built with freenet-stdlib 0.8.x.
// Set BOARD_WASM=/path/to/contract.wasm (any contract with the 4 exports).
// CLI: node wasm_harness.mjs <validate|update|summarize|delta> params.bin state.bin [in2.bin]
// Batch: node wasm_harness.mjs batch cases.json   (each: {fn,params,state,extra} hex strings)
// Prints {kind,size,hex}: kind = ContractInterfaceResult kind, hex = bincode payload.
import fs from 'node:fs';
const wasmPath = process.env.BOARD_WASM || '/home/maciej/freenet-rev/target-contract/site/contracts/calliope_board.wasm';
const mod = new WebAssembly.Module(fs.readFileSync(wasmPath));
const inst = new WebAssembly.Instance(mod, {
  freenet_contract_io: { __frnt__fill_buffer: () => 0 },
  freenet_time: { __frnt__time__utc_now: () => {} },
});
const ex = inst.exports;
const dv = () => new DataView(ex.memory.buffer);
const u8 = () => new Uint8Array(ex.memory.buffer);
function allocBuf(bytes) {
  const b = Number(ex.__frnt__initiate_buffer(bytes.length + 64));
  const d = dv();
  const start = Number(d.getBigInt64(b, true));
  const cap = d.getUint32(b + 8, true);
  if (bytes.length + 4 > cap) throw new Error('cap too small');
  d.setUint32(start, bytes.length, true);
  u8().set(bytes, start + 4);
  const lr = Number(d.getBigInt64(b + 16, true));
  const lw = Number(d.getBigInt64(b + 24, true));
  d.setUint32(lr, 0, true);
  d.setUint32(lw, 4 + bytes.length, true);
  return b;
}
const FN = { validate: 'validate_state', update: 'update_state', summarize: 'summarize_state', delta: 'get_state_delta' };
const NARGS = { validate_state: 3, update_state: 3, summarize_state: 2, get_state_delta: 3 };
function run(mode, p, s, e) {
  const name = FN[mode] || mode;
  // validate_state's 3rd arg is bincode(RelatedContracts) = empty HashMap = u64 0
  if (name === 'validate_state' && e.length === 0) e = Buffer.alloc(8);
  const bufs = [allocBuf(p), allocBuf(s), allocBuf(e)];
  while (bufs.length < NARGS[name]) bufs.push(allocBuf(Buffer.alloc(0)));
  const r = Number(ex[name](...bufs.slice(0, NARGS[name]).map(x => BigInt(x))));
  const d = dv();
  const ptr = Number(d.getBigInt64(r, true));
  const kind = d.getUint32(r + 8, true);
  const size = d.getUint32(r + 12, true);
  return { kind, size, hex: Buffer.from(u8().slice(ptr, ptr + size)).toString('hex') };
}
if (process.argv[2] === 'batch') {
  const cases = JSON.parse(fs.readFileSync(process.argv[3], 'utf8'));
  const out = cases.map(c => {
    try { return run(c.fn, Buffer.from(c.params || '', 'hex'), Buffer.from(c.state || '', 'hex'), Buffer.from(c.extra || '', 'hex')); }
    catch (err) { return { error: String(err && err.message || err) }; }
  });
  console.log(JSON.stringify(out));
} else {
  const [,, mode, paramsPath, statePath, extraPath] = process.argv;
  const out = run(mode, fs.readFileSync(paramsPath), fs.readFileSync(statePath),
    extraPath ? fs.readFileSync(extraPath) : Buffer.alloc(0));
  console.log(JSON.stringify({ fn: FN[mode] || mode, ...out }));
}
