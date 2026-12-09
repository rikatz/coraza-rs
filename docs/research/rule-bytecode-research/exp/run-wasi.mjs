// Run the experiment's wasm32-wasip1 build under V8 (node), with the CRS and DFA dirs preopened.
import { WASI } from 'node:wasi';
import { readFile } from 'node:fs/promises';
const [wasmPath, crs, dfa, ...args] = process.argv.slice(2);
const wasi = new WASI({ version: 'preview1', args: ['rxexp', ...args], preopens: { '/crs': crs, '/dfa': dfa } });
const module = await WebAssembly.compile(await readFile(wasmPath));
const instance = await WebAssembly.instantiate(module, wasi.getImportObject());
wasi.start(instance);
