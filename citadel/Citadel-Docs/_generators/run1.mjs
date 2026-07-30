import { volume1, volume2 } from './vol1-2.mjs';
import { manifest } from './lib.mjs';
volume1(); volume2();
const m = manifest();
const lines = m.reduce((a,f)=>a+f.lines,0);
console.log(`\nfiles: ${m.length}  lines: ${lines}  est. pages: ${Math.round(lines/46)}`);
