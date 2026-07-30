import { volume3, volume6, volume7, volume8, SF } from './vol3-8.mjs';
import { manifest } from './lib.mjs';
console.log('schema facts:', {tables:SF.tables.length, funcs:SF.funcs.length, views:SF.views.length, idx:SF.idx.length, enums:SF.enums.length, trigs:SF.trigs.length});
volume3(); volume6(); volume7(); volume8();
const m=manifest(); console.log(`files: ${m.length}  lines: ${m.reduce((a,f)=>a+f.lines,0)}`);
