import { volume4, volume5, volume9, volume10, volume11, volume12, volume13, volume14, volume15 } from './vol9-15.mjs';
import { manifest } from './lib.mjs';
volume4(); volume5(); volume9(); volume10(); volume11(); volume12(); volume13(); volume14(); volume15();
const m=manifest(); console.log(`files: ${m.length}  lines: ${m.reduce((a,f)=>a+f.lines,0)}`);
