import { freshDb } from './scripts/db-harness.mjs';
import { initDb } from './packages/api/src/lib/db.mjs';
import { start } from './packages/api/src/server.mjs';
process.env.CITADEL_SERVICE_TOKEN='demo';
const pglite=await freshDb({quiet:true}); await initDb({pglite});
await start(8787,{pglite});
