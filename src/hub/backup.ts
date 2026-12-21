// Usage: node src/hub/backup.ts <data dir> <dest file>
// Writes a consistent copy of fleet.db while the hub keeps running. Tokens inside stay encrypted;
// the master key is NOT copied, keep it separately.
import { join } from "node:path";
import { backupDatabase } from "./store.ts";

const [dataDir, dest] = process.argv.slice(2);
if (!dataDir || !dest) {
  console.error("usage: backup.ts <data dir> <dest file>");
  process.exit(2);
}
backupDatabase(join(dataDir, "fleet.db"), dest);
console.log(`backed up to ${dest}`);
