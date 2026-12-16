import { rm } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const here = dirname(fileURLToPath(import.meta.url));
const webDir = join(here, "..", "..", "backend", "src", "soinsight", "web");

await rm(join(webDir, "index.html"), { force: true });
await rm(join(webDir, "assets"), { recursive: true, force: true });
