import { beforeAll } from "vitest";
import { initSdkNode } from "../src/node-init.js";
beforeAll(async () => { await initSdkNode(); });
