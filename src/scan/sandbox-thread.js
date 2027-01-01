import { parentPort, workerData } from "node:worker_threads";
import { analyzeBuffer } from "./static-analysis.js";

try {
  const { buffer, name, limits } = workerData;
  const result = await analyzeBuffer(Buffer.from(buffer), name, limits);
  parentPort.postMessage({ ok: true, result });
} catch (error) {
  parentPort.postMessage({ ok: false, error: String(error?.message || error).slice(0, 300) });
}
