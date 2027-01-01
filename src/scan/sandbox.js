import { Worker } from "node:worker_threads";

const THREAD = new URL("./sandbox-thread.js", import.meta.url);

/**
 * Runs static analysis in a separate V8 isolate with a hard heap cap and wall-clock timeout,
 * so a hostile parser input (decompression bomb, giant image) kills only the thread.
 */
export function sandboxAnalyze(buffer, name, limits, timeoutMs) {
  return new Promise((resolve, reject) => {
    const copy = new Uint8Array(buffer);
    const worker = new Worker(THREAD, {
      workerData: { buffer: copy, name, limits },
      transferList: [copy.buffer],
      resourceLimits: { maxOldGenerationSizeMb: 384, maxYoungGenerationSizeMb: 64, stackSizeMb: 4 },
      env: {},
      stdout: true,
      stderr: true,
    });
    let settled = false;
    const finish = (fn, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      worker.terminate().catch(() => {});
      fn(value);
    };
    const timer = setTimeout(() => finish(reject, new Error("sandbox timeout")), timeoutMs);
    worker.once("message", (message) =>
      message.ok ? finish(resolve, message.result) : finish(reject, new Error(message.error)));
    worker.once("error", (error) => finish(reject, error));
    worker.once("exit", (code) => finish(reject, new Error(`sandbox exited ${code}`)));
  });
}
