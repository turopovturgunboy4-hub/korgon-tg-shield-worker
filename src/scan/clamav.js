import net from "node:net";

function connect(options) {
  return options.socket
    ? net.createConnection({ path: options.socket })
    : net.createConnection({ host: options.host, port: options.port });
}

function exchange(options, write, timeoutMs) {
  return new Promise((resolve, reject) => {
    const socket = connect(options);
    const chunks = [];
    let size = 0;
    const timer = setTimeout(() => {
      socket.destroy();
      reject(new Error("clamd timeout"));
    }, timeoutMs);
    socket.on("connect", () => write(socket));
    socket.on("data", (chunk) => {
      size += chunk.length;
      if (size > 4096) socket.destroy(new Error("clamd response too large"));
      else chunks.push(chunk);
    });
    socket.on("error", (error) => {
      clearTimeout(timer);
      reject(error);
    });
    socket.on("close", () => {
      clearTimeout(timer);
      resolve(Buffer.concat(chunks).toString("utf8").replace(/\0/g, "").trim());
    });
  });
}

export async function clamPing(options) {
  try {
    return (await exchange(options, (s) => s.end("zPING\0"), 3000)) === "PONG";
  } catch {
    return false;
  }
}

/** Streams the buffer to clamd with the INSTREAM protocol and parses its verdict. */
export async function clamScan(options, buffer, timeoutMs = 30_000) {
  const reply = await exchange(
    options,
    (socket) => {
      socket.write("zINSTREAM\0");
      for (let offset = 0; offset < buffer.length; offset += 65_536) {
        const chunk = buffer.subarray(offset, offset + 65_536);
        const length = Buffer.alloc(4);
        length.writeUInt32BE(chunk.length);
        socket.write(length);
        socket.write(chunk);
      }
      socket.end(Buffer.alloc(4));
    },
    timeoutMs,
  );
  if (/: OK$/.test(reply)) return { status: "clean" };
  const found = /: (.+) FOUND$/.exec(reply);
  if (found) {
    const signature = found[1].slice(0, 200);
    const heuristic = /^(Heuristics\.|PUA\.)/.test(signature);
    return { status: heuristic ? "suspicious" : "malicious", signature };
  }
  throw new Error(`clamd error: ${reply.slice(0, 200) || "empty reply"}`);
}
