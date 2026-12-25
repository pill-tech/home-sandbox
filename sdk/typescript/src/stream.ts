/** The two stream formats of the API: one JSON object per line, and Server-Sent Events holding one each. */
import { ProtocolError } from "./errors.ts";

/** The largest line, or event, of a stream. */
const MAX_LINE = 16 * 1024 * 1024;
const LINE_END = /[\r\n]/g;

export type JsonObject = Record<string, unknown>;
export type Chunks = ReadableStream<Uint8Array> | AsyncIterable<Uint8Array>;

export interface ParseOptions {
  /** Ends the parsing, and the stream below it, with the signal's reason. */
  signal?: AbortSignal;
}

export function parseObject(text: string, what: string): JsonObject {
  let v: unknown;
  try {
    v = JSON.parse(text);
  } catch {
    throw new ProtocolError(`${what} is not JSON`);
  }
  if (typeof v !== "object" || v === null || Array.isArray(v)) throw new ProtocolError(`${what} is not a JSON object`);
  return v as JsonObject;
}

interface Source {
  next(): Promise<{ done?: boolean | undefined; value?: Uint8Array | undefined }>;
  /** Nobody reads on. */
  close(): Promise<unknown> | undefined;
}

function source(chunks: Chunks): Source {
  if ("getReader" in chunks) {
    // Cancelled at the reader, which also ends a read under way; a generator around it could not.
    const reader = chunks.getReader();
    return { next: () => reader.read(), close: () => reader.cancel() };
  }
  const iterator = chunks[Symbol.asyncIterator]();
  return { next: () => iterator.next(), close: () => iterator.return?.() };
}

/** The text of the chunks. A character cut in two by a chunk's end is put together again. */
async function* text(chunks: Chunks, signal: AbortSignal | undefined): AsyncGenerator<string> {
  const decoder = new TextDecoder();
  const from = source(chunks);
  let onAbort = () => {};
  const aborted = new Promise<never>((_, reject) => {
    onAbort = () => reject(signal?.reason);
  });
  aborted.catch(() => {});
  signal?.addEventListener("abort", onAbort);
  try {
    for (;;) {
      signal?.throwIfAborted();
      const next = from.next();
      const { done, value } = await (signal ? Promise.race([next, aborted]) : next);
      if (done) break;
      yield decoder.decode(value, { stream: true });
    }
    yield decoder.decode();
  } finally {
    signal?.removeEventListener("abort", onAbort);
    // A source that has ended or failed does not mind. Not awaited after an abort: an iterator closes only once its read
    // under way is done.
    const closed = Promise.resolve(from.close()).catch(() => {});
    if (!signal?.aborted) await closed;
  }
}

/** The JSON object on each line. A last line without its line feed was cut off and is no line. */
export async function* parseNdjson(chunks: Chunks, options: ParseOptions = {}): AsyncGenerator<JsonObject> {
  let buffer = "";
  for await (const piece of text(chunks, options.signal)) {
    buffer += piece;
    let start = 0;
    for (let end = buffer.indexOf("\n"); end >= 0; end = buffer.indexOf("\n", start)) {
      const line = buffer.slice(start, end).trim();
      start = end + 1;
      if (line) yield parseObject(line, "a line of the stream");
    }
    buffer = buffer.slice(start);
    if (buffer.length > MAX_LINE) throw new ProtocolError("a line of the stream is too long");
  }
}

/**
 * The JSON object of each event. Comments (`: keepalive`) are skipped and `data:` lines joined; an event whose object has
 * no `type` gets the event's name. An event without its blank line was cut off and is no event.
 */
export async function* parseSse(chunks: Chunks, options: ParseOptions = {}): AsyncGenerator<JsonObject> {
  let buffer = "";
  let skipLf = false;
  let data: string[] = [];
  let size = 0;
  let name = "";
  for await (const piece of text(chunks, options.signal)) {
    buffer += piece;
    let start = 0;
    while (start < buffer.length) {
      if (skipLf) {
        skipLf = false;
        if (buffer[start] === "\n") {
          start += 1;
          continue;
        }
      }
      const end = lineEnd(buffer, start);
      if (end < 0) break;
      const line = buffer.slice(start, end);
      // A line may end in CR LF, LF or CR alone; the LF of a CR LF may still be on its way.
      skipLf = buffer[end] === "\r";
      start = end + 1;
      if (line === "") {
        if (data.length > 0) {
          const event = parseObject(data.join("\n"), "an event of the stream");
          if (name && !("type" in event)) event["type"] = name;
          data = [];
          size = 0;
          name = "";
          yield event;
        }
        name = "";
        continue;
      }
      const colon = line.indexOf(":");
      const key = colon < 0 ? line : line.slice(0, colon);
      const value = colon < 0 ? "" : line.slice(line[colon + 1] === " " ? colon + 2 : colon + 1);
      if (key === "data") {
        data.push(value);
        size += value.length;
      } else if (key === "event") {
        name = value;
      }
    }
    buffer = buffer.slice(start);
    if (buffer.length + size > MAX_LINE) throw new ProtocolError("an event of the stream is too long");
  }
}

function lineEnd(s: string, from: number): number {
  LINE_END.lastIndex = from;
  return LINE_END.exec(s)?.index ?? -1;
}
