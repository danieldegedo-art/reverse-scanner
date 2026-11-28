"use strict";

// Append-only NDJSON event journal (one per pass, plus one per scan).
//
// Every event is redacted BEFORE it reaches append(); append() additionally
// runs the leak guard over the serialized line. Writes respect stream
// backpressure through an in-memory queue; past `maxBytes` the journal writes a
// single truncation marker and drops further events (counted), so coverage can
// say exactly what is missing. close() gzips the file.

const fs = require("fs");
const zlib = require("zlib");
const { guardValue } = require("../redact/guard");

class Journal {
  constructor(file, opts) {
    this.file = file;
    this.maxBytes = (opts && opts.maxBytes) || 64 * 1024 * 1024;
    this.seq = 0;
    this.bytes = 0;
    this.dropped = 0;
    this.truncated = false;
    this.closed = false;
    this.stream = fs.createWriteStream(file, { flags: "w" });
    this.queue = [];
    this.writing = false;
    this.stream.on("drain", () => this._flush());
  }

  // Returns the event's sequence number (its evidence id within the pass).
  append(event) {
    if (this.closed) return -1;
    const seq = ++this.seq;
    if (this.truncated) { this.dropped++; return seq; }
    let line;
    try { line = guardValue(JSON.stringify(Object.assign({ seq }, event))) + "\n"; }
    catch (e) { line = JSON.stringify({ seq, m: "rs.journal.unserializable", error: String(e.message) }) + "\n"; }
    if (this.bytes + line.length > this.maxBytes) {
      this.truncated = true;
      line = JSON.stringify({ seq, m: "rs.journal.truncated", maxBytes: this.maxBytes }) + "\n";
    }
    this.bytes += line.length;
    this.queue.push(line);
    this._flush();
    return seq;
  }

  _flush() {
    while (this.queue.length) {
      const ok = this.stream.write(this.queue.shift());
      if (!ok) return;
    }
  }

  // Close and gzip. Resolves to { file, events, bytes, dropped, truncated }.
  close() {
    if (this.closed) return Promise.resolve(this.summary());
    this.closed = true;
    return new Promise((resolve) => {
      const finish = () => {
        this.stream.end(() => {
          const gz = this.file + ".gz";
          try {
            fs.writeFileSync(gz, zlib.gzipSync(fs.readFileSync(this.file)));
            fs.unlinkSync(this.file);
            this.file = gz;
          } catch (e) { /* keep the plain file */ }
          resolve(this.summary());
        });
      };
      if (!this.queue.length) return finish();
      const wait = () => { this._flush(); if (this.queue.length) this.stream.once("drain", wait); else finish(); };
      wait();
    });
  }

  summary() { return { file: this.file, events: this.seq, bytes: this.bytes, dropped: this.dropped, truncated: this.truncated }; }
}

function readJournal(file) {
  let buf = fs.readFileSync(file);
  if (/\.gz$/.test(file)) buf = zlib.gunzipSync(buf);
  return buf.toString("utf-8").split("\n").filter(Boolean).map((l) => JSON.parse(l));
}

module.exports = { Journal, readJournal };
