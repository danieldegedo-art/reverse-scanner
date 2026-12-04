"use strict";

// Tiny worker pool for raw-body work (secret scanning, hashing, scrubbing,
// storing). Keeps regex-heavy work off the Electron main thread so CDP event
// handling and the UI never stall on a 2015 MacBook Air.
//
// Falls back to running tasks inline (same results, main thread) when worker
// threads are unavailable or RS_NO_WORKER=1. Each task has a timeout; a hung
// worker is terminated and replaced, and the task reports an error.

const path = require("path");
const { runTask } = require("./tasks");

let WorkerCtor = null;
try { WorkerCtor = require("worker_threads").Worker; } catch (e) { WorkerCtor = null; }

class Pool {
  constructor(opts) {
    const o = opts || {};
    this.size = Math.max(1, o.size || 1);
    this.timeoutMs = o.timeoutMs || 30000;
    this.inline = !!o.inline || !WorkerCtor || process.env.RS_NO_WORKER === "1";
    // Optional: worker_threads options (e.g. resourceLimits) and unref (an
    // idle worker never keeps the process alive).
    this.workerOptions = o.workerOptions || undefined;
    this.unref = !!o.unref;
    this.workers = [];
    this.queue = [];
    this.nextId = 1;
    this.pending = new Map();
    this.stats = { tasks: 0, errors: 0, timeouts: 0, inline: this.inline };
  }

  _spawn() {
    const w = new WorkerCtor(path.join(__dirname, "body-worker.js"), this.workerOptions);
    if (this.unref && typeof w.unref === "function") w.unref();
    w.busy = null;
    w.on("message", (msg) => this._done(w, msg));
    w.on("error", (e) => this._fail(w, String(e && e.message || e)));
    w.on("exit", () => { this.workers = this.workers.filter((x) => x !== w); if (w.busy) this._fail(w, "worker exited"); });
    this.workers.push(w);
    return w;
  }

  run(task) {
    this.stats.tasks++;
    if (this.inline) {
      return new Promise((resolve) => setImmediate(() => {
        try { resolve(runTask(task)); } catch (e) { this.stats.errors++; resolve({ error: String(e.message) }); }
      }));
    }
    return new Promise((resolve) => { this.queue.push({ id: this.nextId++, task, resolve }); this._pump(); });
  }

  _pump() {
    while (this.queue.length) {
      let w = this.workers.find((x) => !x.busy);
      if (!w && this.workers.length < this.size) w = this._spawn();
      if (!w) return;
      const job = this.queue.shift();
      w.busy = job;
      job.timer = setTimeout(() => { this.stats.timeouts++; this._fail(w, "worker task timeout", true); }, this.timeoutMs);
      w.postMessage({ id: job.id, task: job.task });
    }
  }

  _done(w, msg) {
    const job = w.busy; if (!job || job.id !== msg.id) return;
    clearTimeout(job.timer); w.busy = null;
    if (msg.error) { this.stats.errors++; job.resolve({ error: msg.error }); } else job.resolve(msg.result);
    this._pump();
  }

  _fail(w, err, terminate) {
    const job = w.busy; w.busy = null;
    if (job) { clearTimeout(job.timer); this.stats.errors++; job.resolve({ error: err }); }
    if (terminate) { try { w.terminate(); } catch (e) {} this.workers = this.workers.filter((x) => x !== w); }
    this._pump();
  }

  async close() {
    await Promise.all(this.workers.map((w) => w.terminate().catch(() => {})));
    this.workers = [];
  }
}

module.exports = { Pool };
