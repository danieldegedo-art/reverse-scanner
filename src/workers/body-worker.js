"use strict";

// Worker-thread entry: receives raw bodies, returns masked results only.
const { parentPort } = require("worker_threads");
const { runTask } = require("./tasks");

parentPort.on("message", (msg) => {
  let result, error = null;
  try { result = runTask(msg.task); } catch (e) { error = String(e && e.message || e); }
  parentPort.postMessage({ id: msg.id, result, error });
});
