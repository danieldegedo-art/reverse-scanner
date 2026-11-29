"use strict";

// Loaded with `node --require` for unit runs (test/run.js). Unit tests must
// never load Electron: the modules they cover are pure, and CI's unit job
// runs without node_modules. Any require("electron") throws here, even when
// Electron happens to be installed, so the contract cannot silently erode.

const Module = require("module");
const origLoad = Module._load;
Module._load = function (request, parent, isMain) {
  if (request === "electron") {
    const from = parent && parent.filename ? parent.filename : "?";
    throw new Error("unit tests must not load electron (required from " + from + ")");
  }
  return origLoad.apply(this, arguments);
};
