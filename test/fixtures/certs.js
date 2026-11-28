"use strict";

// Generates a throwaway self-signed certificate for the HTTPS fixture server
// using the system `openssl`. Returns null when openssl is unavailable so HTTPS
// tests can skip instead of failing.

const fs = require("fs");
const os = require("os");
const path = require("path");
const crypto = require("crypto");
const { execFileSync } = require("child_process");

const DEFAULT_HOSTS = [
  "*.rsfix.test", "rsfix.test",
  "*.rspay.test", "rspay.test",
  "*.rscdn.test", "rscdn.test",
  "*.rstrack.test", "rstrack.test",
  "*.rsauth.test", "rsauth.test",
];

function makeCert(hosts) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "rs-cert-"));
  const cfg = path.join(dir, "openssl.cnf");
  const key = path.join(dir, "key.pem");
  const crt = path.join(dir, "cert.pem");
  fs.writeFileSync(cfg, [
    "[req]", "distinguished_name=dn", "x509_extensions=v3", "prompt=no",
    "[dn]", "CN=reverse-scanner-fixture",
    "[v3]", "subjectAltName=" + (hosts || DEFAULT_HOSTS).map((h) => "DNS:" + h).join(","),
    "basicConstraints=CA:FALSE", "keyUsage=digitalSignature,keyEncipherment", "extendedKeyUsage=serverAuth", "",
  ].join("\n"));
  try {
    execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", crt, "-days", "2", "-config", cfg], { stdio: "ignore" });
  } catch (e) {
    return null;
  }
  const cert = fs.readFileSync(crt);
  const sha256 = crypto.createHash("sha256").update(new crypto.X509Certificate(cert).raw).digest("hex");
  return { key: fs.readFileSync(key), cert, sha256, dir };
}

module.exports = { makeCert, DEFAULT_HOSTS };
