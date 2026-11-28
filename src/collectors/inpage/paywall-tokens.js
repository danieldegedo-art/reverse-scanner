"use strict";

// Paywall keyword matching on whole tokens.
//
// The v1 regex was unanchored, so "navigate" matched "gate", "remember"
// matched "member" and "blocked" matched "locked" - nearly every page got
// "paywall indicators". Here a class/id/testid signature is split into tokens
// (on non-alphanumerics and camelCase boundaries) and matched against whole
// words and short phrases only.
//
// `matchPaywallToken` must stay self-contained: its source is embedded into the
// in-page DOM scan (lib/domscan.js) and also unit tested directly in Node.

function matchPaywallToken(sig) {
  var SINGLE = {
    paywall: 1, paywalled: 1, paywalls: 1, subscribe: 1, subscription: 1, subscriptions: 1,
    subscriber: 1, subscribers: 1, premium: 1, metered: 1, meter: 1, regwall: 1,
    registrationwall: 1, gate: 1, gated: 1, locked: 1, unlock: 1, unlocked: 1,
    member: 1, members: 1, membership: 1, membersonly: 1, memberonly: 1, upgrade: 1,
    pricing: 1, tinypass: 1, zephr: 1, poool: 1, leakypaywall: 1, piano: 0
  };
  var PHRASES = ["pay wall", "reg wall", "register wall", "registration wall", "choose plan",
    "price card", "become a member", "members only", "member only", "subscribers only",
    "subscriber only", "premium content", "leaky paywall"];
  var tokens = String(sig == null ? "" : sig)
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(function (t) { return t.length > 0; });
  var joined = " " + tokens.join(" ") + " ";
  for (var p = 0; p < PHRASES.length; p++) {
    if (joined.indexOf(" " + PHRASES[p] + " ") !== -1) return PHRASES[p].replace(/ /g, "-");
  }
  for (var i = 0; i < tokens.length; i++) {
    if (SINGLE[tokens[i]] === 1) return tokens[i];
  }
  return null;
}

module.exports = { matchPaywallToken };
