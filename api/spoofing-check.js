"use strict";

const dns = require("dns").promises;
const { domainToASCII } = require("url");

const LOOKUP_MS = 4000;
const RATE_LIMIT = 10;
const RATE_WINDOW_MS = 60 * 1000;
const DKIM_SELECTORS = ["google", "selector1", "selector2", "default", "k1", "s1", "s2", "mail"];
const DKIM_NONE =
  "We couldn't confirm DKIM from the outside. This is common, and we check it in the review";

const hits = new Map();

function clientIp(req) {
  const forwarded = req.headers["x-forwarded-for"];
  if (typeof forwarded === "string" && forwarded.trim()) {
    return forwarded.split(",")[0].trim();
  }
  if (Array.isArray(forwarded) && forwarded[0]) {
    return String(forwarded[0]).split(",")[0].trim();
  }
  return req.socket && req.socket.remoteAddress ? req.socket.remoteAddress : "unknown";
}

function allowRequest(ip) {
  const now = Date.now();
  const recent = (hits.get(ip) || []).filter((t) => now - t < RATE_WINDOW_MS);
  if (recent.length >= RATE_LIMIT) {
    hits.set(ip, recent);
    return false;
  }
  recent.push(now);
  hits.set(ip, recent);
  if (hits.size > 5000) {
    for (const [key, times] of hits) {
      const keep = times.filter((t) => now - t < RATE_WINDOW_MS);
      if (keep.length) hits.set(key, keep);
      else hits.delete(key);
    }
  }
  return true;
}

function isIpv4(value) {
  const parts = value.split(".");
  if (parts.length !== 4) return false;
  return parts.every((part) => {
    if (!/^\d{1,3}$/.test(part)) return false;
    const n = Number(part);
    return n >= 0 && n <= 255 && String(n) === part;
  });
}

function isIp(value) {
  if (isIpv4(value)) return true;
  if (value.includes(":")) return true;
  return false;
}

function parseDomain(raw) {
  if (raw == null) {
    return { error: "Enter a domain or an email address." };
  }
  let value = String(raw).trim();
  if (!value) {
    return { error: "Enter a domain or an email address." };
  }
  if (value.length > 320) {
    return { error: "That entry is too long. Please enter a domain or an email address." };
  }

  if (value.includes("@")) {
    const at = value.lastIndexOf("@");
    const local = value.slice(0, at);
    value = value.slice(at + 1);
    if (!local || !value) {
      return { error: "Enter a full email address, or just the domain." };
    }
  }

  value = value.replace(/^https?:\/\//i, "");
  value = value.replace(/\/+$/, "");
  value = value.replace(/\.$/, "");

  if (!value) {
    return { error: "Enter a domain or an email address." };
  }
  if (/[\/\s?#]/.test(value) || value.includes("://")) {
    return { error: "Please enter a domain only, such as example.com, without a path or extra URL parts." };
  }
  if (value.includes(":")) {
    return { error: "Please enter a domain name, not an IP address or a URL with a port." };
  }
  if (isIp(value)) {
    return { error: "Please enter a domain name, not an IP address." };
  }

  const ascii = domainToASCII(value);
  if (!ascii) {
    return { error: "That does not look like a valid domain. Try something like example.com." };
  }
  if (ascii.length > 253) {
    return { error: "That domain is too long. Domain names can be at most 253 characters." };
  }
  if (isIp(ascii) || isIpv4(ascii)) {
    return { error: "Please enter a domain name, not an IP address." };
  }

  const labels = ascii.split(".");
  if (labels.length < 2) {
    return { error: "Please include the domain ending, such as .com or .net." };
  }
  const labelRe = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;
  for (const label of labels) {
    if (!label || label.length > 63 || !labelRe.test(label)) {
      return { error: "That does not look like a valid domain. Check the spelling and try again." };
    }
  }
  const tld = labels[labels.length - 1];
  if (!/^[a-z]{2,}$/i.test(tld) && !/^xn--[a-z0-9-]{2,}$/i.test(tld)) {
    return { error: "Please include a valid domain ending, such as .com or .net." };
  }

  return { domain: ascii.toLowerCase() };
}

function withTimeout(promise, ms) {
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => {
      const err = new Error("timeout");
      err.code = "ETIMEOUT";
      reject(err);
    }, ms);
  });
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}

function flattenTxt(records) {
  return (records || []).map((chunks) => (Array.isArray(chunks) ? chunks.join("") : String(chunks)));
}

async function lookupTxt(name) {
  try {
    const records = await withTimeout(dns.resolveTxt(name), LOOKUP_MS);
    return { ok: true, records: flattenTxt(records) };
  } catch (err) {
    const code = err && err.code;
    if (code === "ENOTFOUND" || code === "ENODATA" || code === "NXDOMAIN") {
      return { ok: true, records: [] };
    }
    if (code === "ETIMEOUT" || code === "ETIME" || code === "ESERVFAIL" || code === "EREFUSED") {
      return { ok: false, timeout: code === "ETIMEOUT" || code === "ETIME", records: [] };
    }
    return { ok: false, records: [] };
  }
}

async function lookupMx(name) {
  try {
    const records = await withTimeout(dns.resolveMx(name), LOOKUP_MS);
    return { ok: true, records: records || [] };
  } catch (err) {
    const code = err && err.code;
    if (code === "ENOTFOUND" || code === "ENODATA" || code === "NXDOMAIN") {
      return { ok: true, records: [] };
    }
    if (code === "ETIMEOUT" || code === "ETIME" || code === "ESERVFAIL" || code === "EREFUSED") {
      return { ok: false, timeout: code === "ETIMEOUT" || code === "ETIME", records: [] };
    }
    return { ok: false, records: [] };
  }
}

function spfEnding(record) {
  const tokens = record.trim().split(/\s+/);
  for (let i = tokens.length - 1; i >= 0; i -= 1) {
    const token = tokens[i].toLowerCase();
    if (token === "all" || token === "+all") return "+all";
    if (token === "~all" || token === "-all" || token === "?all") return token;
    if (token.startsWith("redirect=")) return "redirect";
  }
  return "none";
}

function countIncludes(record) {
  const matches = record.match(/(?:^|\s)[+~?-]?include:/gi);
  return matches ? matches.length : 0;
}

function parseDmarcTags(record) {
  const tags = {};
  record.split(";").forEach((part) => {
    const idx = part.indexOf("=");
    if (idx === -1) return;
    const key = part.slice(0, idx).trim().toLowerCase();
    const val = part.slice(idx + 1).trim();
    if (key) tags[key] = val;
  });
  return tags;
}

function looksLikeDkim(records) {
  return records.some((txt) => {
    const match = txt.match(/(?:^|;)\s*p=([^;]*)/i);
    if (!match) return false;
    return match[1].trim().length > 0;
  });
}

function mxProvider(records) {
  const hosts = (records || [])
    .slice()
    .sort((a, b) => a.priority - b.priority)
    .map((r) => String(r.exchange || "").replace(/\.$/, "").toLowerCase())
    .filter((h) => h && h !== ".");
  if (!hosts.length) {
    return { provider: "none", host: "", label: "No mail servers found" };
  }
  const microsoft = hosts.find((h) => h.includes("mail.protection.outlook.com"));
  if (microsoft) {
    return { provider: "microsoft365", host: microsoft, label: "Microsoft 365" };
  }
  const google = hosts.find((h) => h.includes("google.com") || h.includes("googlemail.com"));
  if (google) {
    return { provider: "google", host: google, label: "Google Workspace" };
  }
  return { provider: "other", host: hosts[0], label: "Other (" + hosts[0] + ")" };
}

function scoreSpf(txt) {
  if (!txt.ok) {
    return {
      status: "fail",
      present: false,
      valid: false,
      includeCount: 0,
      ending: "none",
      records: [],
      meaning: "We could not finish the SPF lookup just now.",
      hint: "Wait a minute and run the check again. If it keeps failing, the domain's DNS may be slow to answer.",
    };
  }
  const records = txt.records.filter((r) => /^v=spf1(?:\s|$)/i.test(r.trim()));
  if (!records.length) {
    return {
      status: "fail",
      present: false,
      valid: false,
      includeCount: 0,
      ending: "none",
      records: [],
      meaning: "No SPF record was found, so receiving servers have no published list of who may send mail for this domain.",
      hint: "Ask whoever manages your domain DNS to publish one SPF record that lists the services that send your mail.",
    };
  }
  if (records.length > 1) {
    return {
      status: "fail",
      present: true,
      valid: false,
      includeCount: records.reduce((n, r) => n + countIncludes(r), 0),
      ending: "none",
      records,
      meaning: "More than one SPF record is published. Receiving servers treat that as an error, so the setting does not work as intended.",
      hint: "Keep a single SPF record and combine the allowed senders into that one record.",
    };
  }
  const record = records[0];
  const includeCount = countIncludes(record);
  const ending = spfEnding(record);
  let status = "pass";
  let meaning = "An SPF record is published, which lists the servers allowed to send mail for this domain.";
  let hint = "Keep the record current when you add or remove a mail service.";

  if (ending === "+all") {
    status = "fail";
    meaning = "The SPF record ends with +all, which tells receiving servers that any server may send mail for this domain.";
    hint = "Change the ending to ~all or -all so unlisted servers are not treated as approved senders.";
  } else if (ending === "?all" || ending === "none") {
    status = "partial";
    meaning =
      ending === "?all"
        ? "The SPF record ends with ?all, which does not say whether unlisted servers should be treated as a problem."
        : "The SPF record does not end with an all mechanism, so receiving servers get no clear instruction for unlisted senders.";
    hint = "Ask your DNS helper to end the SPF record with ~all or -all after the allowed senders are listed.";
  } else if (ending === "~all") {
    status = "partial";
    meaning = "SPF is in place and ends with ~all, a softer setting that marks unlisted senders rather than rejecting them.";
    hint = "This is a common starting point. After you confirm every real sender is listed, -all is the stricter option.";
  } else if (ending === "-all") {
    meaning = "SPF is in place and ends with -all, which tells receiving servers to reject mail from unlisted servers.";
    hint = "Confirm every service that sends mail for this domain is still listed, including newsletters and invoicing tools.";
  } else if (ending === "redirect") {
    status = "partial";
    meaning = "The SPF record uses redirect, so the allowed senders are defined on another domain.";
    hint = "Confirm the redirected domain has a complete SPF record that matches the services you actually use.";
  }

  if (includeCount > 10) {
    status = status === "fail" ? "fail" : "partial";
    meaning += " This record has more than 10 include: entries, which can make SPF lookups fail.";
    hint = "Ask your DNS helper to flatten or simplify the SPF record so it stays within the usual lookup limit.";
  }

  return {
    status,
    present: true,
    valid: true,
    includeCount,
    ending,
    records,
    meaning,
    hint,
  };
}

function scoreDmarc(txt) {
  if (!txt.ok) {
    return {
      status: "fail",
      present: false,
      policy: "",
      rua: false,
      record: "",
      meaning: "We could not finish the DMARC lookup just now.",
      hint: "Wait a minute and run the check again.",
    };
  }
  const records = txt.records.filter((r) => /^v=dmarc1(?:\s*;|\s*$)/i.test(r.trim()) || /v=dmarc1/i.test(r));
  if (!records.length) {
    return {
      status: "fail",
      present: false,
      policy: "",
      rua: false,
      record: "",
      meaning: "No DMARC record was found, so receiving servers are not told what to do with mail that fails SPF or DKIM.",
      hint: "Publish a DMARC record at _dmarc.yourdomain. Many offices start with p=none and a reporting address, then tighten later.",
    };
  }
  const record = records[0];
  const tags = parseDmarcTags(record);
  const policy = String(tags.p || "").toLowerCase();
  const rua = Boolean(tags.rua && tags.rua.trim());
  let status = "partial";
  let meaning = "A DMARC record is published.";
  let hint = "Review the policy with whoever manages your DNS.";

  if (policy === "reject") {
    status = rua ? "pass" : "partial";
    meaning = "DMARC is set to reject, which asks receiving servers to refuse mail that fails the check.";
    hint = rua
      ? "Keep an eye on the reports so a new mail service is not blocked by mistake."
      : "Add a rua reporting address so you receive DMARC reports.";
  } else if (policy === "quarantine") {
    status = rua ? "pass" : "partial";
    meaning = "DMARC is set to quarantine, which asks receiving servers to treat failing mail as suspicious.";
    hint = rua
      ? "When the reports look clean, some offices later move to reject."
      : "Add a rua reporting address so you receive DMARC reports.";
  } else if (policy === "none") {
    status = "partial";
    meaning = "DMARC is published with p=none, which monitors without asking servers to quarantine or reject failing mail.";
    hint = "This is a common first step. After you review reports, quarantine or reject gives receiving servers a clearer instruction.";
  } else {
    status = "partial";
    meaning = "A DMARC record is present, but the policy tag is missing or not one of none, quarantine, or reject.";
    hint = "Ask your DNS helper to set p=none, p=quarantine, or p=reject.";
  }

  if (!rua && policy) {
    meaning += " No rua reporting address is set.";
  }

  return {
    status,
    present: true,
    policy: policy || "",
    rua,
    record,
    meaning,
    hint,
  };
}

function scoreDkim(found) {
  if (found.length) {
    const names = found.map((item) => item.selector).join(", ");
    return {
      status: "pass",
      found: true,
      selectors: found.map((item) => item.selector),
      meaning: "A DKIM key was found for " + (found.length === 1 ? "selector " : "selectors ") + names + ", which is a public sign that outbound mail can be signed.",
      hint: "Keep DKIM turned on in your mail service, and rotate keys if your provider recommends it.",
    };
  }
  return {
    status: "info",
    found: false,
    selectors: [],
    meaning: DKIM_NONE,
    hint: "DKIM selectors are often custom. The $149 Security Review can confirm whether signing is on in your mail service.",
  };
}

function scoreMx(mx) {
  if (!mx.ok) {
    return {
      status: "info",
      provider: "unknown",
      host: "",
      records: [],
      meaning: "We could not finish the mail-server lookup just now.",
      hint: "This item is informational. Run the check again in a minute if you want the mail provider shown.",
    };
  }
  const info = mxProvider(mx.records);
  if (info.provider === "none") {
    return {
      status: "info",
      provider: "none",
      host: "",
      records: [],
      meaning: "No MX records were found. That can mean this domain is not set up to receive mail.",
      hint: "If this domain should receive mail, ask your DNS helper to publish MX records for your mail provider.",
    };
  }
  return {
    status: "info",
    provider: info.provider,
    host: info.host,
    records: mx.records.map((r) => ({ priority: r.priority, exchange: String(r.exchange || "").replace(/\.$/, "") })),
    meaning: "Mail for this domain appears to be handled by " + info.label + ".",
    hint: "This is informational. SPF, DKIM, and DMARC still need to match the service that sends your mail.",
  };
}

function overallSummary(spf, dmarc, dkim) {
  const issues = [];
  if (spf.status === "fail") issues.push("SPF");
  if (dmarc.status === "fail") issues.push("DMARC");
  const partials = [];
  if (spf.status === "partial") partials.push("SPF");
  if (dmarc.status === "partial") partials.push("DMARC");

  if (!issues.length && !partials.length && dkim.found) {
    return "The public email settings we could see look in good shape. A review can still confirm DKIM and day-to-day payment habits.";
  }
  if (!issues.length && !partials.length) {
    return "SPF and DMARC look in good shape from the outside. DKIM often cannot be confirmed publicly, and we check that in the review.";
  }
  if (issues.length && partials.length) {
    return "This check found gaps in " + issues.join(" and ") + ", and " + partials.join(" and ") + " could be stronger. These settings can usually be improved with DNS changes.";
  }
  if (issues.length) {
    return "This check found gaps in " + issues.join(" and ") + ". Closing those gaps can reduce the risk of someone sending mail that looks like it came from your domain.";
  }
  return "Some settings are in place, and " + partials.join(" and ") + " could be stronger. Tightening them can reduce spoofing risk.";
}

async function runCheck(domain) {
  const dkimLookups = DKIM_SELECTORS.map((selector) =>
    lookupTxt(selector + "._domainkey." + domain).then((result) => ({ selector, result }))
  );

  const [spfTxt, dmarcTxt, mx, ...dkimResults] = await Promise.all([
    lookupTxt(domain),
    lookupTxt("_dmarc." + domain),
    lookupMx(domain),
    ...dkimLookups,
  ]);

  const timedOut = [spfTxt, dmarcTxt, mx, ...dkimResults.map((d) => d.result)].some((item) => item.timeout);
  if (timedOut && !spfTxt.ok && !dmarcTxt.ok && !mx.ok) {
    const err = new Error("timeout");
    err.code = "ETIMEOUT";
    throw err;
  }

  const found = [];
  dkimResults.forEach((item) => {
    if (item.result.ok && looksLikeDkim(item.result.records)) {
      found.push({ selector: item.selector, records: item.result.records });
    }
  });

  const spf = scoreSpf(spfTxt);
  const dmarc = scoreDmarc(dmarcTxt);
  const dkim = scoreDkim(found);
  const mxScore = scoreMx(mx);

  return {
    domain,
    summary: overallSummary(spf, dmarc, dkim),
    spf,
    dmarc,
    dkim,
    mx: mxScore,
  };
}

function send(res, status, body) {
  res.statusCode = status;
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Cache-Control", "no-store");
  res.end(JSON.stringify(body));
}

async function handler(req, res) {
  if (req.method === "OPTIONS") {
    res.statusCode = 204;
    res.end();
    return;
  }
  if (req.method !== "GET") {
    send(res, 405, { ok: false, error: "Use GET with a domain query, for example /api/spoofing-check?domain=example.com" });
    return;
  }

  const ip = clientIp(req);
  if (!allowRequest(ip)) {
    send(res, 429, {
      ok: false,
      error: "Too many checks from this connection. Please wait a minute and try again.",
    });
    return;
  }

  let query = {};
  try {
    const host = req.headers.host || "localhost";
    const url = new URL(req.url, "http://" + host);
    query = Object.fromEntries(url.searchParams.entries());
  } catch (_) {
    query = req.query || {};
  }
  if (req.query && req.query.domain && !query.domain) {
    query.domain = req.query.domain;
  }

  const parsed = parseDomain(query.domain);
  if (parsed.error) {
    send(res, 400, { ok: false, error: parsed.error });
    return;
  }

  try {
    const result = await runCheck(parsed.domain);
    send(res, 200, { ok: true, ...result });
  } catch (err) {
    send(res, 504, {
      ok: false,
      error: "The domain lookup took too long. Please wait a moment and try again.",
    });
  }
}

module.exports = handler;
module.exports.parseDomain = parseDomain;
module.exports.runCheck = runCheck;
module.exports.DKIM_NONE = DKIM_NONE;
