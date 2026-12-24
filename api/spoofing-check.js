"use strict";

const dns = require("dns").promises;
const { domainToASCII } = require("url");
const { checkBotId } = require("botid/server");

const LOOKUP_MS = 4000;
const DAILY_LIMIT = 5;
const DOMAIN_CACHE_TTL = 3600;
const LIMIT_MESSAGE =
  "You've reached today's free checks. Come back tomorrow or book a Security Review.";
const DKIM_SELECTORS = ["google", "selector1", "selector2", "default", "k1", "s1", "s2", "mail"];
const DKIM_NONE =
  "We couldn't confirm DKIM from the outside. This is common, and we check it in the review.";
const LOOKUP_RETRY = "Wait a minute and run the check again.";

const memory = new Map();

function headerValue(req, name) {
  const value = req.headers[name];
  if (Array.isArray(value)) return value[0] || "";
  return typeof value === "string" ? value : "";
}

function normalizeIp(value) {
  let ip = String(value || "").split(",")[0].trim();
  if (!ip) return "";
  if (ip.startsWith("[")) {
    const end = ip.indexOf("]");
    if (end !== -1) ip = ip.slice(1, end);
  } else if (/^\d{1,3}(?:\.\d{1,3}){3}:\d+$/.test(ip)) {
    ip = ip.slice(0, ip.lastIndexOf(":"));
  }
  if (ip.toLowerCase().startsWith("::ffff:")) ip = ip.slice(7);
  return ip.toLowerCase();
}

function clientIp(req) {
  const headers = {
    get(name) {
      return headerValue(req, String(name).toLowerCase()) || undefined;
    },
  };
  let fromHelper = "";
  try {
    const { ipAddress } = require("@vercel/functions");
    fromHelper = ipAddress(headers) || "";
  } catch (_) {}
  const candidates = [
    fromHelper,
    headerValue(req, "x-real-ip"),
    headerValue(req, "x-vercel-forwarded-for"),
    headerValue(req, "x-forwarded-for"),
    req.socket && req.socket.remoteAddress,
  ];
  for (const candidate of candidates) {
    const ip = normalizeIp(candidate);
    if (ip) return ip;
  }
  return "unknown";
}

function utcDayKey() {
  return new Date().toISOString().slice(0, 10);
}

function secondsUntilUtcMidnight() {
  const now = new Date();
  const next = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() + 1);
  return Math.max(60, Math.ceil((next - now.getTime()) / 1000));
}

function memoryGet(key) {
  const entry = memory.get(key);
  if (!entry) return null;
  if (entry.expires && Date.now() > entry.expires) {
    memory.delete(key);
    return null;
  }
  return entry.value;
}

function memorySet(key, value, ttlSeconds) {
  memory.set(key, { value, expires: Date.now() + ttlSeconds * 1000 });
  if (memory.size > 5000) {
    const now = Date.now();
    for (const [itemKey, entry] of memory) {
      if (entry.expires && now > entry.expires) memory.delete(itemKey);
    }
  }
}

function getRuntimeCache() {
  try {
    const { getCache } = require("@vercel/functions");
    return getCache();
  } catch (_) {
    return null;
  }
}

async function cacheGet(key) {
  const cache = getRuntimeCache();
  if (cache) {
    try {
      const value = await cache.get(key);
      if (value != null) return value;
    } catch (_) {}
  }
  return memoryGet(key);
}

async function cacheSet(key, value, ttlSeconds) {
  memorySet(key, value, ttlSeconds);
  const cache = getRuntimeCache();
  if (!cache) return;
  try {
    await cache.set(key, value, { ttl: ttlSeconds });
  } catch (_) {}
}

function readCount(value) {
  if (value && typeof value === "object" && value.count != null) {
    const count = Number(value.count);
    return Number.isFinite(count) ? count : 0;
  }
  const count = Number(value || 0);
  return Number.isFinite(count) ? count : 0;
}

async function allowDailyCheck(ip) {
  const key = "spoof:day:v2:" + utcDayKey() + ":" + ip;
  const current = readCount(await cacheGet(key));
  if (current >= DAILY_LIMIT) return false;
  await cacheSet(key, { count: current + 1 }, secondsUntilUtcMidnight());
  return true;
}

async function verifyHuman(req) {
  try {
    const verification = await checkBotId({
      advancedOptions: {
        headers: req.headers,
      },
    });
    if (verification.isBot) {
      console.warn("spoofing-check BotID blocked a request");
    }
    return !verification.isBot;
  } catch (err) {
    console.error("spoofing-check BotID check failed", err && err.message ? err.message : "unknown error");
    // Local runs without Vercel BotID should not block the check.
    return process.env.VERCEL !== "1";
  }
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
  if (value.includes("/") || value.includes("://") || /^[a-z0-9.-]+\.[a-z]{2,}[?#]/i.test(value)) {
    return { error: "Please enter a domain only, such as example.com, without a path or extra URL parts." };
  }
  if (/\s/.test(value)) {
    return { error: "Please enter a domain, such as example.com." };
  }
  if (value.includes(":")) {
    return { error: "Please enter a domain name, not an IP address or a URL with a port." };
  }
  if (isIp(value)) {
    return { error: "Please enter a domain name, not an IP address." };
  }

  let ascii = domainToASCII(value);
  if (!ascii) {
    return { error: "Please enter a domain, such as example.com." };
  }
  ascii = ascii.toLowerCase();
  if (ascii.startsWith("www.") && ascii.split(".").length >= 3) {
    ascii = ascii.slice(4);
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
      return { error: "Please enter a domain, such as example.com." };
    }
  }
  const tld = labels[labels.length - 1];
  if (!/^[a-z]{2,}$/i.test(tld) && !/^xn--[a-z0-9-]{2,}$/i.test(tld)) {
    return { error: "Please include a valid domain ending, such as .com or .net." };
  }

  return { domain: ascii };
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
      status: "unknown",
      present: false,
      valid: false,
      includeCount: 0,
      ending: "none",
      records: [],
      meaning: "We could not finish the SPF lookup just now.",
      hint: LOOKUP_RETRY,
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
      status: "unknown",
      present: false,
      policy: "",
      rua: false,
      record: "",
      meaning: "We could not finish the DMARC lookup just now.",
      hint: LOOKUP_RETRY,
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

function scoreDkim(found, lookupFailed) {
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
  if (lookupFailed) {
    return {
      status: "unknown",
      found: false,
      selectors: [],
      meaning: "We could not finish the DKIM lookup just now.",
      hint: LOOKUP_RETRY,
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
      status: "unknown",
      provider: "unknown",
      host: "",
      records: [],
      meaning: "We could not finish the mail-server lookup just now.",
      hint: LOOKUP_RETRY,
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
  const unknowns = [];
  if (spf.status === "unknown") unknowns.push("SPF");
  if (dmarc.status === "unknown") unknowns.push("DMARC");
  if (dkim.status === "unknown") unknowns.push("DKIM");
  const issues = [];
  if (spf.status === "fail") issues.push("SPF");
  if (dmarc.status === "fail") issues.push("DMARC");
  const partials = [];
  if (spf.status === "partial") partials.push("SPF");
  if (dmarc.status === "partial") partials.push("DMARC");

  const unknownList =
    unknowns.length <= 1
      ? unknowns.join("")
      : unknowns.slice(0, -1).join(", ") + ", and " + unknowns[unknowns.length - 1];
  if (unknowns.length && !issues.length && !partials.length) {
    return "We couldn't check " + unknownList + " just now. Please try again in a minute.";
  }
  if (unknowns.length) {
    return "This check found some results, and we couldn't check " + unknownList + " just now. Please try again in a minute for a complete result.";
  }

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

function spfFixSteps(spf) {
  const samples = [
    "Microsoft 365 sample: v=spf1 include:spf.protection.outlook.com -all",
    "Google Workspace sample: v=spf1 include:_spf.google.com -all",
    "If other services send mail for this domain, add their include: values to the same single record. Replace the sample includes with the senders you actually use.",
  ];
  if (spf.status === "unknown") {
    return [LOOKUP_RETRY];
  }
  if (!spf.present) {
    return [
      "Sign in to the DNS host for this domain.",
      "Add one TXT record on the root domain (@ or the domain name itself).",
      "Publish a single SPF record that lists every service that sends mail for the domain.",
    ].concat(samples);
  }
  if (spf.present && !spf.valid) {
    return [
      "Keep only one SPF TXT record. Receiving servers treat more than one v=spf1 record as an error.",
      "Combine the allowed senders into that one record, then remove the extra SPF records.",
    ].concat(samples);
  }
  const steps = [];
  if (spf.ending === "+all") {
    steps.push("Edit the existing SPF record and change the ending from +all to ~all or -all.");
  } else if (spf.ending === "?all" || spf.ending === "none") {
    steps.push("Edit the existing SPF record so it ends with ~all or -all after the allowed senders.");
  } else if (spf.ending === "~all") {
    steps.push("Confirm every real sender is listed. After that, -all is the stricter ending if you want receiving servers to reject unlisted mail.");
  } else if (spf.ending === "redirect") {
    steps.push("Open the domain named in the redirect= value and confirm that domain has a complete SPF record for the services you use.");
  }
  if (spf.includeCount > 10) {
    steps.push("Reduce include: entries so SPF stays within the usual 10 DNS-lookup limit. Your DNS helper can flatten or simplify the record.");
  }
  if (!steps.length) {
    steps.push("Keep the SPF record current when you add or remove a mail, newsletter, or invoicing service.");
  }
  return steps.concat(samples);
}

function dmarcFixSteps(dmarc, domain) {
  const host = "_dmarc." + domain;
  const starter = "v=DMARC1; p=none; rua=mailto:dmarc-reports@" + domain;
  const stronger = "v=DMARC1; p=quarantine; rua=mailto:dmarc-reports@" + domain;
  if (dmarc.status === "unknown") {
    return [LOOKUP_RETRY];
  }
  if (!dmarc.present) {
    return [
      "Add a TXT record at " + host + ".",
      "A common first record is: " + starter,
      "Replace the rua address with a mailbox that can receive DMARC reports.",
      "After you review those reports, a stronger record is: " + stronger,
      "Some offices later move to p=reject once legitimate mail is passing.",
    ];
  }
  const steps = [];
  if (dmarc.policy === "none") {
    steps.push("The current policy is p=none, which monitors only. After reports look clean, update the record toward: " + stronger);
  } else if (dmarc.policy === "quarantine" || dmarc.policy === "reject") {
    steps.push("Keep the current policy in place and review reports so a new mail service is not blocked by mistake.");
  } else {
    steps.push("Set the policy tag to p=none, p=quarantine, or p=reject.");
  }
  if (!dmarc.rua) {
    steps.push("Add a rua tag, for example rua=mailto:dmarc-reports@" + domain + ", so you receive DMARC reports.");
  }
  steps.push("Publish the DMARC record as a TXT record at " + host + ".");
  return steps;
}

function dkimFixSteps(dkim) {
  const steps = [];
  if (dkim.status === "unknown") {
    return [LOOKUP_RETRY];
  }
  if (dkim.found) {
    steps.push("A DKIM key was found for selector " + dkim.selectors.join(", ") + ". Keep signing turned on in the mail service.");
  } else {
    steps.push("This outside check looks only for common selector names. A missing public key here does not prove DKIM is off.");
  }
  steps.push("Microsoft 365: open the Microsoft 365 admin center, go to Settings, then Domains, select the domain, and open DKIM. Turn on signing and publish the two CNAME records Microsoft shows, usually selector1 and selector2.");
  steps.push("Google Workspace: open the Google Admin console, go to Apps, Google Workspace, Gmail, then Authenticate email. Generate a DKIM key and publish the TXT record Google shows at the selector host, often google._domainkey.yourdomain.");
  steps.push("After the DNS records are published, turn signing on in the mail service and send an email to confirm the signature is present.");
  return steps;
}

function mxFixSteps(mx) {
  if (mx.status === "unknown") {
    return [LOOKUP_RETRY];
  }
  if (mx.provider === "none") {
    return [
      "If this domain should receive mail, publish MX records for the mail provider.",
      "Microsoft 365 MX records usually end with mail.protection.outlook.com.",
      "Google Workspace MX records usually include smtp.google.com or aspmx.l.google.com.",
    ];
  }
  return [
    "Mail provider is informational. SPF, DKIM, and DMARC still need to match the service that sends mail for this domain.",
  ];
}

function buildFullReport(result) {
  const lines = [
    "Full email spoofing check report for " + result.domain,
    "",
    result.summary,
    "",
    "This report is general guidance. It does not guarantee protection from spoofing or business email compromise (BEC).",
    "",
    "SPF — " + result.spf.status,
    result.spf.meaning,
  ];
  result.spf.fixSteps.forEach((step, i) => lines.push((i + 1) + ". " + step));
  lines.push("", "DMARC — " + result.dmarc.status, result.dmarc.meaning);
  result.dmarc.fixSteps.forEach((step, i) => lines.push((i + 1) + ". " + step));
  lines.push("", "DKIM — " + result.dkim.status, result.dkim.meaning);
  result.dkim.fixSteps.forEach((step, i) => lines.push((i + 1) + ". " + step));
  lines.push("", "Mail provider (MX) — " + result.mx.status, result.mx.meaning);
  result.mx.fixSteps.forEach((step, i) => lines.push((i + 1) + ". " + step));
  lines.push(
    "",
    "A $149 Security Review can also look at logins, backups, and payment approvals, which this outside check cannot see."
  );
  return lines.join("\n");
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
  let dkimLookupFailed = false;
  dkimResults.forEach((item) => {
    if (!item.result.ok) dkimLookupFailed = true;
    if (item.result.ok && looksLikeDkim(item.result.records)) {
      found.push({ selector: item.selector, records: item.result.records });
    }
  });

  const spf = scoreSpf(spfTxt);
  const dmarc = scoreDmarc(dmarcTxt);
  const dkim = scoreDkim(found, dkimLookupFailed && !found.length);
  const mxScore = scoreMx(mx);
  spf.fixSteps = spfFixSteps(spf);
  dmarc.fixSteps = dmarcFixSteps(dmarc, domain);
  dkim.fixSteps = dkimFixSteps(dkim);
  mxScore.fixSteps = mxFixSteps(mxScore);

  const result = {
    domain,
    summary: overallSummary(spf, dmarc, dkim),
    spf,
    dmarc,
    dkim,
    mx: mxScore,
  };
  result.fullReport = buildFullReport(result);
  return result;
}

function send(res, status, body) {
  res.statusCode = status;
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("CDN-Cache-Control", "no-store");
  res.setHeader("Vercel-CDN-Cache-Control", "no-store");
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

  const human = await verifyHuman(req);
  if (!human) {
    send(res, 403, {
      ok: false,
      error: "We couldn't complete this check from this browser. Refresh the page and try again. If you use an ad or script blocker, allow this page.",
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

  const ip = clientIp(req);
  if (!(await allowDailyCheck(ip))) {
    send(res, 429, {
      ok: false,
      error: LIMIT_MESSAGE,
      limit: true,
    });
    return;
  }

  try {
    const cacheKey = "spoof:domain:v3:" + parsed.domain;
    const cached = await cacheGet(cacheKey);
    if (cached && cached.domain === parsed.domain) {
      send(res, 200, { ok: true, cached: true, ...cached });
      return;
    }
    const result = await runCheck(parsed.domain);
    const incomplete = [result.spf, result.dmarc, result.dkim, result.mx].some((item) => item.status === "unknown");
    if (!incomplete) {
      await cacheSet(cacheKey, result, DOMAIN_CACHE_TTL);
    }
    send(res, 200, { ok: true, cached: false, ...result });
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
module.exports.LIMIT_MESSAGE = LIMIT_MESSAGE;
module.exports.DAILY_LIMIT = DAILY_LIMIT;
