(function () {
  var form = document.getElementById("check-form");
  var input = document.getElementById("domain");
  var err = document.getElementById("check-err");
  var limitMsg = document.getElementById("limit-msg");
  var results = document.getElementById("results");
  var summaryEl = document.getElementById("result-summary");
  var domainEl = document.getElementById("result-domain");
  var list = document.getElementById("result-list");
  var follow = document.getElementById("follow-up");
  var ctaBefore = document.getElementById("cta-before-report");
  var ctaAfter = document.getElementById("cta-after-report");
  var emailForm = document.getElementById("email-form");
  var emailErr = document.getElementById("email-err");
  var emailDone = document.getElementById("email-done");
  var fullReport = document.getElementById("full-report");
  var reportDomain = document.getElementById("report-domain");
  var reportSummary = document.getElementById("report-summary");
  var reportList = document.getElementById("report-list");
  var printBtn = document.getElementById("print-report");
  var lastResult = null;
  var botIdFailed = false;
  var BOTID_BLOCKED = "If you use an ad or script blocker, allow this page and try again.";
  var BOTID_FORBIDDEN = "We couldn't complete this check from this browser. Refresh the page and try again. If you use an ad or script blocker, allow this page.";

  function markBotIdFailed() {
    botIdFailed = true;
  }

  var botIdInit = document.querySelector('script[src="/botid-init.js"]');
  if (!botIdInit) botIdFailed = true;
  else botIdInit.addEventListener("error", markBotIdFailed);

  document.addEventListener("error", function (event) {
    var target = event.target;
    if (target && target.tagName === "SCRIPT" && target.src && target.src.indexOf("/149e9513-01fa-4fb0-aad4-566afd725d1b/") !== -1) {
      botIdFailed = true;
    }
  }, true);

  function botIdReady() {
    if (botIdFailed) return false;
    try {
      return !/\[native code\]/.test(Function.prototype.toString.call(window.fetch));
    } catch (_) {
      return false;
    }
  }

  var STATUS_LABEL = {
    pass: "Pass",
    partial: "Partial",
    fail: "Fail",
    info: "Info",
    unknown: "Couldn't check",
  };

  function isIpv4(value) {
    var parts = value.split(".");
    if (parts.length !== 4) return false;
    return parts.every(function (part) {
      if (!/^\d{1,3}$/.test(part)) return false;
      var n = Number(part);
      return n >= 0 && n <= 255 && String(n) === part;
    });
  }

  function parseDomain(raw) {
    var value = String(raw || "").trim();
    if (!value) return { error: "Enter a domain or an email address." };
    if (value.indexOf("@") !== -1) {
      var at = value.lastIndexOf("@");
      var local = value.slice(0, at);
      value = value.slice(at + 1);
      if (!local || !value) return { error: "Enter a full email address, or just the domain." };
    }
    value = value.replace(/^https?:\/\//i, "").replace(/\/+$/, "").replace(/\.$/, "");
    if (!value) return { error: "Enter a domain or an email address." };
    if (value.indexOf("/") !== -1 || value.indexOf("://") !== -1 || /^[a-z0-9.-]+\.[a-z]{2,}[?#]/i.test(value)) {
      return { error: "Please enter a domain only, such as example.com, without a path or extra URL parts." };
    }
    if (/\s/.test(value)) {
      return { error: "Please enter a domain, such as example.com." };
    }
    if (value.indexOf(":") !== -1 || isIpv4(value)) {
      return { error: "Please enter a domain name, not an IP address." };
    }
    var ascii = value.toLowerCase();
    try {
      ascii = new URL("http://" + value).hostname;
    } catch (_) {
      return { error: "Please enter a domain, such as example.com." };
    }
    if (ascii.indexOf("www.") === 0 && ascii.split(".").length >= 3) {
      ascii = ascii.slice(4);
    }
    if (!ascii || ascii.length > 253) {
      return { error: "That domain is too long. Domain names can be at most 253 characters." };
    }
    if (isIpv4(ascii) || ascii.indexOf(":") !== -1) {
      return { error: "Please enter a domain name, not an IP address." };
    }
    var labels = ascii.split(".");
    if (labels.length < 2) {
      return { error: "Please include the domain ending, such as .com or .net." };
    }
    var labelRe = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;
    for (var i = 0; i < labels.length; i += 1) {
      if (!labels[i] || labels[i].length > 63 || !labelRe.test(labels[i])) {
        return { error: "Please enter a domain, such as example.com." };
      }
    }
    var tld = labels[labels.length - 1];
    if (!/^[a-z]{2,}$/i.test(tld) && !/^xn--[a-z0-9-]{2,}$/i.test(tld)) {
      return { error: "Please include a valid domain ending, such as .com or .net." };
    }
    return { domain: ascii };
  }

  function escapeHtml(value) {
    return String(value || "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function badge(status) {
    var label = STATUS_LABEL[status] || "Info";
    return '<span class="status-badge status-' + status + '"><span class="status-text">' + label + "</span></span>";
  }

  function itemHtml(title, item, withSteps) {
    var html =
      '<article class="check-item">' +
      '<div class="check-item-head"><h3>' +
      title +
      "</h3>" +
      badge(item.status) +
      "</div>" +
      "<p>" +
      escapeHtml(item.meaning) +
      "</p>";
    if (withSteps && item.fixSteps && item.fixSteps.length) {
      html += '<ol class="fix-steps">';
      item.fixSteps.forEach(function (step) {
        html += "<li>" + escapeHtml(step) + "</li>";
      });
      html += "</ol>";
    } else if (item.status === "unknown" && item.hint) {
      html += '<p class="hint">' + escapeHtml(item.hint) + "</p>";
    }
    html += "</article>";
    return html;
  }

  function showResult(data) {
    lastResult = data;
    domainEl.textContent = data.domain;
    summaryEl.textContent = data.summary;
    list.innerHTML =
      itemHtml("SPF", data.spf, false) +
      itemHtml("DMARC", data.dmarc, false) +
      itemHtml("DKIM", data.dkim, false) +
      itemHtml("Mail provider (MX)", data.mx, false);
    results.hidden = false;
    follow.hidden = false;
    fullReport.hidden = true;
    ctaBefore.hidden = false;
    ctaAfter.hidden = true;
    emailForm.hidden = false;
    emailDone.hidden = true;
    document.getElementById("email-domain").value = data.domain;
    document.getElementById("email-summary").value = data.summary;
    document.getElementById("email-report").value = data.fullReport || "";
    document.getElementById("email-subject").value = "Spoofing check: " + data.domain;
    results.focus();
  }

  function revealReport(data) {
    reportDomain.textContent = data.domain;
    reportSummary.textContent = data.summary;
    reportList.innerHTML =
      itemHtml("SPF", data.spf, true) +
      itemHtml("DMARC", data.dmarc, true) +
      itemHtml("DKIM", data.dkim, true) +
      itemHtml("Mail provider (MX)", data.mx, true);
    fullReport.hidden = false;
    ctaBefore.hidden = true;
    ctaAfter.hidden = false;
    fullReport.focus();
  }

  form.addEventListener("submit", async function (e) {
    e.preventDefault();
    err.textContent = "";
    limitMsg.hidden = true;
    var parsed = parseDomain(input.value);
    if (parsed.error) {
      err.textContent = parsed.error;
      input.focus();
      return;
    }
    if (!botIdReady()) {
      err.textContent = BOTID_BLOCKED;
      return;
    }
    var button = form.querySelector("button[type=submit]");
    button.disabled = true;
    button.textContent = "Checking…";
    try {
      var response = await fetch("/api/spoofing-check?domain=" + encodeURIComponent(parsed.domain), {
        headers: { Accept: "application/json" },
      });
      var data = {};
      try {
        data = await response.json();
      } catch (_) {}
      if (response.status === 429 || data.limit) {
        results.hidden = true;
        follow.hidden = true;
        limitMsg.hidden = false;
        return;
      }
      if (response.status === 403) {
        err.textContent = BOTID_FORBIDDEN;
        return;
      }
      if (!response.ok || !data.ok) {
        throw new Error(data.error || "We could not complete this check just now. Please try again in a minute.");
      }
      showResult(data);
    } catch (ex) {
      err.textContent = botIdFailed
        ? BOTID_BLOCKED
        : (ex && ex.message) || "We could not complete this check just now. Please try again in a minute.";
    } finally {
      button.disabled = false;
      button.textContent = "Check this domain";
    }
  });

  emailForm.addEventListener("submit", async function (e) {
    e.preventDefault();
    emailErr.textContent = "";
    if (!lastResult) {
      emailErr.textContent = "Run a check first, then we can email you the full report.";
      return;
    }
    if (!emailForm.reportValidity()) return;
    var button = emailForm.querySelector("button[type=submit]");
    button.disabled = true;
    try {
      var response = await fetch(emailForm.action, {
        method: "POST",
        body: new FormData(emailForm),
        headers: { Accept: "application/json" },
      });
      var payload = {};
      try {
        payload = await response.json();
      } catch (_) {}
      if (!response.ok || payload.ok === false) throw new Error("send failed");
      emailForm.hidden = true;
      emailDone.hidden = false;
      emailDone.style.display = "block";
      revealReport(lastResult);
      emailDone.focus();
    } catch (_) {
      emailErr.textContent = "Something went wrong sending your request. Please try again, or email info@gnaitservices.com.";
      button.disabled = false;
    }
  });

  printBtn.addEventListener("click", function () {
    window.print();
  });
})();
