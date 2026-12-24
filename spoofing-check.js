(function () {
  var form = document.getElementById("check-form");
  var input = document.getElementById("domain");
  var err = document.getElementById("check-err");
  var results = document.getElementById("results");
  var summaryEl = document.getElementById("result-summary");
  var domainEl = document.getElementById("result-domain");
  var list = document.getElementById("result-list");
  var follow = document.getElementById("follow-up");
  var emailForm = document.getElementById("email-form");
  var emailErr = document.getElementById("email-err");
  var emailDone = document.getElementById("email-done");
  var lastResult = null;

  var STATUS_LABEL = {
    pass: "Pass",
    partial: "Partial",
    fail: "Fail",
    info: "Info",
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
    if (/[\/\s?#]/.test(value) || value.indexOf("://") !== -1) {
      return { error: "Please enter a domain only, such as example.com, without a path or extra URL parts." };
    }
    if (value.indexOf(":") !== -1 || isIpv4(value)) {
      return { error: "Please enter a domain name, not an IP address." };
    }
    var ascii = value.toLowerCase();
    try {
      ascii = new URL("http://" + value).hostname;
    } catch (_) {
      return { error: "That does not look like a valid domain. Try something like example.com." };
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
        return { error: "That does not look like a valid domain. Check the spelling and try again." };
      }
    }
    var tld = labels[labels.length - 1];
    if (!/^[a-z]{2,}$/i.test(tld) && !/^xn--[a-z0-9-]{2,}$/i.test(tld)) {
      return { error: "Please include a valid domain ending, such as .com or .net." };
    }
    return { domain: ascii };
  }

  function badge(status) {
    var label = STATUS_LABEL[status] || "Info";
    return '<span class="status-badge status-' + status + '"><span class="status-text">' + label + "</span></span>";
  }

  function itemHtml(title, item) {
    return (
      '<article class="check-item">' +
      '<div class="check-item-head"><h3>' +
      title +
      "</h3>" +
      badge(item.status) +
      "</div>" +
      "<p>" +
      item.meaning +
      "</p>" +
      '<p class="hint"><strong>Next step:</strong> ' +
      item.hint +
      "</p>" +
      "</article>"
    );
  }

  function plainSummary(data) {
    var lines = [
      "Spoofing check for " + data.domain,
      data.summary,
      "SPF: " + (STATUS_LABEL[data.spf.status] || data.spf.status) + ". " + data.spf.meaning,
      "DMARC: " + (STATUS_LABEL[data.dmarc.status] || data.dmarc.status) + ". " + data.dmarc.meaning,
      "DKIM: " + (STATUS_LABEL[data.dkim.status] || data.dkim.status) + ". " + data.dkim.meaning,
      "MX: " + data.mx.meaning,
    ];
    return lines.join("\n");
  }

  function showResult(data) {
    lastResult = data;
    domainEl.textContent = data.domain;
    summaryEl.textContent = data.summary;
    list.innerHTML =
      itemHtml("SPF", data.spf) +
      itemHtml("DMARC", data.dmarc) +
      itemHtml("DKIM", data.dkim) +
      itemHtml("Mail provider (MX)", data.mx);
    results.hidden = false;
    follow.hidden = false;
    document.getElementById("email-domain").value = data.domain;
    document.getElementById("email-summary").value = plainSummary(data);
    document.getElementById("email-subject").value = "Spoofing check: " + data.domain;
    results.focus();
  }

  form.addEventListener("submit", async function (e) {
    e.preventDefault();
    err.textContent = "";
    var parsed = parseDomain(input.value);
    if (parsed.error) {
      err.textContent = parsed.error;
      input.focus();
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
      if (!response.ok || !data.ok) {
        throw new Error(data.error || "We could not complete this check just now. Please try again in a minute.");
      }
      showResult(data);
    } catch (ex) {
      err.textContent = ex.message || "We could not complete this check just now. Please try again in a minute.";
    } finally {
      button.disabled = false;
      button.textContent = "Check this domain";
    }
  });

  emailForm.addEventListener("submit", async function (e) {
    e.preventDefault();
    emailErr.textContent = "";
    if (!lastResult) {
      emailErr.textContent = "Run a check first, then we can email you the result.";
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
      emailDone.focus();
    } catch (_) {
      emailErr.textContent = "Something went wrong sending your request. Please try again, or email info@gnaitservices.com.";
      button.disabled = false;
    }
  });
})();
