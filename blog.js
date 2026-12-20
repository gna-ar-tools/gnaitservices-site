/**
 * Blog helpers for gnaitservices.com
 *
 * PILOT NOTE TOGGLE
 * Set PILOT_NOTE_ENABLED to false to hide the 5 free Security Review
 * pilot note on every article. One line, sitewide.
 *
 * FTC AFFILIATE DISCLOSURE
 * On an article, set data-ftc-disclosure="true" on <article class="blog-article">.
 * Default is "false". The banner stays hidden unless the flag is true.
 *
 * AFFILIATE LINKS
 * Mark a paid/affiliate URL with class="affiliate-link".
 * This script adds rel="sponsored noopener" if it is missing.
 * Example:
 *   <a class="affiliate-link" href="https://example.com/product" rel="sponsored noopener">Product name</a>
 * Do not add placeholder or unverified affiliate URLs.
 */
(function () {
  var PILOT_NOTE_ENABLED = true;

  function ready(fn) {
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", fn);
    } else {
      fn();
    }
  }

  ready(function () {
    document.querySelectorAll("[data-pilot-note]").forEach(function (el) {
      el.hidden = !PILOT_NOTE_ENABLED;
    });

    var toc = document.querySelector("details.toc-mobile");
    if (toc && window.matchMedia("(max-width:979px)").matches) {
      toc.removeAttribute("open");
    }

    var article = document.querySelector("article.blog-article");
    var banner = document.querySelector("[data-ftc-banner]");
    if (banner) {
      var on = article && article.getAttribute("data-ftc-disclosure") === "true";
      banner.hidden = !on;
    }

    document.querySelectorAll("a.affiliate-link").forEach(function (link) {
      var rel = (link.getAttribute("rel") || "").split(/\s+/).filter(Boolean);
      ["sponsored", "noopener"].forEach(function (token) {
        if (rel.indexOf(token) === -1) rel.push(token);
      });
      link.setAttribute("rel", rel.join(" "));
    });
  });
})();
