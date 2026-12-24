(() => {
  // node_modules/botid/dist/client/core/index.mjs
  function m(r3) {
    return new Promise((t, o) => {
      if (document.querySelector(`script[src="${r3}"]`)) {
        t();
        return;
      }
      let s = document.createElement("script");
      s.src = r3, s.async = true, s.onload = () => t(), s.onerror = (c) => {
        console.error("Error loading script", c), o(c);
      }, document.head.appendChild(s);
    });
  }
  var b = "/149e9513-01fa-4fb0-aad4-566afd725d1b/2d206a39-8ed7-437e-a3be-862e0f06eea3/a-4-a/c.js";
  var w = class r {
    #e;
    #t;
    #s = 0;
    #n = String(Date.now());
    constructor() {
      let { promise: e, resolve: t } = r.#r();
      this.#e = e, this.#t = t, this.#a(), window.addEventListener("online", this.#o), window.addEventListener("visibilitychange", this.#o);
    }
    getChallenge = async () => (await this.#i(), await this.#e.then((t) => typeof t == "function" ? t() : t));
    #o = () => {
      if (document.hidden) return;
      let { promise: e, resolve: t } = r.#r();
      this.#e = e, this.#t = t, window.V_C = [], window.V_C.push = t;
      let o = document.querySelector('script[src*="c.js"]');
      o && o.remove(), this.#s += 1;
    };
    #a = () => {
      if (window.V_C) {
        let e = window.V_C.pop();
        e && this.#t(e);
      } else window.V_C = [], window.V_C.push = this.#t;
    };
    #i = () => {
      let e = new URL(b, window.location.origin);
      return e.searchParams.set("i", String(this.#s)), e.searchParams.set("v", String(3)), e.searchParams.set("h", window.location.host), e.searchParams.set("t", this.#n), m(e.pathname + e.search);
    };
    #c = () => {
      window.V_C = void 0;
    };
    static #r() {
      let e, t;
      return { promise: new Promise((s, c) => {
        e = s, t = c;
      }), resolve: e, reject: t };
    }
  };
  var C = "/149e9513-01fa-4fb0-aad4-566afd725d1b/2d206a39-8ed7-437e-a3be-862e0f06eea3";
  var R = class r2 {
    #e = false;
    #t;
    constructor(e) {
      this.#t = e;
    }
    get loaded() {
      return this.#e;
    }
    load = async () => {
      this.#e || await this.#n();
    };
    #s = () => {
      if (typeof globalThis.window > "u") throw new Error("KPSDK is not available in the server");
      if (!window.KPSDK) throw new Error("KPSDK is not loaded");
      let e = this.#t.map((t) => {
        let o = r2.#o(t.path);
        return { domain: o.host, path: o.pathname, method: t.method };
      });
      try {
        window.KPSDK.configure(e);
      } catch (t) {
        console.error("Error configuring KPSDK...", t);
      }
    };
    #n = async () => {
      let e = `${C}/p.js`, t = this;
      return new Promise((o, s) => {
        let c = () => {
          document.removeEventListener("kpsdk-load", c), this.#s();
        }, l = () => {
          document.removeEventListener("kpsdk-ready", l), t.#e = true, o();
        };
        document.addEventListener("kpsdk-load", c, { once: true }), document.addEventListener("kpsdk-ready", l, { once: true }), m(e).catch((i) => {
          document.removeEventListener("kpsdk-load", c), document.removeEventListener("kpsdk-ready", l), s(i);
        });
      });
    };
    static #o(e) {
      let t;
      try {
        t = new URL(e);
      } catch {
        t = new URL(e, location.origin);
      }
      return t;
    }
  };
  var y = (r3) => {
    let e = r3.replace(/[.?+^$[\]\\(){}|-]/g, "\\$&").split("*").join(".*");
    return new RegExp(`^${e}$`);
  };
  var v = ({ path: r3, pattern: e }) => r3.search(e) !== -1;
  function P(r3, e, t) {
    let o = window.fetch;
    window.fetch = async (s, c) => {
      let l = new URL(s instanceof Request ? s.url : s, location.href), i = l.origin === location.origin, d = c?.method ?? (s instanceof Request ? s.method : "GET"), h = t.find((f) => {
        let n = v({ path: l.pathname, pattern: y(f.path) }), a = f.method.toLowerCase() === d.toLowerCase() || f.method === "*";
        return n && a;
      });
      if (h == null || !i) return o(s, c);
      let u = await r3.getChallenge(), p = new Headers(c?.headers || (s instanceof Request ? s.headers : void 0));
      p.set("x-is-human", JSON.stringify(u)), p.set("x-path", l.pathname), p.set("x-method", d);
      let g = { ...c, headers: p };
      return e.loaded || u.b !== 0 ? o(s, g) : u.d === 1 || h?.advancedOptions?.checkLevel === "deepAnalysis" ? (await e.load(), window.fetch(s, g)) : o(s, g);
    };
  }
  async function x(r3, e, t) {
    let o = XMLHttpRequest.prototype.open, s = XMLHttpRequest.prototype.send, c = XMLHttpRequest.prototype.setRequestHeader, l = /* @__PURE__ */ new WeakMap();
    XMLHttpRequest.prototype.open = function(i, d, h, u, p) {
      return this._requestUrl = d.toString(), this._requestMethod = i, l.set(this, []), o.call(this, i, d, h ?? true, u, p);
    }, XMLHttpRequest.prototype.setRequestHeader = function(i, d) {
      c.call(this, i, d);
      let h = l.get(this) ?? [];
      h.push([i, d]), l.set(this, h);
    }, XMLHttpRequest.prototype.send = async function(i) {
      let d = this._requestUrl;
      if (!d) return s.call(this, i);
      if (this._isReexecution) return s.call(this, i);
      let h = new URL(d, location.href), u = h.origin === location.origin, p = this._requestMethod ?? "GET", g = t.find((a) => {
        let L = v({ path: h.pathname, pattern: y(a.path) }), H = a.method.toLowerCase() === p.toLowerCase() || a.method === "*";
        return L && H;
      });
      if (!g || !u) return s.call(this, i);
      let f = await r3.getChallenge();
      if (this.setRequestHeader("x-is-human", JSON.stringify(f)), this.setRequestHeader("x-path", h.pathname), this.setRequestHeader("x-method", p), f.b !== 0) return s.call(this, i);
      if (e.loaded) return s.call(this, i);
      if ((f.d === 1 || g?.advancedOptions?.checkLevel === "deepAnalysis") && await e.load(), !e.loaded) return s.call(this, i);
      let n = new XMLHttpRequest();
      n._isReexecution = true, n.open(p, d, true);
      for (let [a, L] of l.get(this) ?? []) n.setRequestHeader(a, L);
      return this.timeout && (n.timeout = this.timeout), this.responseType && (n.responseType = this.responseType), this.withCredentials && (n.withCredentials = this.withCredentials), n.onreadystatechange = () => {
        Object.defineProperty(this, "readyState", { value: n.readyState, writable: true, configurable: true }), n.readyState === XMLHttpRequest.DONE && (Object.defineProperty(this, "status", { value: n.status, writable: true, configurable: true }), Object.defineProperty(this, "statusText", { value: n.statusText, writable: true, configurable: true }), Object.defineProperty(this, "response", { value: n.response, writable: true, configurable: true }), Object.defineProperty(this, "responseText", { value: n.responseText, writable: true, configurable: true }), Object.defineProperty(this, "responseXML", { value: n.responseXML, writable: true, configurable: true }), this.getAllResponseHeaders = () => n.getAllResponseHeaders(), this.getResponseHeader = (a) => n.getResponseHeader(a)), this.onreadystatechange && this.onreadystatechange.call(this, new Event("readystatechange"));
      }, n.onload = (a) => {
        this.onload && this.onload.call(this, a);
      }, n.onerror = (a) => {
        this.onerror && this.onerror.call(this, a);
      }, n.onabort = (a) => {
        this.onabort && this.onabort.call(this, a);
      }, n.ontimeout = (a) => {
        this.ontimeout && this.ontimeout.call(this, a);
      }, n.onloadstart = (a) => {
        this.onloadstart && this.onloadstart.call(this, a);
      }, n.onloadend = (a) => {
        this.onloadend && this.onloadend.call(this, a);
      }, n.onprogress = (a) => {
        this.onprogress && this.onprogress.call(this, a);
      }, n.send(i);
    };
  }
  function q({ protect: r3 = [] }) {
    for (let o of r3) if (o.advancedOptions?.checkLevel !== void 0 && o.advancedOptions.checkLevel !== "deepAnalysis" && o.advancedOptions.checkLevel !== "basic") throw new Error(`Invalid checkLevel "${o.advancedOptions.checkLevel}" for route "${o.path}". Must be one of: deepAnalysis, basic`);
    let e = new w(), t = new R(r3);
    x(e, t, r3).catch((o) => {
      console.error("Error patching XMLHttpRequest:", o);
    }), P(e, t, r3);
  }
  var B = (r3) => {
    q(r3);
  };

  // scripts/botid-init-src.js
  B({
    protect: [
      {
        path: "/api/spoofing-check",
        method: "GET"
      }
    ]
  });
  window.GNA_BOTID_READY = true;
})();
