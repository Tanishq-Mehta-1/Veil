"use strict";
(() => {
  var __getOwnPropNames = Object.getOwnPropertyNames;
  var __commonJS = (cb, mod) => function __require() {
    try {
      return mod || (0, cb[__getOwnPropNames(cb)[0]])((mod = { exports: {} }).exports, mod), mod.exports;
    } catch (e) {
      throw mod = 0, e;
    }
  };

  // popup.ts
  var require_popup = __commonJS({
    "popup.ts"() {
      async function fetchHealth() {
        try {
          const res = await fetch("http://localhost:8080/api/health");
          if (!res.ok) throw new Error(`HTTP Error: ${res.status}`);
          const data = await res.json();
          return data.status;
        } catch (err) {
          console.error("Failed to fetch on startup:", err);
          return "Unavailable";
        }
      }
      async function setHealth() {
        var healthClass = document.querySelector(".health");
        if (healthClass != null) {
          healthClass.textContent = await fetchHealth();
        }
      }
      document.addEventListener("DOMContentLoaded", setHealth);
    }
  });
  require_popup();
})();
