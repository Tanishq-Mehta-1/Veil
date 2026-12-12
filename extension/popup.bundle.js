(() => {
  var __getOwnPropNames = Object.getOwnPropertyNames;
  var __commonJS = (cb, mod) => function __require() {
    try {
      return mod || (0, cb[__getOwnPropNames(cb)[0]])((mod = { exports: {} }).exports, mod), mod.exports;
    } catch (e) {
      throw mod = 0, e;
    }
  };

  // popup.js
  var require_popup = __commonJS({
    "popup.js"() {
      async function fetchHealth() {
        try {
          const res = await fetch("http://localhost:8080/api/health");
          if (!res.ok) throw new Error(`HTTP Error: ${res.status}`);
          const data = await res.json();
          return data.status;
        } catch (err) {
          console.error("Failed to fetch on startup:", err);
          return err;
        }
      }
      async function setHealth() {
        document.querySelector(".health").textContent = await fetchHealth();
      }
      document.addEventListener("DOMContentLoaded", setHealth);
    }
  });
  require_popup();
})();
