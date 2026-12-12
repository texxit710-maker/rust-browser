(function () {
  if (document.getElementById("__rb_ext_hello")) return;
  var d = document.createElement("div");
  d.id = "__rb_ext_hello";
  d.textContent = "RUST EXTENSION OK";
  d.style.cssText =
    "position:fixed;left:12px;bottom:12px;z-index:2147483647;" +
    "background:#0a7f3f;color:#fff;padding:8px 12px;border-radius:8px;" +
    "font:600 13px Segoe UI,system-ui,sans-serif;box-shadow:0 6px 18px rgba(0,0,0,.35);" +
    "pointer-events:none;";
  document.documentElement.appendChild(d);
})();
