// Fills a form from an example card ("Try it") and opens #example=<id> links from the catalogue.
(function () {
  function fill(button) {
    var form = document.getElementById(button.dataset.form);
    if (!form) return;
    var values = JSON.parse(button.dataset.values);
    Object.keys(values).forEach(function (name) {
      var fields = form.querySelectorAll('[name="' + name + '"]');
      fields.forEach(function (field) {
        if (field.type === "radio") field.checked = field.value === values[name];
        else if (field.type === "checkbox") field.checked = Boolean(values[name]);
        else field.value = values[name];
      });
    });
    form.scrollIntoView({ block: "start" });
    if (button.dataset.submit === "true") form.requestSubmit();
  }

  document.addEventListener("click", function (event) {
    var button = event.target.closest("[data-example]");
    if (button) { event.preventDefault(); fill(button); }
    var reset = event.target.closest("[data-new-session]");
    if (reset) {
      event.preventDefault();
      var input = document.getElementById(reset.dataset.newSession);
      input.value = "web-" + Math.random().toString(16).slice(2, 10);
      var label = document.getElementById(reset.dataset.newSession + "-label");
      if (label) label.textContent = input.value;
      var log = document.getElementById("chat-log");
      if (log) log.innerHTML = "";
    }
  });

  // Busy state: top progress bar and a dimmed result area while a request runs.
  var pending = 0;
  var MIN_VISIBLE_MS = 450; // fast scans return in milliseconds; keep the indicator long enough to see
  function busy(on, target) {
    pending = Math.max(0, pending + (on ? 1 : -1));
    document.body.classList.toggle("busy", pending > 0);
    if (target) target.classList.toggle("htmx-target-busy", on);
  }
  document.addEventListener("htmx:beforeRequest", function (e) {
    e.detail.elt.dataset.busySince = Date.now();
    busy(true, e.detail.target);
  });
  document.addEventListener("htmx:afterRequest", function (e) {
    var elt = e.detail.elt;
    var left = MIN_VISIBLE_MS - (Date.now() - Number(elt.dataset.busySince || 0));
    elt.classList.add("htmx-request"); // htmx drops this now; hold it for the spinner
    setTimeout(function () { elt.classList.remove("htmx-request"); busy(false, e.detail.target); }, Math.max(0, left));
  });
  // Plain forms (benchmark, attack library) reload the page: show the same state until it does.
  document.addEventListener("submit", function (e) {
    if (e.defaultPrevented || e.target.hasAttribute("hx-post")) return;
    e.target.classList.add("htmx-request");
    busy(true);
  });
  window.addEventListener("pageshow", function () {
    pending = 0;
    document.body.classList.remove("busy");
    document.querySelectorAll("form.htmx-request").forEach(function (f) { f.classList.remove("htmx-request"); });
  });

  window.addEventListener("DOMContentLoaded", function () {
    var match = location.hash.match(/^#example=(.+)$/);
    if (!match) return;
    var button = document.querySelector('[data-example="' + CSS.escape(match[1]) + '"]');
    if (button) fill(button);
  });
})();
