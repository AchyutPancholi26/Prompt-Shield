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

  window.addEventListener("DOMContentLoaded", function () {
    var match = location.hash.match(/^#example=(.+)$/);
    if (!match) return;
    var button = document.querySelector('[data-example="' + CSS.escape(match[1]) + '"]');
    if (button) fill(button);
  });
})();
