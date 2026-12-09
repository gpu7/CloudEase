(function () {
  var form = document.querySelector("form");
  if (!form) return;
  var sent = document.getElementById("sent");
  var failed = document.getElementById("form-error");
  var defaultError = failed ? failed.textContent : "";
  form.addEventListener("submit", function (event) {
    event.preventDefault();
    if (!form.reportValidity()) return;
    var token = "";
    if (window.turnstile && typeof window.turnstile.getResponse === "function") {
      token = String(window.turnstile.getResponse() || "");
    }
    if (!token) {
      if (sent) sent.hidden = true;
      if (failed) failed.hidden = false;
      return;
    }
    var data = new FormData(form);
    var body = {
      name: String(data.get("name") || "").trim(),
      email: String(data.get("email") || "").trim(),
      phone: String(data.get("phone") || "").trim(),
      message: String(data.get("message") || "").trim(),
      company: String(data.get("company") || "").trim(),
      turnstile: token,
    };
    if (sent) sent.hidden = true;
    if (failed) failed.hidden = true;
    var button = form.querySelector("button");
    if (button) button.disabled = true;
    fetch("/api/contact", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    }).then(function (response) {
      return response.json().then(function (payload) {
        return {
          ok: response.ok && payload && payload.ok,
          error: payload && payload.error,
        };
      }, function () {
        return { ok: false };
      });
    }).then(function (result) {
      if (result.ok) {
        form.reset();
        if (window.turnstile && typeof window.turnstile.reset === "function") {
          window.turnstile.reset();
        }
        if (sent) sent.hidden = false;
      } else if (failed) {
        failed.textContent = result.error || defaultError;
        failed.hidden = false;
      }
    }).catch(function () {
      if (failed) failed.hidden = false;
    }).then(function () {
      if (button) button.disabled = false;
    });
  });
})();
