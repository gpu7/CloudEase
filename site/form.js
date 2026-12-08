(function () {
  var form = document.querySelector("form");
  if (!form) return;
  form.addEventListener("submit", function (event) {
    event.preventDefault();
    if (!form.reportValidity()) return;
    var data = new FormData(form);
    var phone = String(data.get("phone") || "").trim();
    var lines = [
      "Name: " + String(data.get("name") || "").trim(),
      "Email: " + String(data.get("email") || "").trim(),
      "Phone: " + (phone || "(none)"),
      "",
      String(data.get("message") || "").trim(),
    ];
    window.location.href = "mailto:richardcaseyhpc@protonmail.com?subject="
      + encodeURIComponent("CloudEase support")
      + "&body="
      + encodeURIComponent(lines.join("\n"));
  });
})();
