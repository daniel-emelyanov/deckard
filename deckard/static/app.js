// Scan form: drag-and-drop, selected file name, quick client checks and a loading state.
// The server repeats every check; this only gives faster feedback. Text is set with textContent only.
(function () {
  "use strict";
  var form = document.querySelector("[data-scan-form]");
  if (!form) return;

  var input = form.querySelector('input[type="file"]');
  var zone = form.querySelector("[data-dropzone]");
  var nameEl = form.querySelector("[data-filename]");
  var errorEl = form.querySelector("[data-error]");
  var button = form.querySelector("[data-submit]");
  var maxBytes = Number(form.dataset.maxBytes);
  var allowed = form.dataset.allowed.split(",");
  var buttonText = button.textContent;

  form.noValidate = true; // we show our own message instead of the browser bubble

  function problem(file) {
    if (!file) return "Choose an .eml or .txt file first.";
    var name = file.name.toLowerCase();
    if (!allowed.some(function (ext) { return name.endsWith(ext); })) {
      return "Only " + allowed.join(", ") + " files are accepted.";
    }
    if (file.size > maxBytes) return "The file is larger than " + Math.floor(maxBytes / 1024) + " KB.";
    return "";
  }

  function showError(message) {
    errorEl.textContent = message;
    errorEl.hidden = !message;
    zone.classList.toggle("has-error", Boolean(message));
  }

  function update() {
    var file = input.files[0];
    zone.classList.toggle("has-file", Boolean(file));
    nameEl.textContent = file ? file.name + " · " + (file.size / 1024).toFixed(1) + " KB" : "No file selected";
    showError(file ? problem(file) : "");
  }

  input.addEventListener("change", update);

  ["dragenter", "dragover"].forEach(function (type) {
    zone.addEventListener(type, function (event) {
      event.preventDefault();
      zone.classList.add("is-dragging");
    });
  });
  ["dragleave", "drop"].forEach(function (type) {
    zone.addEventListener(type, function () { zone.classList.remove("is-dragging"); });
  });
  zone.addEventListener("drop", function (event) {
    event.preventDefault();
    var files = event.dataTransfer.files;
    if (!files.length) return;
    var transfer = new DataTransfer(); // keep only the first file; the form takes one
    transfer.items.add(files[0]);
    input.files = transfer.files;
    update();
  });

  // A file dropped outside the drop zone must not be opened (rendered) by the browser.
  window.addEventListener("dragover", function (event) { event.preventDefault(); });
  window.addEventListener("drop", function (event) { event.preventDefault(); });

  form.addEventListener("submit", function (event) {
    var message = problem(input.files[0]);
    if (message) {
      event.preventDefault();
      showError(message);
      input.focus();
      return;
    }
    button.disabled = true;
    button.textContent = "Scanning…";
    form.setAttribute("aria-busy", "true");
  });

  // Coming back with the browser Back button can restore the page in its "Scanning…" state.
  window.addEventListener("pageshow", function () {
    button.disabled = false;
    button.textContent = buttonText;
    form.removeAttribute("aria-busy");
    update();
  });
})();
