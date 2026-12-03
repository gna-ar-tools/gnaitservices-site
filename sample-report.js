(function () {
  var button = document.getElementById("print-report");
  if (!button) return;
  button.addEventListener("click", function () {
    window.print();
  });
})();
