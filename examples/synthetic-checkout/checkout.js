// Synthetic first-party checkout script for shop.example.test (100% fake fixture)
function recalculateOrder(form) {
  const subtotal = parseFloat(form.querySelector('input[name="order_total"]').value || "49.95");
  return fetch("/ajax.php?method=calculate", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: "order_total=" + encodeURIComponent(subtotal.toFixed(2)),
  });
}
