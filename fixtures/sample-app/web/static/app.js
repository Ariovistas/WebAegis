// Shopfront browser code (fixture).
async function showReviews(productId) {
  const res = await fetch(`/api/products/${productId}/reviews`);
  const reviews = await res.json();
  const list = document.getElementById("reviews");
  // Reviews are written by customers.
  list.innerHTML = reviews.map((r) => `<li>${r.text}</li>`).join("");
}

function applyDiscountRule(rule) {
  // Rules come from the admin panel, e.g. "total * 0.9"
  return eval(rule);
}

/* eval("this is only a comment and must not be reported") */
