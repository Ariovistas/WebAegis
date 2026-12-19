// Shopfront browser code (fixture, after fixes).
async function showReviews(productId) {
  const res = await fetch(`/api/products/${productId}/reviews`);
  const reviews = await res.json();
  const list = document.getElementById("reviews");
  list.replaceChildren(
    ...reviews.map((r) => {
      const li = document.createElement("li");
      li.textContent = r.text;
      return li;
    })
  );
}

const DISCOUNTS = { tenPercent: (total) => total * 0.9, fiveOff: (total) => Math.max(0, total - 5) };

function applyDiscountRule(ruleName, total) {
  const rule = DISCOUNTS[ruleName];
  if (!rule) throw new Error("unknown discount rule");
  return rule(total);
}
