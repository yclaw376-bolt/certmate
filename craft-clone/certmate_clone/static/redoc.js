const side = document.querySelector(".menu-side");
const groups = [...side.querySelectorAll(":scope > ul > li")];
function open(group) {
  for (const g of groups) g.querySelector("ul").hidden = g !== group;
}
for (const g of groups) g.querySelector("a").addEventListener("click", () => open(g));
const toggle = document.querySelector(".toggle");
const show = (on) => { side.classList.toggle("open", on); toggle.setAttribute("aria-expanded", on); };
toggle.addEventListener("click", () => show(!side.classList.contains("open")));
for (const link of side.querySelectorAll("li li a")) link.addEventListener("click", () => show(false));
document.getElementById("find").addEventListener("input", (event) => {
  const text = event.target.value.trim().toLowerCase();
  for (const g of groups) {
    const items = [...g.querySelectorAll("li")];
    for (const item of items) item.hidden = !!text && !item.textContent.toLowerCase().includes(text);
    g.hidden = !!text && items.every((item) => item.hidden);
    g.querySelector("ul").hidden = !text;
  }
});
for (const button of document.querySelectorAll(".copy")) button.addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(button.nextElementSibling.textContent);
    button.textContent = "Copied";
  } catch {
    getSelection().selectAllChildren(button.nextElementSibling);
    button.textContent = "Press Ctrl+C";
  }
  setTimeout(() => { button.textContent = "Copy"; }, 2000);
});
