"use strict";
const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];
const PREVIEW = "preview" in document.body.dataset;
const PREVIEW_TEXT = "This is a still preview of the pages. Start the app to use it: the README says how.";
const DAY = 86400;

// ---- messages and requests ----

function toast(message, bad = false) {
  const box = document.createElement("div");
  box.className = bad ? "toast bad" : "toast";
  box.textContent = message;
  $("#toasts").append(box);
  setTimeout(() => box.remove(), bad ? 9000 : 5000);
}

async function request(method, url, body) {
  if (PREVIEW) throw new Error(PREVIEW_TEXT);
  const options = { method, headers: { "X-CSRF-Token": $("meta[name=csrf-token]").content } };
  if (body !== undefined) {
    options.headers["Content-Type"] = "application/json";
    options.body = JSON.stringify(body);
  }
  let answer;
  try {
    answer = await fetch(url, options);
  } catch {
    throw new Error("The server doesn't answer. Is it still running?");
  }
  if (answer.status === 401) location.href = "/login";
  if (!answer.ok) {
    const problem = await answer.json().catch(() => ({}));
    throw new Error(problem.error || "That didn't work.");
  }
  return answer;
}

// Runs a task with its button switched off, and shows what went wrong if anything did.
async function run(button, task) {
  button?.classList.add("busy");
  if (button) button.disabled = true;
  try {
    return await task();
  } catch (error) {
    toast(error.message, true);
  } finally {
    button?.classList.remove("busy");
    if (button) button.disabled = false;
  }
}

/** Says what's going on when making a key takes longer than a moment. */
async function processing(task) {
  const box = $("#working"), timer = setTimeout(() => box.showModal(), 400);
  try {
    return await task;
  } finally {
    clearTimeout(timer);
    box.close();
  }
}

function reloadWith(message) {
  try { sessionStorage.setItem("toast", message); } catch { /* the message is only a courtesy */ }
  location.reload();
}

async function saveFile(answer) {
  const name = /filename="([^"]+)"/.exec(answer.headers.get("Content-Disposition") || "")?.[1] || "download";
  const link = document.createElement("a");
  link.href = URL.createObjectURL(await answer.blob());
  link.download = name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 10000);
}

async function copy(text) {
  try {
    await navigator.clipboard.writeText(text);
    toast("Copied.");
  } catch {
    toast("The browser didn't allow copying. Select the text and copy it yourself.", true);
  }
}

// Resolves to the form values when confirmed, and to null when closed.
function confirmFirst(title, text, yes, extra) {
  const box = $("#confirm");
  $("#confirm-title").textContent = title;
  $("#confirm-text").textContent = text;
  $("#confirm-extra").replaceChildren(...(extra ? [extra] : []));
  const button = $("#confirm-yes");
  button.textContent = yes;
  box.returnValue = "";
  box.showModal();
  return new Promise((resolve) => {
    button.onclick = () => box.close("yes");
    box.addEventListener("close", () => resolve(box.returnValue === "yes"), { once: true });
  });
}

function dateText(seconds) {
  return new Date(seconds * 1000).toLocaleString("en-US", { year: "numeric", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", hour12: false });
}

// ---- things every page has ----

document.addEventListener("click", (event) => {
  const opener = event.target.closest("[data-open]");
  if (opener) $(`#${opener.dataset.open}`).showModal();
  if (event.target.closest("[data-close]")) event.target.closest("dialog").close();
  if (event.target.closest("[data-reload]")) location.reload();
  const copier = event.target.closest("[data-copy]");
  if (copier) copy($(`#${copier.dataset.copy}`).value);
  const live = event.target.closest("a[data-live]");
  if (live && PREVIEW) {
    event.preventDefault();
    toast(PREVIEW_TEXT);
  }
});
document.addEventListener("submit", (event) => {
  if (PREVIEW && (event.target.matches("[data-live]") || event.target.closest("[data-live]"))) {
    event.preventDefault();
    if ($("#toasts")) toast(PREVIEW_TEXT);
  }
});
$$("dialog").forEach((box) => box.addEventListener("click", (event) => { if (event.target === box) box.close(); }));

let waitingForG = 0;
document.addEventListener("keydown", (event) => {
  if (event.ctrlKey || event.metaKey || event.altKey || event.target.closest("input, textarea, select, dialog[open]") || $("#wizard")) return;
  if (!$("#shortcuts")) return;
  const pages = { d: "/", i: "/inventory", a: "/activity", n: "/notifications", s: "/settings" };
  if (Date.now() - waitingForG < 1500 && pages[event.key]) location.href = pages[event.key];
  waitingForG = event.key === "g" ? Date.now() : 0;
  if (event.key === "/") { event.preventDefault(); $("#search-box").showModal(); }
  if (event.key === "?") $("#shortcuts").showModal();
});

try {
  const kept = sessionStorage.getItem("toast");
  if (kept && $("#toasts")) { sessionStorage.removeItem("toast"); toast(kept); }
} catch { /* no storage, no message */ }

// Sort a table by one of its rows' data attributes.
function sortable(table, after) {
  $$("[data-sort]", table).forEach((button) => button.addEventListener("click", () => {
    const key = button.dataset.sort, head = button.closest("th"), body = $("tbody", table);
    const down = head.getAttribute("aria-sort") === "ascending";
    $$("th", table).forEach((th) => th.removeAttribute("aria-sort"));
    head.setAttribute("aria-sort", down ? "descending" : "ascending");
    const rows = $$("tr", body).sort((a, b) => a.dataset[key].localeCompare(b.dataset[key], "en", { numeric: true }));
    body.append(...(down ? rows.reverse() : rows));
    after?.();
  }));
}

// ---- dashboard ----

if ($("#certs")) {
  const data = JSON.parse($("#cert-data").textContent);
  const byId = Object.fromEntries(data.items.map((item) => [item.id, item]));
  const table = $("#certs table"), search = $("#q"), per = $("#per");
  const operator = document.body.dataset.role !== "viewer";
  let usage = "server", state = "", page = 0, current = null;

  function show() {
    const text = search.value.trim().toLowerCase();
    const rows = $$("tbody tr", table);
    const mine = rows.filter((row) => row.dataset.usage === usage);
    const hits = mine.filter((row) => (!state || row.dataset.state === state) && row.dataset.find.includes(text));
    const size = Number(per.value);
    page = Math.max(0, Math.min(page, Math.ceil(hits.length / size) - 1));
    const visible = new Set(hits.slice(page * size, (page + 1) * size));
    rows.forEach((row) => { row.hidden = !visible.has(row); });
    $$("[data-state]", $(".chips")).forEach((chip) => {
      const count = mine.filter((row) => !chip.dataset.state || row.dataset.state === chip.dataset.state).length;
      $("b", chip).textContent = count;
      chip.classList.toggle("on", chip.dataset.state === state);
      chip.setAttribute("aria-pressed", chip.dataset.state === state);
      if (chip.dataset.state === "revoked") chip.hidden = !count;
    });
    $("#range").textContent = hits.length ? `${page * size + 1}–${Math.min(hits.length, (page + 1) * size)} of ${hits.length}` : "0 of 0";
    $("#prev").disabled = page === 0;
    $("#next").disabled = (page + 1) * size >= hits.length;
    $("#empty").hidden = hits.length > 0;
  }
  search.addEventListener("input", () => { page = 0; show(); });
  per.addEventListener("change", show);
  $("#prev").addEventListener("click", () => { page -= 1; show(); });
  $("#next").addEventListener("click", () => { page += 1; show(); });
  $(".chips").addEventListener("click", (event) => {
    const chip = event.target.closest("[data-state]");
    if (chip) { state = chip.dataset.state; page = 0; show(); }
  });
  sortable(table, show);

  $$("[data-tab]").forEach((button) => button.addEventListener("click", () => {
    const tab = button.dataset.tab;
    $$("[data-tab]").forEach((other) => {
      other.classList.toggle("on", other.dataset.tab === tab);
      other.setAttribute("aria-pressed", other.dataset.tab === tab);
    });
    $("#certs").hidden = tab === "ca";
    $("#ca-card").hidden = tab !== "ca";
    if (tab !== "ca") {
      usage = tab; state = ""; page = 0;
      $("#list-title").hidden = tab === "client";
      $("#client-title").hidden = tab !== "client";
      show();
    }
  }));

  // menus
  const menus = [$("#row-menu"), $("#download-menu")];
  let opener = null;
  function closeMenus(refocus) {
    menus.forEach((menu) => { menu.hidden = true; });
    opener?.setAttribute("aria-expanded", "false");
    if (refocus) opener?.focus();
    opener = null;
  }
  function openMenu(menu, button, id) {
    const again = opener === button;
    closeMenus();
    if (again) return;
    current = byId[id];
    opener = button;
    button.setAttribute("aria-expanded", "true");
    const auto = $("[data-do=auto] span", menu);
    if (auto) auto.textContent = current.auto_renew ? "Disable auto-renew" : "Enable auto-renew";
    $$("[data-do=renew], [data-do=revoke], [data-do=auto]", menu).forEach((entry) => { entry.disabled = !!current.revoked_at; });
    (button.closest("dialog") || document.body).append(menu);
    menu.hidden = false;
    const at = button.getBoundingClientRect(), size = menu.getBoundingClientRect();
    const below = at.bottom + 4 + size.height < innerHeight;
    menu.style.setProperty("top", `${Math.max(8, below ? at.bottom + 4 : at.top - 4 - size.height)}px`);
    menu.style.setProperty("left", `${Math.max(8, Math.min(innerWidth - size.width - 8, at.right - size.width))}px`);
    $("button:not(:disabled)", menu)?.focus({ preventScroll: true });
  }
  document.addEventListener("click", (event) => {
    if (opener && !event.target.closest(".menu") && !opener.contains(event.target)) closeMenus();
  });
  addEventListener("scroll", () => opener && closeMenus(), { passive: true });
  addEventListener("resize", () => opener && closeMenus());
  menus.forEach((menu) => menu.addEventListener("keydown", (event) => {
    const entries = $$("button:not(:disabled)", menu), at = entries.indexOf(document.activeElement);
    if (event.key === "ArrowDown") entries[(at + 1) % entries.length].focus();
    else if (event.key === "ArrowUp") entries[(at - 1 + entries.length) % entries.length].focus();
    else if (event.key === "Escape") { event.stopPropagation(); closeMenus(true); }
    else if (event.key === "Tab") closeMenus();
    else return;
    if (event.key !== "Tab") event.preventDefault();
  }));

  const url = (item, rest = "") => `/api/certificates/${item.id}${rest}`;
  const actions = {
    async renew(item, button) {
      const due = item.status !== "valid";
      const ok = due || await confirmFirst("Renew now?", `${item.common_name} isn't due yet. Renewing makes a new private key and certificate, and you'll need to install the new files on your server.`, "Renew");
      if (ok) await run(button, async () => { await processing(request("POST", url(item, "/renew"))); reloadWith(`${item.common_name} was renewed. Install the new files on your server.`); });
    },
    async auto(item, button) {
      await run(button, async () => {
        await request("PATCH", url(item), { auto_renew: !item.auto_renew });
        reloadWith(`Auto-renew is now ${item.auto_renew ? "off" : "on"} for ${item.common_name}.`);
      });
    },
    async revoke(item, button) {
      const label = document.createElement("label"), pick = document.createElement("select");
      label.className = "lab"; label.textContent = "Reason"; label.append(pick);
      for (const [value, name] of [["unspecified", "Unspecified"], ["key_compromise", "The key may have leaked"], ["superseded", "Replaced by another certificate"], ["cessation_of_operation", "No longer in use"], ["affiliation_changed", "The owner changed"]]) pick.add(new Option(name, value));
      pick.className = "big";
      if (await confirmFirst(`Revoke ${item.common_name}?`, "It goes on the revocation list for good, and it can't be renewed any more.", "Revoke", label))
        await run(button, async () => { await request("POST", url(item, "/revoke"), { reason: pick.value }); reloadWith(`${item.common_name} was revoked.`); });
    },
    async delete(item, button) {
      const warning = item.status === "valid" || item.status === "expiring_soon" ? " Copies on your servers keep working until they expire. Revoke it first if that's a problem." : "";
      if (await confirmFirst(`Delete ${item.common_name}?`, `The certificate and its private key are removed from this app for good.${warning}`, "Delete"))
        await run(button, async () => { await request("DELETE", url(item)); reloadWith(`${item.common_name} was deleted.`); });
    },
    curl(item) {
      $("#command-text").value = operator
        ? `curl -X POST -H "Authorization: Bearer YOUR_API_KEY" ${location.origin}${url(item, "/renew")}`
        : `curl -H "Authorization: Bearer YOUR_API_KEY" ${location.origin}${url(item)}`;
      $("#command").showModal();
    },
    downloads(item, button) { openMenu($("#download-menu"), button, item.id); },
  };
  $("#command-copy").addEventListener("click", () => copy($("#command-text").value));

  function details(id) {
    const item = current = byId[id];
    const facts = [
      ["Status", { valid: "Valid", expiring_soon: `Expiring soon (renewal ${item.renewal})`, expired: "Expired", revoked: "Revoked" }[item.status]],
      ["Names", item.sans.join(", ") || "none"], ["For", item.usage === "client" ? "Client" : "Server"], ["Key", item.key_label],
      ["Valid from", dateText(item.not_before)], ["Expires", dateText(item.not_after)],
      ["Auto-renew", item.auto_renew ? `On, due ${dateText(item.renews_at)}` : "Off"], ["Serial number", item.serial], ["SHA-256 fingerprint", item.fingerprint],
    ];
    if (item.note) facts.push(["Note", item.note]);
    if (item.revoked_at) facts.push(["Revoked", dateText(item.revoked_at)]);
    if (item.renew_error) facts.push(["Last renewal failed", item.renew_error]);
    if (item.deploy_checked_at) facts.push(["Checked", `${{ match: "In use on port 443", mismatch: "Port 443 shows a different certificate", unreachable: "Port 443 can't be reached", na: "Can't be checked" }[item.deploy_tls]}, ${dateText(item.deploy_checked_at)}`]);
    $("#details-name").textContent = item.common_name;
    $("#details-facts").replaceChildren(...facts.flatMap(([name, value]) => {
      const dt = document.createElement("dt"), dd = document.createElement("dd");
      dt.textContent = name; dd.textContent = value;
      if (/number|fingerprint/.test(name)) dd.className = "mono";
      return [dt, dd];
    }));
    const auto = $("#details-actions [data-do=auto] span");
    if (auto) auto.textContent = item.auto_renew ? "Disable auto-renew" : "Enable auto-renew";
    $$("#details-actions [data-do=renew], #details-actions [data-do=revoke], #details-actions [data-do=auto]").forEach((b) => { b.disabled = !!item.revoked_at; });
    if (!$("#details").open) $("#details").showModal();
  }

  document.addEventListener("click", (event) => {
    const button = event.target.closest("button");
    if (!button) return;
    const set = button.dataset;
    if (set.show) details(set.show);
    else if (set.renew) actions.renew(byId[set.renew], button);
    else if (set.downloads) openMenu($("#download-menu"), button, set.downloads);
    else if (set.menu) openMenu($("#row-menu"), button, set.menu);
    else if (set.do) {
      const item = current;
      if (button.closest(".menu")) closeMenus(true);
      actions[set.do](item, button);
    } else if (set.part) {
      const item = current;
      closeMenus(true);
      run(null, async () => {
        await saveFile(await request(set.part === "key" ? "POST" : "GET", url(item, `/download/${set.part}`)));
        if (set.part === "key") toast("Private key downloaded. Keep it secret. The download is in the activity log.");
      });
    }
  });

  $("#check-all")?.addEventListener("click", (event) => run(event.currentTarget, async () => {
    toast("Connecting to port 443 of each name…");
    await request("POST", "/api/certificates/check", {});
    reloadWith("All names were checked.");
  }));

  const form = $("#create-form");
  if (form) {
    let kind = "server";
    $$("[data-usage]", form).forEach((button) => button.addEventListener("click", () => {
      kind = button.dataset.usage;
      $$("[data-usage]", form).forEach((other) => {
        other.classList.toggle("on", other === button);
        other.setAttribute("aria-pressed", other === button);
      });
      const client = kind === "client";
      $("#cn-label").textContent = client ? "Name" : "Domain or IP Address";
      $("#cn").placeholder = client ? "sam@example.com" : "example.com, *.example.com or 10.0.0.5";
      $("#cn-hint").textContent = client ? "The person or device this certificate identifies" : "A wildcard (*.example.com), a single name or an IP address";
    }));
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      const error = $(".form-error", form), field = form.elements;
      error.hidden = true;
      const button = $("[type=submit]", form);
      button.disabled = true;
      try {
        await processing(request("POST", "/api/certificates", {
          usage: kind, common_name: field.common_name.value, sans: field.sans.value, key_type: field.key_type.value,
          days: Number(field.days.value), note: field.note.value, auto_renew: field.auto_renew.checked,
        }));
        reloadWith(`${field.common_name.value.trim()} was created. Use its download button to get the files.`);
      } catch (problem) {
        error.textContent = problem.message;
        error.hidden = false;
        button.disabled = false;
      }
    });
  }

  const wizard = $("#wizard");
  if (wizard) {
    const steps = $$(".step", wizard), marks = $$(".steps li", wizard), fields = $("#wizard-form").elements;
    let at = 0;
    const close = () => { wizard.hidden = true; };
    const go = (to) => {
      at = to;
      steps.forEach((step, i) => { step.hidden = i !== at; });
      marks.forEach((mark, i) => mark.classList.toggle("on", i <= at));
      $("[data-wizard=back]").hidden = at === 0;
      $("[type=submit] span", wizard).textContent = at === 2 ? "Finish" : "Next";
      $("input, select", steps[at]).focus();
    };
    $("[data-wizard=close]").addEventListener("click", close);
    $("[data-wizard=back]").addEventListener("click", () => go(at - 1));
    $("[data-wizard=skip]").addEventListener("click", (event) => run(event.currentTarget, async () => {
      if (!PREVIEW) await request("PATCH", "/api/settings", { onboarding_done: true });
      close();
    }));
    addEventListener("keydown", (event) => { if (event.key === "Escape") close(); });
    wizard.addEventListener("keydown", (event) => {
      if (event.key !== "Tab") return;
      const all = $$("button, input, select", wizard).filter((node) => node.offsetParent);
      const edge = event.shiftKey ? all[0] : all[all.length - 1];
      if (document.activeElement === edge) { event.preventDefault(); (event.shiftKey ? all[all.length - 1] : all[0]).focus(); }
    });
    $("#wizard-form").addEventListener("submit", (event) => {
      event.preventDefault();
      if (at < 2) { go(at + 1); return; }
      run($("[type=submit]", wizard), async () => {
        await request("PATCH", "/api/settings", {
          contact_email: fields.contact_email.value, default_days: fields.default_days.value,
          renewal_threshold_days: fields.renewal_threshold_days.value, default_key_type: fields.default_key_type.value, onboarding_done: true,
        });
        reloadWith("Saved. Press New to create your first certificate.");
      });
    });
  }
  show();
}

// ---- inventory ----

if ($("#inv-q")) {
  const table = $(".inv table"), fields = ["#inv-q", "#inv-kind", "#inv-source", "#inv-state", "#inv-old"].map((id) => $(id));
  const [q, kind, source, state, old] = fields;
  function show() {
    const text = q.value.trim().toLowerCase();
    let shown = 0, total = 0;
    $$("tbody tr", table).forEach(({ dataset: d }, i, rows) => {
      const counts = old.checked || d.old === "0";
      const hit = counts && d.find.includes(text) && (!kind.value || d.source === kind.value) && (!source.value || d.source === source.value) && (!state.value || d.state === state.value);
      $$("tbody tr", table)[i].hidden = !hit;
      total += counts; shown += hit;
    });
    $("#inv-count").textContent = `${shown} of ${total}`;
    $("#inv-empty").hidden = shown > 0;
  }
  fields.forEach((field) => field.addEventListener("input", show));
  sortable(table);
  $$("[data-filter]").forEach((tile) => tile.addEventListener("click", () => {
    const [name, value] = tile.dataset.filter.split(":");
    source.value = name === "source" ? value : "";
    state.value = name === "state" ? value : "";
    kind.value = q.value = "";
    show();
    $(".inv").scrollIntoView({ behavior: "smooth", block: "nearest" });
  }));
  if (location.hash === "#discovery") $("#discovery").open = true;
  $("#scan")?.addEventListener("click", (event) => run(event.currentTarget, async () => {
    const { endpoints } = await (await request("POST", "/api/inventory/scan")).json();
    if (endpoints.length) reloadWith(`${endpoints.length} server${endpoints.length > 1 ? "s" : ""} probed again.`);
    else { $("#discovery").open = true; $("#probe-host").focus(); toast("Add a server first: enter its host and port."); }
  }));
  $("#probe-form")?.addEventListener("submit", (event) => {
    event.preventDefault();
    const field = event.target.elements;
    run($("[type=submit]", event.target), async () => {
      const found = await (await request("POST", "/api/inventory/probe", { host: field.host.value, port: field.port.value })).json();
      if (found.error) toast(`${found.host}:${found.port}: ${found.error} It stays in the list, so you can try again.`, true);
      else reloadWith(`Found the certificate of ${found.host}:${found.port}.`);
    });
  });
  $$("[data-forget]").forEach((button) => button.addEventListener("click", () => run(button, async () => {
    await request("DELETE", `/api/inventory/endpoints/${button.dataset.forget}`);
    reloadWith("The server was removed from the list.");
  })));
}

// ---- activity ----

if ($("#act-q")) {
  const q = $("#act-q"), time = $("#act-time"), kind = $("#act-kind");
  function show() {
    const text = q.value.trim().toLowerCase();
    let since = 0, shown = 0;
    if (time.value === "today") since = new Date().setHours(0, 0, 0, 0) / 1000;
    else if (time.value !== "0") since = Date.now() / 1000 - Number(time.value) * DAY;
    $$(".feed > li").forEach((row) => {
      const hit = row.dataset.find.includes(text) && Number(row.dataset.ts) >= since && (!kind.value || row.dataset.action === kind.value);
      row.hidden = !hit;
      shown += hit;
    });
    $("#act-empty").hidden = shown > 0;
  }
  [q, time, kind].forEach((field) => field.addEventListener("input", show));
  show();
  const open = (entry) => {
    $("#entry-name").textContent = `${$("b", entry).textContent} · ${$("p", entry).textContent}`;
    $("#entry-facts").replaceChildren(...entry.nextElementSibling.cloneNode(true).children);
    $("#entry").showModal();
  };
  $$(".feed .entry").forEach((entry) => {
    entry.addEventListener("click", () => open(entry));
    entry.addEventListener("keydown", (event) => { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); open(entry); } });
  });
  $("#verify").addEventListener("click", (event) => run(event.currentTarget, async () => {
    const result = await (await request("GET", "/api/activity/verify")).json();
    const banner = $("#verify-result");
    banner.textContent = result.message;
    banner.className = `banner ${result.ok ? "good" : "broken"}`;
    banner.hidden = false;
  }));
}

// ---- notifications ----

$$("[data-note]").forEach((row) => {
  const snooze = (days) => run(null, async () => {
    await request("POST", `/api/notifications/${encodeURIComponent(row.dataset.note)}/snooze`, { days });
    reloadWith(days ? `Snoozed for ${days} day${days > 1 ? "s" : ""}.` : "The notice is back.");
  });
  $("[data-snooze-pick]", row)?.addEventListener("change", async (event) => {
    if (event.target.value) await snooze(Number(event.target.value));
    event.target.value = "";
  });
  $("[data-snooze]", row)?.addEventListener("click", () => snooze(0));
});

// ---- settings ----

if ($("#settings-form")) {
  const form = $("#settings-form"), field = form.elements;
  function openPanel(id) {
    if (!$(`#p-${id}`)) id = "general";
    $$(".panel").forEach((panel) => { panel.hidden = panel.id !== `p-${id}`; });
    form.hidden = id !== "general";
    $$("[data-panel]").forEach((tab) => tab.setAttribute("aria-selected", tab.dataset.panel === id));
    $("#section").value = id;
  }
  const go = (id) => { history.replaceState(null, "", id === "general" ? location.pathname : `#${id}`); openPanel(id); };
  $$("[data-panel]").forEach((tab) => tab.addEventListener("click", () => go(tab.dataset.panel)));
  $("#section").addEventListener("change", (event) => go(event.target.value));
  $$("[data-go]").forEach((link) => link.addEventListener("click", (event) => { event.preventDefault(); go(link.dataset.go); }));
  addEventListener("hashchange", () => openPanel(location.hash.slice(1)));
  openPanel(location.hash.slice(1) || "general");

  const markTheme = () => $$("[data-theme-pick]").forEach((b) => {
    b.classList.toggle("on", b.dataset.themePick === themeChoice());
    b.setAttribute("aria-pressed", b.dataset.themePick === themeChoice());
  });
  $$("[data-theme-pick]").forEach((button) => button.addEventListener("click", () => { setTheme(button.dataset.themePick); markTheme(); }));
  markTheme();

  const kind = $("#s-kind"), rsa = $("#s-rsa"), curve = $("#s-ec");
  kind.addEventListener("change", () => { rsa.disabled = kind.value !== "rsa"; curve.disabled = kind.value !== "ecdsa"; });
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    run($("[type=submit]", form), async () => {
      await request("PATCH", "/api/settings", {
        auto_renew_enabled: field.auto_renew_enabled.checked, default_auto_renew: field.default_auto_renew.checked,
        renewal_threshold_days: field.renewal_threshold_days.value, default_days: field.default_days.value,
        contact_email: field.contact_email.value, onboarding_done: !field.show_wizard.checked,
        default_key_type: kind.value === "rsa" ? rsa.value : curve.value,
      });
      reloadWith("Settings saved.");
    });
  });

  const onSubmit = (id, task) => $(id)?.addEventListener("submit", (event) => {
    event.preventDefault();
    run($("[type=submit]", event.target), () => task(event.target.elements, event.target));
  });
  const row = (node, name) => node.closest(`[data-${name}]`);

  onSubmit("#user-form", async (f) => {
    await request("POST", "/api/users", { username: f.username.value, password: f.password.value, role: f.role.value });
    reloadWith(`${f.username.value} can sign in now.`);
  });
  $$("[data-user]").forEach((line) => {
    const id = line.dataset.user, name = $("b", line).textContent, pick = $("select", line), before = pick.value;
    pick.addEventListener("change", async () => {
      const done = await run(pick, async () => { await request("PATCH", `/api/users/${id}`, { role: pick.value }); return true; });
      if (done) reloadWith(`${name} is now ${pick.value}.`); else pick.value = before;
    });
    $("[data-user-do=delete]", line).addEventListener("click", async (event) => {
      const button = event.currentTarget;
      if (await confirmFirst(`Remove ${name}?`, "They are signed out right away, and their API keys stop working.", "Remove"))
        run(button, async () => { await request("DELETE", `/api/users/${id}`); reloadWith(`${name} was removed.`); });
    });
    $("[data-user-do=password]", line).addEventListener("click", () => {
      $("#reset-name").textContent = name;
      $("#reset-form").dataset.id = id;
      $("#r-pass").value = "";
      $("#reset").showModal();
    });
  });
  onSubmit("#reset-form", async (_f, self) => {
    await request("PATCH", `/api/users/${self.dataset.id}`, { password: $("#r-pass").value });
    $("#reset").close();
    toast("The new password is set.");
  });
  onSubmit("#key-form", async (f, self) => {
    const days = f.days.value ? Number(f.days.value) : null;
    const made = await (await request("POST", "/api/keys", { name: f.name.value, role: f.role.value, days })).json();
    $("#key-token").value = made.token;
    $("#key-made").hidden = false;
    $("#key-token").select();
    self.reset();
    // Reloading the page would lose the key, so only the list is fetched again.
    const page = new DOMParser().parseFromString(await (await request("GET", "/settings")).text(), "text/html");
    $("#key-list").replaceChildren(...$("#key-list", page).childNodes);
  });
  $("#key-list")?.addEventListener("click", async (event) => {
    const button = event.target.closest("[data-key-delete]");
    if (!button) return;
    const line = row(button, "key"), name = $("b", line).textContent;
    if (await confirmFirst(`Delete ${name}?`, "Scripts that use this key stop working right away.", "Delete"))
      run(button, async () => { await request("DELETE", `/api/keys/${line.dataset.key}`); reloadWith(`${name} was deleted.`); });
  });
  onSubmit("#password-form", async (f, self) => {
    await request("POST", "/api/account/password", { current: f.current.value, new: f.new.value });
    self.reset();
    toast("Your password was changed.");
  });
  onSubmit("#webhook-form", async (f) => {
    if (!f.webhook_url.value.trim()) throw new Error("Enter the webhook's address.");
    await request("PATCH", "/api/settings", { webhook_url: f.webhook_url.value });
    reloadWith("The webhook was saved.");
  });
  $("#webhook-test")?.addEventListener("click", (event) => run(event.currentTarget, async () => {
    await request("POST", "/api/settings/webhook/test");
    toast("The webhook accepted the test message.");
  }));
  $("#webhook-remove")?.addEventListener("click", (event) => run(event.currentTarget, async () => {
    await request("PATCH", "/api/settings", { webhook_url: "" });
    reloadWith("The webhook was removed.");
  }));
  onSubmit("#backup-form", async (f, self) => {
    if (f.passphrase.value !== f.again.value) throw new Error("The two passphrases are different.");
    await saveFile(await request("POST", "/api/backup", { passphrase: f.passphrase.value }));
    self.reset();
    toast("Backup downloaded. Keep the passphrase somewhere safe.");
  });
}
