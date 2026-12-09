"use strict";
// ostiary UI (vanilla JS, no build). All text from the daemon (commands,
// notes, host names, audit fields) is agent-controlled: it enters the page
// only through textContent / text nodes, never as HTML.

const $ = (id) => document.getElementById(id);
const el = (tag, cls, text) => {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined && text !== null) e.textContent = String(text);
  return e;
};
const PAGE = 50;
const VIEWS = { setup: "Bắt đầu", approvals: "Duyệt", hosts: "Host", keychain: "Kho khóa", knownhosts: "Known hosts", log: "Nhật ký" };
let status = null;
let auditOffset = 0;
let view = "approvals";
let hostData = { Hosts: {}, Trusted: {}, Checks: {} };

// ---- icons (createElementNS, stroke style) ----
const ICONS = {
  terminal: ["M4 17l6-6-6-6", "M12 19h8"],
  shield: ["M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"],
  shieldcheck: ["M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z", "M9 12l2 2 4-4"],
  server: ["M4 3h16a2 2 0 0 1 2 2v3a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2z", "M4 14h16a2 2 0 0 1 2 2v3a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2v-3a2 2 0 0 1 2-2z", "M6 6.5h.01", "M6 17.5h.01"],
  key: ["M15 7a5 5 0 1 1-4.6 6.9L3 21.3V24h3v-2h2v-2h2l1.4-1.4A5 5 0 0 1 15 7z", "M16.5 8.5h.01"],
  lock: ["M5 11h14a2 2 0 0 1 2 2v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-7a2 2 0 0 1 2-2z", "M7 11V7a5 5 0 0 1 10 0v4"],
  unlock: ["M5 11h14a2 2 0 0 1 2 2v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-7a2 2 0 0 1 2-2z", "M7 11V7a5 5 0 0 1 9.9-1"],
  folder: ["M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"],
  list: ["M8 6h13", "M8 12h13", "M8 18h13", "M3 6h.01", "M3 12h.01", "M3 18h.01"],
  fingerprint: ["M12 11v3a8 8 0 0 1-1 4", "M8 14a8 8 0 0 0 1 5", "M16 13a12 12 0 0 1-2 7", "M5 10a7 7 0 0 1 13-3.5", "M19 11v1a13 13 0 0 1-1 4", "M9 9.5a3 3 0 0 1 6 1"],
  sun: ["M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8z", "M12 2v2", "M12 20v2", "M4.9 4.9l1.4 1.4", "M17.7 17.7l1.4 1.4", "M2 12h2", "M20 12h2", "M6.3 17.7l-1.4 1.4", "M19.1 4.9l-1.4 1.4"],
  moon: ["M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"],
  check: ["M20 6L9 17l-5-5"],
  x: ["M18 6L6 18", "M6 6l12 12"],
  copy: ["M9 9h11a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H9a2 2 0 0 1-2-2v-9a2 2 0 0 1 2-2z", "M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"],
  plus: ["M12 5v14", "M5 12h14"],
  refresh: ["M21 12a9 9 0 1 1-3-6.7L21 8", "M21 3v5h-5"],
  trash: ["M3 6h18", "M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2", "M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"],
  more: ["M5 12h.01", "M12 12h.01", "M19 12h.01"],
  pencil: ["M12 20h9", "M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4z"],
  search: ["M11 3a8 8 0 1 0 0 16 8 8 0 0 0 0-16z", "M21 21l-4.3-4.3"],
  alert: ["M10.3 3.9L1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z", "M12 9v4", "M12 17h.01"],
  info: ["M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20z", "M12 16v-4", "M12 8h.01"],
  ban: ["M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20z", "M4.9 4.9l14.2 14.2"],
  chevl: ["M15 18l-6-6 6-6"],
  chevr: ["M9 18l6-6-6-6"],
  tunnel: ["M8 3L4 7l4 4", "M4 7h16", "M16 21l4-4-4-4", "M20 17H4"],
  upload: ["M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4", "M17 8l-5-5-5 5", "M12 3v12"],
};
const SVGNS = "http://www.w3.org/2000/svg";
function icon(name, size) {
  const s = document.createElementNS(SVGNS, "svg");
  s.setAttribute("viewBox", "0 0 24 24");
  s.setAttribute("fill", "none");
  s.setAttribute("stroke", "currentColor");
  s.setAttribute("stroke-width", "2");
  s.setAttribute("stroke-linecap", "round");
  s.setAttribute("stroke-linejoin", "round");
  s.setAttribute("aria-hidden", "true");
  s.setAttribute("class", "ic");
  if (size) { s.setAttribute("width", size); s.setAttribute("height", size); }
  (ICONS[name] || []).forEach((d) => {
    const p = document.createElementNS(SVGNS, "path");
    p.setAttribute("d", d);
    s.appendChild(p);
  });
  return s;
}
document.querySelectorAll("i[data-icon]").forEach((i) => i.replaceWith(icon(i.dataset.icon)));

// A loader awaits, then renders. Overlapping loads (refresh + SSE + polling) must not interleave
// their renders: each load takes a ticket and renders only if it is still the newest.
const gens = {};
const nextGen = (k) => (gens[k] = (gens[k] || 0) + 1);
const stale = (k, g) => gens[k] !== g;

// ---- API ----
async function call(method, path, body) {
  const opt = { method, headers: {} };
  if (method !== "GET") {
    opt.headers["Content-Type"] = "application/json";
    opt.body = JSON.stringify(body || {});
  }
  const r = await fetch(path, opt);
  if (r.status === 401) { sessionLost(); throw new Error("Unauthorized"); }
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(data.error || r.statusText);
  return data;
}
// The session lives in daemon memory: after a restart every call is 401. Stop everything and say how to get back in.
let sessionDead = false;
function sessionLost() {
  if (sessionDead) return;
  sessionDead = true;
  const upgraded = !!upgradeWait; // after an update the new daemon has a new port and session
  if (upgraded) { upgradeWait.close(); upgradeWait = null; }
  try { es.close(); } catch (e) { /* event stream not created yet */ }
  const o = el("div", "sessionlost");
  o.setAttribute("role", "alertdialog");
  o.setAttribute("aria-modal", "true");
  o.setAttribute("aria-label", "Phiên đăng nhập đã hết hạn");
  const box = el("div", "card");
  box.append(icon("alert", 32), el("h2", null, upgraded ? "Ostiary đã cập nhật" : "Phiên đăng nhập đã hết hạn"),
    el("p", null, (upgraded ? "Ostiary đã cập nhật và khởi động lại. " : "") + "Mở lại Ostiary từ biểu tượng app hoặc chạy `ostiary open`."));
  o.appendChild(box);
  document.body.appendChild(o);
}

// ---- errors:begin (also loaded by internal/ui/testdata/errors_test.mjs) ----
// Exact daemon strings -> Vietnamese. First match wins; no match keeps the raw text.
const NET_VI = { "connection refused": "connection refused", "i/o timeout": "hết thời gian chờ", "no route to host": "không có đường tới host", "no such host": "không tìm thấy tên host" };
const subst = (to, m) => (typeof to === "function" ? to(m) : to.replace(/\$(\d)/g, (_, i) => m[i] || ""));
const ERR_RULES = [
  [/^no pending request #(\d+)/, "Yêu cầu #$1 đã hết hạn hoặc đã được xử lý."],
  [/^request #(\d+) was already decided/, "Yêu cầu #$1 đã được xử lý."],
  [/^bad code: request denied after/, "Sai mã 3 lần: yêu cầu đã bị từ chối."],
  [/^bad code: ticket cancelled after/, "Sai mã 3 lần: thao tác đã bị hủy."],
  [/^bad code: (\d+) tries? left/, "Sai mã duyệt (còn $1 lần thử)."],
  [/^not confirmed by the user/, "Bạn chưa xác nhận (hoặc đã hủy) trên hộp thoại hệ điều hành."],
  [/^OS authentication failed/, "Không hiện được hộp thoại xác thực của hệ điều hành. Xem màn Bắt đầu để dùng mã duyệt hoặc cài polkit."],
  [/^another confirmation is already in progress/, "Đang có một hộp thoại xác nhận khác. Hãy hoàn tất nó trước."],
  [/^approval ticket expired or invalid/, "Phiếu duyệt đã hết hạn. Hãy thao tác lại."],
  [/^vault is locked/, "Vault đang khóa. Mở khóa ở chip Vault trên cùng rồi thử lại."],
  [/^hosts\.toml or rules\.toml changed on disk/, "Cấu hình trên đĩa đã đổi. Kiểm tra rồi bấm \"Đọc lại cấu hình\" ở màn Host."],
  [/^fetch host key from (\S+?):? .*?(connection refused|i\/o timeout|no route to host|no such host)/, (m) => "Không kết nối được tới " + m[1] + " (" + NET_VI[m[2]] + ")."],
  [/dial tcp .*(connection refused|i\/o timeout|no route to host|no such host)/, (m) => "Không kết nối được host (" + NET_VI[m[1]] + ")."],
  [/^dial unix /, "Daemon ostiary không chạy."],
  [/^unknown host "(.*)"/, "Không tìm thấy host $1."],
  [/^already initialized/, "Vault đã tồn tại."],
  [/^use at least 8 characters/, "Passphrase cần ít nhất 8 ký tự."],
  [/^OS keyring unavailable/, "Keyring của hệ điều hành không dùng được. Hãy chọn passphrase."],
  [/^(agent setup|autostart) is not available/, "Daemon này không hỗ trợ thao tác này. Hãy chạy lại bằng bản ostiary mới."],
  [/^key "(.*)" already exists/, "Key $1 đã tồn tại."],
  [/^this key is protected/, "Key này được bảo vệ bằng passphrase: hãy nhập passphrase của key."],
  [/^parse key:|passphrase protected|^x509:/, "File không phải private key hợp lệ (OpenSSH/PEM)."],
  [/^nothing to import/, "Chưa có nội dung để lưu."],
  [/^unknown key "(.*)"/, "Không tìm thấy key $1."],
  [/^unknown profile "(.*?)"/, "Profile \"$1\" không hợp lệ (readonly, strict, standard hoặc full)."],
  [/^(missing host|host or key missing)/, "Thiếu địa chỉ host hoặc key."],
  [/^bad request/, "Yêu cầu không hợp lệ."],
  [/^vault: wrong master key or passphrase/, "Sai passphrase."],
  [/^(keyring:|OS keyring did not answer)/, "Không đọc được khóa trong keyring của hệ điều hành."],
  [/vault\.bin: no such file or directory/, "Chưa có vault. Tạo vault ở màn Bắt đầu."],
  [/^vault: (not an ostiary vault|truncated)/, "File vault bị hỏng."],
  [/^no output for id (\d+)/, "Output của #$1 không còn (chỉ giữ 7 ngày)."],
  [/^error parsing regexp/, "Regexp không hợp lệ."],
  [/^(Unauthorized|Misdirected Request)$/, "Phiên đăng nhập đã hết hạn."],
  [/^Failed to fetch$/, "Mất kết nối tới daemon ostiary."],
];
function friendlyError(msg) {
  const s = String(msg == null ? "" : msg);
  for (const [re, to] of ERR_RULES) {
    const m = re.exec(s);
    if (m) return subst(to, m);
  }
  return s;
}
// Approval reasons (policy/classify.go, daemon localProblem) -> Vietnamese; dynamic parts stay as is.
const LV_VI = { read: "chỉ đọc", mutate: "thay đổi", destructive: "phá hủy", forbidden: "bị cấm" };
const REASON_RULES = [
  [/^empty command$/, "Lệnh rỗng"],
  [/^nested shell too deep$/, "Shell lồng nhau quá sâu"],
  [/^parse error: ([\s\S]*)/, "Không phân tích được lệnh: $1"],
  [/^reference to sensitive path: (.*)/, "Truy cập đường dẫn nhạy cảm: $1"],
  [/^glob may match sensitive path: (.*)/, "Mẫu glob có thể khớp đường dẫn nhạy cảm: $1"],
  [/^command name is not static: (.*)/, "Tên lệnh không cố định (biến hoặc thay thế): $1"],
  [/^interactive command (\S+) is not supported \(no PTY\); use (.*)/, "Lệnh tương tác $1 không được hỗ trợ (không có PTY); dùng $2"],
  [/^(\S+) -c: classified by its script/, "$1 -c: phân loại theo nội dung script"],
  [/^downloaded code executed by (.*)/, "Code tải về được chạy bởi $1"],
  [/^(\S+) -c with a dynamic script/, "$1 -c với script động"],
  [/^(\S+) runs a script or stdin with unknown content/, "$1 chạy script hoặc stdin không rõ nội dung"],
  [/^(\S+) runs code with unknown content/, "$1 chạy code không rõ nội dung"],
  [/^netcat executing a program/, "netcat chạy chương trình (reverse shell)"],
  [/^(\S+) with SQL (\w+)/, "$1 với lệnh SQL $2"],
  [/^downloaded\/decoded data piped into (.*)/, "Dữ liệu tải về hoặc giải mã được đưa vào $1"],
  [/^(\S+): matches host deny rule/, "$1: khớp luật chặn (deny) của host"],
  [/^(\S+): read \(host allow rule\)/, "$1: chỉ đọc (luật allow của host)"],
  [/^(\S+): mutate \(dynamic argument (.*)\)/, "$1: thay đổi (đối số động $2)"],
  [/^(\S+): (read|mutate|destructive|forbidden) \(rule "(.*)"\)/, (m) => m[1] + ": " + LV_VI[m[2]] + " (theo luật \"" + m[3] + "\")"],
  [/^(\S+): (read|mutate|destructive|forbidden) \(no rule\)/, (m) => m[1] + ": " + LV_VI[m[2]] + " (không có luật, dùng mức mặc định)"],
  [/^(.*) writes to a dynamic path (.*)/, "$1 ghi vào đường dẫn động $2"],
  [/^(.*) writes to system path (.*)/, "$1 ghi vào đường dẫn hệ thống $2"],
  [/^(.*) writes file (.*)/, "$1 ghi file $2"],
  [/^local path must be absolute/, "Đường dẫn local phải là đường dẫn tuyệt đối"],
  [/^local path is inside ostiary's own files/, "Đường dẫn local nằm trong file của ostiary"],
  [/^local path refers to a sensitive file: (.*)/, "Đường dẫn local trỏ tới file nhạy cảm: $1"],
];
function reasonVi(text) {
  for (const [re, to] of REASON_RULES) {
    const m = re.exec(text);
    if (m) return subst(to, m);
  }
  return text;
}
// ---- errors:end ----

// ---- toasts ----
function toast(msg, kind) {
  const t = el("div", "toast " + (kind === "error" ? "bad" : kind === "ok" ? "ok" : kind === "warn" ? "warn" : ""));
  t.appendChild(icon(kind === "error" || kind === "warn" ? "alert" : kind === "ok" ? "check" : "info"));
  t.appendChild(el("div", "msg", msg));
  const x = el("button", "copybtn");
  x.type = "button";
  x.setAttribute("aria-label", "Đóng thông báo");
  x.appendChild(icon("x"));
  const gone = () => { t.classList.add("out"); setTimeout(() => t.remove(), 160); };
  x.addEventListener("click", gone);
  t.appendChild(x);
  $("toasts").appendChild(t);
  if (kind !== "error" && kind !== "warn") setTimeout(gone, 5000); // errors and warnings stay until closed
}
const ok = (m) => toast(m, /approvals use codes|dialog cannot be shown/.test(m) ? "warn" : "ok"); // a warning inside an ok result must not vanish
const fail = (e) => sessionDead || toast(friendlyError(e && e.message ? e.message : String(e)), "error");

async function busy(button, fn) {
  button.disabled = true;
  button.classList.add("loading");
  try { await fn(); } catch (e) { fail(e); } finally { button.disabled = false; button.classList.remove("loading"); }
}

function copyText(text, btn) {
  const done = () => {
    ok("Đã copy");
    if (btn) {
      clearTimeout(btn._t);
      if (!btn._old) btn._old = btn.firstChild;
      btn.replaceChildren(icon("check"));
      btn._t = setTimeout(() => btn.replaceChildren(btn._old), 1400);
    }
  };
  if (!navigator.clipboard) { fail(new Error("Trình duyệt không cho copy")); return; }
  navigator.clipboard.writeText(text).then(done, () => fail(new Error("Không copy được")));
}
function copyBtn(text, label) {
  const b = el("button", "copybtn");
  b.type = "button";
  b.setAttribute("aria-label", label || "Sao chép");
  b.title = label || "Sao chép";
  b.appendChild(icon("copy"));
  b.addEventListener("click", (e) => { e.stopPropagation(); copyText(typeof text === "function" ? text() : text, b); });
  return b;
}

// ---- layers: modal and drawer (focus trap, Esc, restore focus) ----
const layers = [];
const FOCUSABLE = 'a[href], button:not([disabled]), input:not([disabled]):not([type="hidden"]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';
function openLayer(kind, title) {
  const prev = document.activeElement;
  const back = el("div", "backdrop bd-" + kind);
  const box = el("div", kind);
  const hid = "layer-title-" + layers.length + "-" + Date.now();
  box.setAttribute("role", "dialog");
  box.setAttribute("aria-modal", "true");
  box.setAttribute("aria-labelledby", hid);
  box.tabIndex = -1;
  const head = el("div", "layer-head");
  const h = el("h2", null, title);
  h.id = hid;
  const x = el("button", "iconbtn");
  x.type = "button";
  x.setAttribute("aria-label", "Đóng");
  x.appendChild(icon("x"));
  head.append(h, x);
  const body = el("div", "layer-body");
  const foot = el("div", "layer-foot");
  box.append(head, body, foot);
  back.appendChild(box);
  const layer = { box, body, foot, onClose: null, closed: false };
  layer.close = () => {
    if (layer.closed) return;
    layer.closed = true;
    layers.splice(layers.indexOf(layer), 1);
    back.classList.add("out");
    setTimeout(() => back.remove(), 150);
    if (prev && prev.focus && document.contains(prev)) prev.focus();
    if (layer.onClose) layer.onClose();
  };
  layer.title = (t) => { h.textContent = t; };
  x.addEventListener("click", layer.close);
  // layer.dirty (optional): unsaved input, so backdrop click and Esc must not discard it
  back.addEventListener("mousedown", (e) => { if (e.target === back && !(layer.dirty && layer.dirty())) layer.close(); });
  document.body.appendChild(back);
  layers.push(layer);
  layer.focusFirst = () => {
    const f = box.querySelector("[data-autofocus]") || body.querySelector(FOCUSABLE) || foot.querySelector(FOCUSABLE) || box;
    f.focus();
  };
  return layer;
}
document.addEventListener("keydown", (e) => {
  const top = layers[layers.length - 1];
  if (!top) return;
  if (e.key === "Escape") { e.preventDefault(); if (!(top.dirty && top.dirty())) top.close(); return; }
  if (e.key !== "Tab") return;
  const items = Array.from(top.box.querySelectorAll(FOCUSABLE)).filter((n) => n.offsetParent !== null);
  if (!items.length) { e.preventDefault(); return; }
  const first = items[0], last = items[items.length - 1];
  if (e.shiftKey && (document.activeElement === first || document.activeElement === top.box)) { e.preventDefault(); last.focus(); }
  else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
  else if (!top.box.contains(document.activeElement)) { e.preventDefault(); first.focus(); }
});

function button(label, cls, iconName) {
  const b = el("button", "btn" + (cls ? " " + cls : ""));
  b.type = "button";
  if (iconName) b.appendChild(icon(iconName));
  b.appendChild(document.createTextNode(label));
  return b;
}

function field(label, input, hint, errBox) {
  const f = el("div", "field");
  const id = input.id || (input.id = "f" + Math.random().toString(36).slice(2, 8));
  const l = el("label", null, label);
  l.htmlFor = id;
  f.append(l, input);
  if (hint) f.appendChild(el("div", "hint", hint));
  const err = errBox || el("div", "err");
  err.id = id + "-err";
  err.setAttribute("role", "alert");
  f.appendChild(err);
  f._err = err;
  f._input = input;
  return f;
}
function setErr(f, msg) {
  f._err.textContent = msg || "";
  if (msg) f._input.setAttribute("aria-invalid", "true"); else f._input.removeAttribute("aria-invalid");
}

// askForm: promise of {name: value} or null. fields: {name,label,type,placeholder,hint,required,mono,file,autocomplete}
function askForm(o) {
  return new Promise((resolve) => {
    const layer = openLayer("modal", o.title);
    let result = null;
    const form = el("form");
    form.noValidate = true;
    form.id = "form-" + Date.now();
    if (o.desc) form.appendChild(el("p", null, o.desc));
    (o.nodes || []).forEach((n) => form.appendChild(n));
    if (o.info) form.appendChild(el("div", "infobox", o.info));
    const built = (o.fields || []).map((d) => {
      const inp = el("input", "input" + (d.mono ? " mono" : ""));
      inp.type = d.type || "text";
      inp.name = d.name;
      if (d.placeholder) inp.placeholder = d.placeholder;
      inp.autocomplete = d.autocomplete || "off";
      inp.spellcheck = false;
      const f = field(d.label, inp, d.hint);
      form.appendChild(f);
      return { d, inp, f };
    });
    if (built[0]) built[0].inp.setAttribute("data-autofocus", "");
    form.addEventListener("submit", (e) => {
      e.preventDefault();
      const vals = {};
      let bad = null;
      built.forEach(({ d, inp, f }) => {
        const v = d.type === "file" ? inp.files[0] : inp.value;
        const empty = d.type === "file" ? !v : !String(v).trim();
        if (d.required && empty) { setErr(f, d.errmsg || "Trường này là bắt buộc"); bad = bad || inp; } else setErr(f, "");
        vals[d.name] = v;
      });
      if (!bad && o.validate) { // cross-field checks keep the dialog (and what was typed) open
        const errs = o.validate(vals) || {};
        built.forEach(({ d, inp, f }) => { if (errs[d.name]) { setErr(f, errs[d.name]); bad = bad || inp; } });
      }
      if (bad) { bad.focus(); return; }
      result = vals;
      layer.close();
    });
    layer.body.appendChild(form);
    const cancel = button(o.cancel || "Hủy", "ghost");
    cancel.addEventListener("click", layer.close);
    const submit = button(o.ok || "Xác nhận", o.danger ? "danger solid" : "primary");
    submit.type = "submit";
    submit.setAttribute("form", form.id);
    if (o.alt) {
      const alt = button(o.alt, "danger");
      alt.type = "button";
      alt.addEventListener("click", () => { result = { alt: true }; layer.close(); });
      layer.foot.append(cancel, alt, submit);
    } else layer.foot.append(cancel, submit);
    layer.onClose = () => resolve(result);
    layer.focusFirst();
    if (!built.length) submit.focus();
  });
}
const confirmBox = (title, desc, o) => askForm(Object.assign({ title, desc }, o)).then(Boolean);

// Before something that interrupts running work: "wait" (proceed, drain), "force" or null (cancelled).
// lockOnly: locking only cuts new commands, so only open jobs and tunnels need a warning.
async function confirmRunning(lockOnly) {
  const r = (await call("GET", "/api/status")).Running || {};
  const c = r.Commands || 0, jb = r.Jobs || 0, t = r.Tunnels || 0;
  if (!(lockOnly ? jb + t : c + jb + t)) return lockOnly && !(await confirmBox("Khóa vault?", "Khóa sẽ chặn mọi lệnh mới của agent cho tới khi bạn mở khóa lại.", { ok: "Khóa" })) ? null : "wait";
  const desc = c + " lệnh đang chạy, " + jb + " job, " + t + " tunnel";
  if (lockOnly) return (await confirmBox("Khóa vault?", desc + ". Khóa sẽ chặn lệnh mới và đóng các tunnel đang mở.", { ok: "Khóa" })) ? "wait" : null;
  const v = await askForm({ title: "Ostiary đang bận", desc: desc + ".", ok: "Chờ xong rồi cập nhật", alt: "Cập nhật luôn" });
  return !v ? null : v.alt ? "force" : "wait";
}
function waitLayer(title, text) {
  const l = openLayer("modal", title);
  const b = el("div", "waitbody");
  b.append(el("span", "spin lg"), el("p", null, text));
  b.setAttribute("role", "status");
  l.body.appendChild(b);
  l.focusFirst();
  return l;
}

// ---- theme ----
function applyTheme(t) {
  if (t) document.documentElement.dataset.theme = t; else delete document.documentElement.dataset.theme;
  const dark = t ? t === "dark" : matchMedia("(prefers-color-scheme: dark)").matches;
  $("theme").replaceChildren(icon(dark ? "sun" : "moon"));
}
(() => {
  let saved = null;
  try { saved = localStorage.getItem("ostiary-theme"); } catch (e) { /* storage blocked */ }
  applyTheme(saved === "light" || saved === "dark" ? saved : null);
  matchMedia("(prefers-color-scheme: dark)").addEventListener("change", () => applyTheme(document.documentElement.dataset.theme || null));
  $("theme").addEventListener("click", () => {
    const dark = document.documentElement.dataset.theme ? document.documentElement.dataset.theme === "dark" : matchMedia("(prefers-color-scheme: dark)").matches;
    const next = dark ? "light" : "dark";
    try { localStorage.setItem("ostiary-theme", next); } catch (e) { /* ignore */ }
    applyTheme(next);
  });
})();

// ---- navigation ----
document.querySelectorAll("[data-nav]").forEach((b) => b.addEventListener("click", () => showView(b.dataset.nav)));
function showView(name) {
  view = name;
  document.querySelectorAll("[data-nav]").forEach((b) => {
    if (b.dataset.nav === name) b.setAttribute("aria-current", "page"); else b.removeAttribute("aria-current");
  });
  document.querySelectorAll("[data-view]").forEach((s) => s.classList.toggle("active", s.dataset.view === name));
  $("title").textContent = VIEWS[name];
  if (location.hash !== "#" + name && !location.hash.startsWith("#req=")) history.replaceState(null, "", "#" + name);
  const run = (p) => p.catch(fail);
  if (name === "setup") run(loadSetup());
  if (name === "approvals") loadSummary().catch(() => {});
  if (name === "hosts") run(loadHosts());
  if (name === "keychain") run(loadKeychain());
  if (name === "knownhosts") run(loadKnownHosts());
  if (name === "log") { run(loadChecks()); run(loadAudit()); }
}

// ---- status ----
async function loadStatus() {
  const r = await call("GET", "/api/status");
  status = r.status;
  $("version").textContent = "v" + r.version;
  const os = status.Auth === "os";
  const am = $("authmode");
  am.replaceChildren(icon(os ? "shieldcheck" : "key"), document.createTextNode(os ? "Xác thực hệ điều hành" : "Mã duyệt"));
  am.title = os ? "" : (status.AuthNote || "");
  const vs = $("vaultstate");
  const miss = !!status.VaultMissing;
  vs.classList.toggle("ok", !status.Locked && !miss);
  vs.classList.toggle("warn", !!status.Locked || miss);
  vs.title = miss ? "Chưa có vault: bấm để tạo ở màn Bắt đầu" : "Bấm để khóa hoặc mở khóa vault";
  vs.replaceChildren(icon(status.Locked || miss ? "lock" : "unlock"), document.createTextNode(miss ? "Chưa có vault" : status.Locked ? "Vault đang khóa" : "Vault đang mở"));
  noreqWarn();
  $("codehint").classList.toggle("hidden", os || !!status.VaultMissing);
  const n = status.Pending ? String(status.Pending) : "";
  $("pendingcount").textContent = n;
  document.title = (n ? "(" + n + ") " : "") + "Ostiary";
  $("configwarn").classList.toggle("hidden", !status.UserOnly);
  renderUpdate(status.Update);
}
const RELEASE_PREFIX = "https://github.com/ASromancer/ostiary/";
let upgradeWait = null;
function renderUpdate(u) {
  $("updatebanner").classList.toggle("hidden", !u);
  const box = $("updatebody");
  if (!u) { box.replaceChildren(); return; }
  const key = u.Version + "|" + u.URL + "|" + (u.Manual || "");
  if (box.dataset.key === key) return; // keep the button state across status polls
  box.dataset.key = key;
  const kids = [el("span", null, "Có bản Ostiary " + u.Version)];
  if (u.URL && u.URL.startsWith(RELEASE_PREFIX)) {
    const a = el("a", null, "Xem thay đổi");
    a.href = u.URL; a.target = "_blank"; a.rel = "noopener noreferrer";
    kids.push(a);
  }
  if (u.Manual) {
    const cb = el("div", "cmdbox");
    cb.append(el("pre", "cmd", u.Manual), copyBtn(u.Manual, "Sao chép lệnh"));
    kids.push(cb);
  } else {
    const b = el("button", "btn primary", "Cập nhật");
    b.type = "button";
    b.addEventListener("click", () => busy(b, async () => {
      const how = await confirmRunning(false);
      if (!how) return;
      const out = await admin("upgrade", u.Version, how === "force" ? { force: true } : undefined);
      if (out == null) return;
      if (out) ok(out);
      upgradeWait = waitLayer("Cập nhật Ostiary", "Ostiary đang khởi động lại…");
    }));
    kids.push(b);
  }
  box.replaceChildren(...kids);
}
async function toggleVault() {
  if (!status) return;
  if (status.VaultMissing) { location.hash = "#setup"; return; }
  if (!status.Locked) { if (!(await confirmRunning(true))) return; await call("POST", "/api/lock"); ok("Đã khóa vault"); return refresh(); }
  let pass = "";
  if (status.Passphrase) {
    const v = await askForm({ title: "Mở khóa vault", desc: "Nhập passphrase của vault.", ok: "Mở khóa", fields: [{ name: "pass", label: "Passphrase", type: "password", required: true }] });
    if (!v) return;
    pass = v.pass;
  } else {
    toast("Hãy xác nhận trong hộp thoại của hệ điều hành…");
  }
  await call("POST", "/api/unlock", { pass });
  ok("Đã mở khóa vault");
  await refresh();
}
// UX-19: an empty approvals list must not reassure while agents are being refused.
function noreqWarn() {
  const w = $("noreqwarn");
  const k = status.VaultMissing ? "missing" : status.Locked ? "locked" : "";
  if (w.dataset.k === k) return;
  w.dataset.k = k;
  w.replaceChildren();
  w.classList.toggle("hidden", !k);
  if (!k) return;
  const b = button(k === "missing" ? "Tạo vault" : "Mở khóa", "primary", k === "missing" ? "plus" : "unlock");
  b.addEventListener("click", () => busy(b, toggleVault));
  w.append(icon("alert"), el("div", null, k === "missing" ? "Chưa có vault: mọi lệnh của agent đang bị từ chối cho tới khi bạn tạo vault." : "Vault đang khóa: mọi lệnh của agent đang bị từ chối cho tới khi bạn mở khóa."), b);
}
// Vault-backed admin ops start nothing while the vault is locked or missing (the daemon refuses them too).
const VAULT_OPS = new Set(["host-set", "host-rm", "reload", "key-gen", "key-import", "key-rm", "key-export", "telegram-pair", "telegram-confirm", "telegram-unpair", "telegram-settings"]);
async function needVault() {
  if (!status || (!status.Locked && !status.VaultMissing)) return true;
  const miss = !!status.VaultMissing;
  const go = await confirmBox(miss ? "Chưa có vault" : "Vault đang khóa",
    miss ? "Thao tác này cần vault. Hãy tạo vault ở màn Bắt đầu trước." : "Thao tác này cần vault đang mở. Hãy mở khóa vault rồi làm lại.",
    { ok: miss ? "Tạo vault" : "Mở khóa" });
  if (!go) return false;
  if (miss) { location.hash = "#setup"; return false; }
  await toggleVault();
  return !status.Locked;
}
$("codehint").querySelector("button").addEventListener("click", () => { location.hash = "#setup"; });
$("vaultstate").addEventListener("click", (e) => busy(e.currentTarget, toggleVault));

// ---- approvals ----
// Reason.start/end are UTF-8 byte offsets; JS strings index UTF-16 units.
function byteToJs(cmd) {
  const map = [0]; // map[byteOffset] = JS index (continuation bytes map to the same index)
  let js = 0;
  for (const ch of cmd) {
    const cp = ch.codePointAt(0);
    const n = cp < 0x80 ? 1 : cp < 0x800 ? 2 : cp < 0x10000 ? 3 : 4;
    for (let k = 1; k <= n; k++) map.push(k === n ? js + ch.length : js);
    js += ch.length;
  }
  return map;
}

function highlighted(cmd, reasons) {
  const box = el("pre", "cmd");
  const marks = new Array(cmd.length).fill(false);
  const map = byteToJs(cmd);
  const at = (b) => map[Math.min(Math.max(0, b), map.length - 1)];
  (reasons || []).forEach((r) => {
    if (r.level === "destructive" || r.level === "forbidden") {
      for (let i = at(r.start); i < at(r.end) && i < cmd.length; i++) marks[i] = true;
    }
  });
  let i = 0;
  while (i < cmd.length) {
    let j = i;
    while (j < cmd.length && marks[j] === marks[i]) j++;
    box.appendChild(marks[i] ? el("mark", null, cmd.slice(i, j)) : document.createTextNode(cmd.slice(i, j)));
    i = j;
  }
  return box;
}

const LEVEL_LABEL = { read: "Đọc", mutate: "Thay đổi", destructive: "Phá hủy", forbidden: "Cấm" };
const LEVEL_ICON = { read: "info", mutate: "alert", destructive: "alert", forbidden: "ban" };
function levelPill(level) {
  const p = el("span", "pill " + (LEVEL_LABEL[level] ? level : "neutral"));
  p.textContent = LEVEL_LABEL[level] || level || "";
  return p;
}

function relTime(iso) {
  const s = Math.round((Date.now() - new Date(iso).getTime()) / 1000);
  if (!(s >= 0)) return "vừa xong";
  if (s < 5) return "vừa xong";
  if (s < 60) return s + " giây trước";
  if (s < 3600) return Math.floor(s / 60) + " phút trước";
  if (s < 86400) return Math.floor(s / 3600) + " giờ trước";
  return fmtTime(iso);
}
const hasTime = (iso) => iso && new Date(iso).getFullYear() > 2000;

function metaChip(k, v) {
  if (!v) return null;
  const s = el("span", null, k);
  s.appendChild(el("b", null, v));
  return s;
}

const authCode = () => !!status && status.Auth !== "os";
function buildCard(r) {
  const c = el("article", "card req " + (r.level || ""));
  c.dataset.id = r.id;
  c.id = "req-" + r.id;
  const code = authCode();
  const os = !code;
  c._code = code;
  if (hasTime(r.expires)) {
    const cd = el("div", "countdown");
    cd.setAttribute("role", "progressbar");
    cd.setAttribute("aria-label", "Thời gian còn lại");
    const bar = el("div", "bar");
    cd.appendChild(bar);
    c.appendChild(cd);
    c._bar = bar;
    c._cd = cd;
  }
  const body = el("div", "req-body");
  c.appendChild(body);

  const head = el("div", "req-head");
  const when = el("span", "when");
  head.append(levelPill(r.level), el("span", "id", "#" + r.id), el("span", "host", r.host), when);
  body.appendChild(head);
  c._when = when;
  c._r = r;

  const cmdbox = el("div", "cmdbox");
  cmdbox.appendChild(r.kind === "run" || r.kind === "job" ? highlighted(r.cmd, r.reasons) : el("pre", "cmd", r.cmd));
  cmdbox.appendChild(copyBtn(r.cmd, "Sao chép lệnh"));
  body.appendChild(cmdbox);

  if (r.kind === "tunnel") {
    const tn = el("div", "tunnelnote");
    tn.append(icon("tunnel"), el("span", null, "Mở cổng local trên máy này, chuyển tiếp qua SSH. Trong lúc tunnel mở, mọi tiến trình trên máy này đều kết nối được tới cổng đó."));
    body.appendChild(tn);
  }
  const why = (r.reasons || []).filter((x) => x.level !== "read");
  if (why.length) {
    const ul = el("ul", "reasons");
    why.forEach((x) => {
      const li = el("li", x.level);
      li.append(icon(LEVEL_ICON[x.level] || "info"), el("span", null, reasonVi(x.text)));
      ul.appendChild(li);
    });
    body.appendChild(ul);
  }
  const metas = el("div", "metas");
  [["Agent", r.agent], ["Người dùng", r.user], ["cwd", r.cwd], ["Repo", r.repo], ["Loại", r.kind]].forEach(([k, v]) => { const m = metaChip(k, v); if (m) metas.appendChild(m); });
  body.appendChild(metas);

  if (r.code) {
    const w = el("div", "codewarn", "Không gửi được thông báo; mã duyệt: ");
    w.appendChild(el("b", null, r.code));
    body.appendChild(w);
  }

  const wait = el("div", "waiting hidden");
  wait.setAttribute("role", "status");
  wait.append(el("span", "spin"), el("span", null, "Đang chờ xác thực trên hệ điều hành…"));
  body.appendChild(wait);

  const actions = el("div", "actions");
  let codeIn = null;
  if (code) {
    codeIn = el("input", "input codein");
    codeIn.placeholder = "Mã duyệt";
    codeIn.autocomplete = "off";
    codeIn.spellcheck = false;
    codeIn.setAttribute("aria-label", "Mã duyệt cho yêu cầu #" + r.id);
    actions.appendChild(codeIn);
  }
  const noteRow = el("div", "noterow hidden");
  const note = el("input", "input");
  note.placeholder = "Lời nhắn cho agent";
  note.setAttribute("aria-label", "Lời nhắn khi từ chối");
  const buttons = [];
  const decide = (b, choice) => async () => {
    if (codeIn && (choice === "y" || choice === "s") && !codeIn.value.trim()) {
      codeIn.setAttribute("aria-invalid", "true");
      codeIn.focus();
      toast("Nhập mã duyệt từ thông báo trước khi duyệt", "error");
      return;
    }
    buttons.forEach((x) => { x.disabled = true; });
    const osWait = os && choice !== "n" && choice !== "m";
    if (osWait) wait.classList.remove("hidden");
    b.classList.add("loading");
    try {
      await call("POST", "/api/decide", { id: r.id, choice, note: choice === "m" ? note.value : "", code: codeIn ? codeIn.value : "" });
      ok("#" + r.id + ": " + ({ y: "đã duyệt", s: "đã cho phép lệnh này 30 phút", n: "đã từ chối", m: "đã từ chối kèm lời nhắn" })[choice]);
      refresh();
    } catch (e) {
      fail(e);
      if (/no pending request|already decided/.test(e.message)) { c._expire(); refresh(); } else buttons.forEach((x) => { x.disabled = false; });
    } finally {
      wait.classList.add("hidden");
      b.classList.remove("loading");
    }
  };
  const mk = (label, cls, choice, ic) => {
    const b = button(label, cls, ic);
    b.addEventListener("click", () => decide(b, choice)());
    buttons.push(b);
    return b;
  };
  actions.append(mk("Duyệt 1 lần", "primary lg", "y", "check"));
  // The daemon's "s" covers only this exact command on this host for 30 minutes; it refuses it for destructive.
  const sticky = r.kind === "tunnel" || r.level === "destructive" || r.level === "forbidden" ? null : mk("Cho phép lệnh này 30 phút", "", "s");
  if (sticky) {
    sticky.title = "Chỉ đúng lệnh này, trên host này, trong 30 phút. Lệnh khác vẫn phải duyệt.";
    actions.appendChild(sticky);
  }
  actions.appendChild(el("span", "sp"));
  const toggle = button("Từ chối kèm lời nhắn", "ghost");
  toggle.addEventListener("click", () => { noteRow.classList.toggle("hidden"); if (!noteRow.classList.contains("hidden")) note.focus(); });
  actions.append(toggle, mk("Từ chối", "danger lg", "n", "x"));
  body.appendChild(actions);
  if (sticky) body.appendChild(el("p", "stickyhint", "\u201C30 phút\u201D chỉ áp dụng cho đúng lệnh này trên host này; lệnh khác vẫn phải duyệt."));
  noteRow.append(note, mk("Gửi lời từ chối", "danger", "m"));
  body.appendChild(noteRow);
  const gone = el("div", "expiredmsg hidden", "Yêu cầu đã hết hạn hoặc đã được xử lý");
  gone.setAttribute("role", "status");
  body.appendChild(gone);
  c._expire = () => { // no longer pending: nothing to click; the next refresh drops the card
    c._gone = true;
    c.classList.add("expired");
    buttons.concat([toggle]).forEach((x) => { x.disabled = true; });
    if (codeIn) codeIn.disabled = true;
    note.disabled = true;
    gone.classList.remove("hidden");
  };
  note.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); noteRow.lastChild.click(); } });
  return c;
}

function tickCards() {
  document.querySelectorAll(".req").forEach((c) => {
    const r = c._r;
    if (!r) return;
    c._when.textContent = relTime(r.time);
    if (!c._bar) return;
    const rem = Math.max(0, Math.round((new Date(r.expires) - Date.now()) / 1000));
    if (rem === 0 && !c._gone) c._expire();
    c._when.textContent += rem > 0 ? " · còn " + Math.floor(rem / 60) + ":" + String(rem % 60).padStart(2, "0") : " · đã hết hạn";
    const total = new Date(r.expires) - new Date(r.time);
    const left = new Date(r.expires) - Date.now();
    const frac = total > 0 ? Math.max(0, Math.min(1, left / total)) : 0;
    c._bar.style.width = (frac * 100).toFixed(1) + "%";
    c._bar.classList.toggle("low", frac < 0.4 && frac >= 0.15);
    c._bar.classList.toggle("crit", frac < 0.15);
    const secs = Math.max(0, Math.round(left / 1000));
    c._cd.setAttribute("aria-valuenow", String(Math.round(frac * 100)));
    c._cd.title = left > 0 ? "Còn " + Math.floor(secs / 60) + " phút " + (secs % 60) + " giây" : "Đã hết hạn";
  });
}
setInterval(tickCards, 1000);

async function loadPending() {
  if (!status) await loadStatus(); // cards depend on the auth mode
  const list = await call("GET", "/api/pending");
  const box = $("reqlist");
  $("noreq").classList.toggle("hidden", list.length > 0);
  const have = new Map(Array.from(box.children).map((c) => [Number(c.dataset.id), c]));
  const ids = new Set(list.map((r) => r.id));
  have.forEach((c, id) => { if (!ids.has(id)) c.remove(); });
  const focus = Number((location.hash.match(/req=(\d+)/) || [])[1]);
  list.slice().sort((a, b) => b.id - a.id).forEach((r, i) => { // newest first
    let c = have.get(r.id);
    if (c && c._code !== authCode()) { c.remove(); c = null; } // auth mode changed
    if (!c) c = buildCard(r);
    c.classList.toggle("focus", r.id === focus);
    if (box.children[i] !== c) box.insertBefore(c, box.children[i] || null);
    if (r.id === focus && !c._scrolled) { c._scrolled = true; c.scrollIntoView({ block: "center" }); }
  });
  tickCards();
}

// reload approves whatever is on disk now, so say what that is before asking.
// diffNode: a unified diff as a pre, one span per line, coloured by CSS class (text via textContent only).
function diffNode(text) {
  const pre = el("pre", "diff");
  text.split("\n").forEach((l) => {
    if (!l) return;
    const c = l[0] === "+" ? "add" : l[0] === "-" ? "del" : l.startsWith("@@") ? "hunk" : "ctx";
    pre.appendChild(el("span", "dl " + c, l));
  });
  return pre;
}
let reloadHash = ""; // hash of the config files the diff was built from: the reload approves exactly these
async function configDiffNodes() {
  let files;
  reloadHash = "";
  try { const d = await call("GET", "/api/config/diff"); files = d.files; reloadHash = d.hash || ""; } catch (e) { return []; }
  const box = el("div", "cfgdiff");
  files.forEach((f) => {
    const sec = el("div", "cfgfile");
    sec.appendChild(el("b", null, f.name));
    if (f.error) sec.appendChild(el("p", "warn", f.error));
    else if (!f.approved) sec.appendChild(el("p", "muted", "chưa có bản đã duyệt để so sánh"));
    else if (!f.diff) sec.appendChild(el("p", "muted", "không đổi so với bản đã duyệt"));
    else sec.appendChild(diffNode(f.diff));
    box.appendChild(sec);
  });
  return [box];
}
async function confirmReload() {
  const changed = status && status.UserOnly;
  const nodes = await configDiffNodes();
  return confirmBox("Đọc lại cấu hình?",
    (changed ? "hosts.toml và/hoặc rules.toml đã thay đổi trên đĩa kể từ lần duyệt trước. " : "") +
    "Đọc lại sẽ duyệt mọi thay đổi trong hai file đó (host mới, allow/deny, quy tắc). " +
    "Hãy mở và xem trước khi duyệt, nhất là nếu bạn không tự sửa.",
    { nodes, info: "~/.config/ostiary/hosts.toml\n~/.config/ostiary/rules.toml\n(Windows: %AppData%\\ostiary)", ok: changed ? "Tôi đã kiểm tra, đọc lại" : "Đọc lại", danger: !!changed });
}
// trust: compare the key the server presents now with what known_hosts pins.
async function confirmTrust(name, info) {
  const fpNew = (info.match(/SHA256:\S+/) || [""])[0];
  let old = [];
  try { old = (await call("GET", "/api/knownhosts")).filter((k) => k.name === name).map((k) => k.fingerprint); } catch (e) { /* no known_hosts: treat as first trust */ }
  const changed = old.length > 0 && fpNew && !old.includes(fpNew);
  if (!changed) {
    return confirmBox("Xác nhận host key", old.length ? "Host key không đổi so với known_hosts." : "Lần đầu tin host key này. So sánh fingerprint với giá trị bạn mong đợi.", { info, ok: "Tiếp tục" });
  }
  const box = el("div", "hkchange");
  box.setAttribute("role", "alert");
  const fp = (lab, v) => { const d = el("div", "hkfp"); d.append(el("span", null, lab), document.createTextNode(v)); return d; };
  box.append(el("b", null, "Host key ĐÃ THAY ĐỔI"),
    el("div", null, "Máy chủ đang gửi host key khác với host key đã lưu. Có thể server vừa được cài lại, nhưng cũng có thể ai đó đang chen vào giữa (MITM)."),
    fp("Đang tin (known_hosts):", old.join("\n")), fp("Máy chủ đang gửi:", fpNew),
    el("div", null, "Chỉ tiếp tục nếu bạn biết lý do. Hãy xác minh fingerprint qua kênh khác (hỏi quản trị viên, xem trên console của server)."));
  return confirmBox("Host key ĐÃ THAY ĐỔI", "Tin host key mới sẽ thay thế host key đang lưu cho " + info.split(" host key:")[0] + ".", { nodes: [box], ok: "Tin host key mới", danger: true });
}

// ---- admin helper: begin -> (info confirm) -> (OS dialog or code) -> commit ----
async function admin(op, name, extra) {
  if (VAULT_OPS.has(op) && !(await needVault())) return null;
  if (op === "reload" && !(await confirmReload())) return null;
  // The Telegram bot token travels at begin (the daemon shows the bot name for the human to confirm) and never in commit.
  const { beginPass, ...rest } = extra || {};
  extra = rest;
  const b = await call("POST", "/api/admin/begin", beginPass ? { op, name, pass: beginPass } : op === "reload" ? { op, name, hash: reloadHash } : { op, name });
  let code = "";
  if (op === "trust" && b.Info) {
    if (!(await confirmTrust(name, b.Info))) return null;
  } else if (b.Info) {
    if (!(await confirmBox("Xác nhận thao tác", "Kiểm tra thông tin trước khi tiếp tục.", { info: b.Info, ok: "Tiếp tục" }))) return null;
  }
  let wait = null;
  if (!b.OSAuth) {
    const v = await askForm({
      title: "Nhập mã duyệt", ok: "Xác nhận",
      desc: "Nhập mã trong thông báo vừa hiện trên máy của bạn.",
      info: b.Code ? "Không gửi được thông báo; mã: " + b.Code : null,
      fields: [{ name: "code", label: "Mã duyệt", mono: true, required: true }],
    });
    if (!v) return null;
    code = v.code.trim();
  } else {
    wait = waitLayer("Xác thực hệ điều hành", "Đang chờ xác thực trên hệ điều hành…");
  }
  try {
    const r = await call("POST", "/api/admin/commit", Object.assign({ ticket: b.Ticket, code, op, name }, extra || {}));
    return r.out;
  } finally {
    if (wait) wait.close();
  }
}

// ---- check:begin (also loaded by internal/ui/testdata/check_test.mjs) ----
const CHECK_STAGES = [["tcp", "Kết nối TCP"], ["hostkey", "Host key"], ["auth", "Xác thực"], ["exec", "Chạy lệnh"]];
const CHECK_WHY = { // failure code -> short Vietnamese explanation
  refused: "cổng bị từ chối kết nối",
  timeout: "hết thời gian chờ (máy tắt hoặc firewall chặn)",
  "no-route": "không có đường tới máy (sai địa chỉ, VPN tắt?)",
  dns: "không phân giải được tên máy",
  "hostkey-unknown": "host key chưa được tin",
  "hostkey-changed": "host key ĐÃ ĐỔI",
  "handshake-timeout": "máy nhận kết nối nhưng không trả lời SSH",
  auth: "sai user, key hoặc mật khẩu?",
  exec: "đăng nhập được nhưng không chạy được lệnh",
  proxy: "proxy_command chỉ chạy khi vault mở và cấu hình đã được duyệt (Đọc lại cấu hình)",
};
const CHECK_HINT = {
  tcp: "Kiểm tra địa chỉ/port, firewall, VPN.",
  hostkey: "Bấm Trust host key.",
  auth: "Kiểm tra user và key/mật khẩu trong Kho khóa.",
  exec: "Đăng nhập được nhưng không chạy được lệnh.",
};
function checkWhy(st) { return CHECK_WHY[st.code] || st.err || "lỗi"; }
const pad2 = (n) => String(n).padStart(2, "0");
function checkTip(c) { // tooltip for the status dot
  if (!c) return "Chưa kiểm tra kết nối";
  const t = new Date(c.At);
  const when = "Kiểm tra lúc " + pad2(t.getHours()) + ":" + pad2(t.getMinutes()) + ": ";
  if (c.OK) return when + "kết nối tốt";
  const bad = (c.Stages || []).find((x) => !x.ok) || { stage: "?" };
  return when + bad.stage + " lỗi — " + checkWhy(bad);
}
// ---- check:end ----
const checking = new Set(); // hosts with a check in flight
function paintDot(d) {
  const n = d.dataset.host, c = (hostData.Checks || {})[n];
  d.className = "sdot " + (checking.has(n) ? "run" : !c ? "unk" : c.OK ? "ok" : "bad");
  d.title = checking.has(n) ? "Đang kiểm tra…" : checkTip(c);
  d.setAttribute("aria-label", d.title);
}
const paintDots = () => document.querySelectorAll(".sdot[data-host]").forEach(paintDot);
function statusDot(name) {
  const d = el("span");
  d.dataset.host = name;
  d.setAttribute("role", "img");
  paintDot(d);
  return d;
}
async function checkHost(name) {
  checking.add(name);
  paintDots();
  try {
    const r = await call("POST", "/api/hosts/" + encodeURIComponent(name) + "/check");
    if (r.Code) throw new Error(r.Msg || "Không kiểm tra được");
    hostData.Checks = hostData.Checks || {};
    return (hostData.Checks[name] = { At: r.At, OK: r.OK, Stages: r.Stages });
  } finally { checking.delete(name); paintDots(); }
}
// The four stages with tick/cross, timing and, for a failure, the explanation and what to do.
function renderCheck(c) {
  const ul = el("ul", "checklist");
  CHECK_STAGES.forEach(([id, label]) => {
    const st = (c.Stages || []).find((x) => x.stage === id);
    const li = el("li", st ? (st.ok ? "ok" : "bad") : "skip");
    li.appendChild(icon(st ? (st.ok ? "check" : "x") : "more"));
    const body = el("div", "cbody");
    const head = el("div", "chead");
    head.appendChild(el("b", null, label));
    if (st && st.ok) head.appendChild(el("span", "muted", st.ms + " ms"));
    if (!st) head.appendChild(el("span", "muted", "chưa chạy"));
    body.appendChild(head);
    if (st && !st.ok) {
      body.appendChild(el("div", "cwhy", checkWhy(st)));
      body.appendChild(el("div", "chint", CHECK_HINT[id]));
      if (st.err) body.appendChild(el("code", "craw", st.err));
    }
    li.appendChild(body);
    ul.appendChild(li);
  });
  return ul;
}
async function showCheck(name) {
  const layer = openLayer("modal", "Kiểm tra kết nối · " + name);
  const out = el("div");
  layer.body.appendChild(out);
  const close = button("Đóng", "ghost");
  close.addEventListener("click", layer.close);
  const again = button("Kiểm tra lại", "primary", "refresh");
  layer.foot.append(close, again);
  const run = async () => {
    out.replaceChildren(el("p", "muted", "Đang kiểm tra… (tối đa 25 giây)"));
    again.disabled = true;
    try {
      const c = await checkHost(name);
      if (layer.closed) return;
      out.replaceChildren(el("p", c.OK ? "okline" : "badline", c.OK ? "Kết nối tốt: cả 4 bước đều qua." : "Kết nối lỗi."), renderCheck(c));
    } catch (e) {
      if (!layer.closed) out.replaceChildren(el("p", "badline", friendlyError(e.message)));
    } finally { again.disabled = false; }
  };
  again.addEventListener("click", run);
  layer.focusFirst();
  await run();
}
async function checkAll() {
  const names = Object.keys(hostData.Hosts);
  if (!names.length) return;
  const res = await Promise.allSettled(names.map(checkHost));
  const good = res.filter((r) => r.status === "fulfilled" && r.value.OK).length;
  toast(good + "/" + names.length + " host kết nối tốt", good === names.length ? "ok" : "warn");
}
$("hostcheck").addEventListener("click", (e) => busy(e.currentTarget, checkAll));

// ---- hosts ----
function hashHue(s) { let h = 0; for (const ch of s) h = (h * 31 + ch.codePointAt(0)) >>> 0; return h % 360; }
function initials(name) {
  const parts = name.split(/[^\p{L}\p{N}]+/u).filter(Boolean);
  const a = parts.length > 1 ? parts[0][0] + parts[1][0] : Array.from(name.replace(/[^\p{L}\p{N}]/gu, "")).slice(0, 2).join("");
  return (a || "?").toUpperCase();
}
const addrOf = (h) => (h.user ? h.user + "@" : "") + h.host + ":" + (h.port || 22);
let hostMode = "grid";
try { hostMode = localStorage.getItem("ostiary-hostview") === "list" ? "list" : "grid"; } catch (e) { /* ignore */ }
document.querySelectorAll('input[name="hostview"]').forEach((r) => {
  r.checked = r.value === hostMode;
  r.addEventListener("change", () => {
    hostMode = r.value;
    try { localStorage.setItem("ostiary-hostview", hostMode); } catch (e) { /* ignore */ }
    renderHosts();
  });
});
$("hostsearch").addEventListener("input", () => renderHosts());

function menu(anchor, items) { // items: [label, icon, fn, danger] or null for a separator
  document.querySelectorAll(".menu").forEach((m) => m.remove());
  const m = el("div", "menu");
  m.setAttribute("role", "menu");
  const close = () => { m.remove(); document.removeEventListener("mousedown", away, true); document.removeEventListener("keydown", esc, true); };
  const away = (e) => { if (!m.contains(e.target) && e.target !== anchor) close(); };
  const esc = (e) => { if (e.key === "Escape") { e.stopPropagation(); close(); anchor.focus(); } };
  items.forEach((it) => {
    if (!it) { m.appendChild(el("hr")); return; }
    const b = el("button", it[3] ? "danger" : "");
    b.type = "button";
    b.setAttribute("role", "menuitem");
    b.append(icon(it[1]), document.createTextNode(it[0]));
    b.addEventListener("click", () => { close(); anchor.focus(); it[2](); });
    m.appendChild(b);
  });
  anchor.parentNode.appendChild(m);
  document.addEventListener("mousedown", away, true);
  document.addEventListener("keydown", esc, true);
  m.querySelector("button").focus();
}

function hostCard(name, h) {
  const trusted = !!hostData.Trusted[name];
  const c = el("div", "card hostcard" + (h.agent ? "" : " dim"));
  const top = el("div", "top");
  const av = el("div", "avatar", initials(name));
  av.style.setProperty("--h", String(hashHue(name)));
  const main = el("div", "main");
  const nm = el("div", "name");
  nm.append(statusDot(name), document.createTextNode(name));
  main.append(nm, el("div", "sub", addrOf(h)));
  main.title = addrOf(h) + (h.description ? "\n" + h.description : "");
  main.tabIndex = 0;
  main.setAttribute("role", "button");
  main.setAttribute("aria-label", "Sửa host " + name);
  const mw = el("div", "menuwrap");
  const kb = el("button", "iconbtn");
  kb.type = "button";
  kb.setAttribute("aria-label", "Hành động cho " + name);
  kb.setAttribute("aria-haspopup", "menu");
  kb.appendChild(icon("more"));
  kb.addEventListener("click", (e) => {
    e.stopPropagation();
    menu(kb, [
      ["Sửa", "pencil", () => openHostDrawer(name, h).catch(fail)],
      ["Kiểm tra kết nối", "refresh", () => showCheck(name).catch(fail)],
      ["Tin host key", "shieldcheck", () => trustHost(name)],
      ["Sao chép user@host", "copy", () => copyText((h.user ? h.user + "@" : "") + h.host)],
      null,
      ["Xóa", "trash", () => removeHost(name), true],
    ]);
  });
  mw.appendChild(kb);
  mw.addEventListener("keydown", (e) => e.stopPropagation());
  mw.addEventListener("click", (e) => e.stopPropagation());
  top.append(av, main, mw);
  const tags = el("div", "tags");
  tags.appendChild(el("span", "pill accent", h.profile || "standard"));
  const ag = el("span", "pill " + (h.agent ? "ok" : "neutral"));
  ag.append(el("span", "dot"), document.createTextNode(h.agent ? "agent" : "ẩn với agent"));
  tags.appendChild(ag);
  if (h.key) { const k = el("span", "pill neutral"); k.append(icon("key", 12), document.createTextNode(h.key)); tags.appendChild(k); }
  if (trusted) tags.appendChild(el("span", "pill ok", "host key đã tin"));
  else { // one click to the trust flow (fingerprint confirm + approval)
    const hk = el("button", "pill warn pillbtn");
    hk.type = "button";
    hk.title = "Bấm để kiểm tra fingerprint và tin host key";
    hk.append(icon("shieldcheck", 12), document.createTextNode("host key chưa tin · Tin"));
    hk.addEventListener("click", (e) => { e.stopPropagation(); trustHost(name).catch(fail); });
    tags.appendChild(hk);
  }
  c.append(top, tags);
  const open = () => openHostDrawer(name, h).catch(fail);
  c.addEventListener("click", open);
  c.addEventListener("keydown", (e) => { if ((e.key === "Enter" || e.key === " ") && e.target === main) { e.preventDefault(); open(); } });
  return c;
}
async function trustHost(name) {
  const o = await admin("trust", name);
  if (o) { ok(o); loadHosts().catch(fail); }
}
async function removeHost(name) {
  if (!(await confirmBox("Xóa host " + name + "?", "Cấu hình của host sẽ bị xóa khỏi hosts.toml. Key trong vault không bị ảnh hưởng.", { ok: "Xóa host", danger: true }))) return;
  const o = await admin("host-rm", name);
  if (o) { ok(o); loadHosts().catch(fail); }
}

function renderHosts() {
  const box = $("hostbox");
  box.replaceChildren();
  const q = $("hostsearch").value.trim().toLowerCase();
  const names = Object.keys(hostData.Hosts).sort().filter((n) => {
    const h = hostData.Hosts[n];
    return !q || (n + " " + addrOf(h) + " " + (h.description || "")).toLowerCase().includes(q);
  });
  if (!names.length) {
    const e = el("div", "empty");
    e.append(icon("server", 40), el("h3", null, q ? "Không có host khớp" : "Chưa có host nào"), el("p", null, q ? "Thử từ khóa khác." : 'Bấm "Thêm host" để cấu hình máy chủ đầu tiên cho agent.'));
    box.appendChild(e);
    return;
  }
  [["Agent dùng được", true], ["Ẩn với agent", false]].forEach(([label, flag]) => {
    const g = names.filter((n) => !!hostData.Hosts[n].agent === flag);
    if (!g.length) return;
    const gn = el("div", "groupname", label);
    gn.appendChild(el("span", "pill neutral", g.length));
    box.appendChild(gn);
    const grid = el("div", "hgrid" + (hostMode === "list" ? " list" : ""));
    g.forEach((n) => grid.appendChild(hostCard(n, hostData.Hosts[n])));
    box.appendChild(grid);
  });
}
async function loadHosts() {
  const g = nextGen("hosts");
  const hd = await call("GET", "/api/hosts");
  if (stale("hosts", g)) return;
  hostData = hd;
  renderHosts();
  loadTunnels().catch(fail);
}

// ---- open tunnels (Host view) ----
let tunnelList = [];
function fmtBytes(n) {
  if (n < 1024) return n + " B";
  const u = ["KB", "MB", "GB", "TB"];
  let i = -1;
  do { n /= 1024; i++; } while (n >= 1024 && i < u.length - 1);
  return n.toFixed(n < 10 ? 1 : 0) + " " + u[i];
}
function fmtLeft(until) {
  const s = Math.max(0, Math.round((new Date(until) - Date.now()) / 1000));
  const h = Math.floor(s / 3600), m = Math.floor(s % 3600 / 60), x = s % 60;
  return (h ? h + ":" + String(m).padStart(2, "0") : m) + ":" + String(x).padStart(2, "0");
}
async function loadTunnels() {
  const g = nextGen("tunnels");
  const tl = await call("GET", "/api/tunnels");
  if (stale("tunnels", g)) return;
  tunnelList = tl;
  const box = $("tunnelbox");
  box.replaceChildren();
  box.classList.toggle("hidden", !tunnelList.length);
  if (!tunnelList.length) return;
  const head = el("div", "section-head");
  head.appendChild(el("h2", null, "Tunnel đang mở"));
  head.appendChild(el("span", "pill neutral", tunnelList.length));
  box.appendChild(head);
  const note = el("div", "tunnelnote");
  note.append(icon("alert"), el("span", null, "Trong lúc tunnel mở, mọi tiến trình trên máy này đều kết nối được tới cổng local."));
  box.appendChild(note);
  const list = el("div", "rows-list");
  tunnelList.forEach((t) => {
    const row = el("div", "card tunnelrow");
    const main = el("div", "tmain");
    const path = el("div", "tpath");
    path.append(icon("tunnel"), el("b", null, t.Host), el("span", "muted", "→"), el("code", null, t.Target));
    const local = el("div", "tlocal");
    local.append(el("span", "muted", "Cổng local"), el("code", null, t.Local), copyBtn(t.Local, "Sao chép " + t.Local));
    main.append(path, local);
    const stat = el("div", "tstat");
    const left = el("span", "pill accent");
    left._until = t.Until;
    left.textContent = "còn " + fmtLeft(t.Until);
    stat.append(left, el("span", "muted", "↓ " + fmtBytes(t.BytesIn || 0) + " · ↑ " + fmtBytes(t.BytesOut || 0) + " · " + (t.Conns || 0) + " kết nối"));
    const close = button("Đóng", "danger", "x");
    close.addEventListener("click", async () => {
      if (!(await confirmBox("Đóng tunnel #" + t.ID + "?", "Các kết nối đang chạy qua " + t.Local + " sẽ bị ngắt.", { ok: "Đóng tunnel", danger: true }))) return;
      busy(close, async () => { await call("POST", "/api/tunnels/" + t.ID + "/close", {}); ok("Đã đóng tunnel #" + t.ID); await loadTunnels(); });
    });
    row.append(main, stat, close);
    list.appendChild(row);
  });
  box.appendChild(list);
}
setInterval(() => {
  let expired = false;
  document.querySelectorAll("#tunnelbox .pill.accent").forEach((p) => {
    if (!p._until) return;
    p.textContent = "còn " + fmtLeft(p._until);
    if (new Date(p._until) <= Date.now()) expired = true;
  });
  if (expired && view === "hosts") loadTunnels().catch(() => {});
}, 1000);

function chipInput(initial, placeholder, label) {
  const wrap = el("div", "chips");
  const items = [];
  const inp = el("input");
  inp.placeholder = placeholder;
  inp.setAttribute("aria-label", label);
  inp.spellcheck = false;
  const add = (v) => {
    v = v.trim();
    if (!v || items.includes(v)) return;
    items.push(v);
    const c = el("span", "c", v);
    const x = el("button");
    x.type = "button";
    x.setAttribute("aria-label", "Bỏ " + v);
    x.appendChild(icon("x"));
    x.addEventListener("click", () => { items.splice(items.indexOf(v), 1); c.remove(); inp.focus(); });
    c.appendChild(x);
    wrap.insertBefore(c, inp);
  };
  (initial || []).forEach(add);
  inp.addEventListener("keydown", (e) => {
    if (e.key === "Enter") { e.preventDefault(); e.stopPropagation(); add(inp.value); inp.value = ""; }
    else if (e.key === "Backspace" && !inp.value && items.length) wrap.querySelector(".c:last-of-type button").click();
  });
  inp.addEventListener("blur", () => { add(inp.value); inp.value = ""; });
  wrap.addEventListener("click", () => inp.focus());
  wrap.appendChild(inp);
  return { node: wrap, input: inp, get: () => { add(inp.value); inp.value = ""; return items.slice(); } };
}

// "Kiểm tra kết nối" block of the host drawer: tests the saved configuration, not unsaved edits.
function checkSection(name) {
  const box = el("div", "checksec");
  const res = el("div");
  const b = button("Kiểm tra kết nối", "", "refresh");
  const show = (c) => res.replaceChildren(el("p", "muted", checkTip(c)), renderCheck(c));
  b.addEventListener("click", () => busy(b, async () => show(await checkHost(name))));
  const head = el("div", "chead");
  head.append(el("b", null, "Kết nối"), b);
  box.append(head, el("div", "hint", "Thử kết nối bằng cấu hình đã lưu (không phải phần bạn đang sửa)."), res);
  const last = (hostData.Checks || {})[name];
  if (last) show(last);
  return box;
}
async function openHostDrawer(name, h) {
  if (!(await needVault())) return;
  let locked = false;
  const keys = await call("GET", "/api/keys").catch(() => { locked = !!(status && status.Locked); return []; });
  const layer = openLayer("drawer", name ? "Sửa host " + name : "Thêm host");
  layer.onClose = () => { if (view === "setup") loadSetup().catch(fail); refresh(); };
  const form = el("form");
  form.noValidate = true;
  form.id = "hostform";
  const mkInput = (type, val, ph) => { const i = el("input", "input"); i.type = type; i.value = val === undefined ? "" : val; if (ph) i.placeholder = ph; i.autocomplete = "off"; i.spellcheck = false; return i; };
  const iName = mkInput("text", name || "", "vd: web1");
  iName.readOnly = !!name;
  const iHost = mkInput("text", h ? h.host : "", "vd: 10.0.0.5 hoặc web1.example.com");
  const iPort = mkInput("number", h ? h.port || 22 : 22);
  iPort.min = "1"; iPort.max = "65535";
  const iUser = mkInput("text", h ? h.user : "", "vd: deploy");
  const sel = el("select", "select");
  sel.appendChild(el("option", null, "(không dùng key)")).value = "";
  keys.forEach((k) => { const n = k.split("\t")[0]; const o = el("option", null, n); o.value = n; sel.appendChild(o); });
  if (h && h.key && !keys.some((k) => k.split("\t")[0] === h.key)) { const o = el("option", null, h.key + (locked ? " (vault đang khóa)" : " (không tìm thấy)")); o.value = h.key; sel.appendChild(o); }
  sel.value = h ? h.key || "" : "";
  const iDesc = mkInput("text", h ? h.description : "", "Máy này dùng để làm gì");
  const fName = field("Tên", iName, name ? "Tên không đổi được sau khi tạo." : "Agent gọi host bằng tên này.");
  const fHost = field("Địa chỉ", iHost);
  const fPort = field("Port", iPort);
  const fUser = field("Người dùng SSH", iUser);
  const row = el("div", "two");
  row.append(fHost, fPort);
  const fKey = field("Key trong vault", sel, "Chọn key hoặc mật khẩu đã lưu ở Kho khóa.");
  const fDesc = field("Mô tả", iDesc);

  const prof = el("div", "seg");
  prof.setAttribute("role", "radiogroup");
  prof.setAttribute("aria-label", "Mức quyền");
  const cur = (h && h.profile) || "standard";
  ["readonly", "strict", "standard", "full"].forEach((p) => {
    const l = el("label");
    const r = el("input");
    r.type = "radio"; r.name = "profile"; r.value = p; r.checked = p === cur;
    l.append(r, el("span", null, p));
    prof.appendChild(l);
  });
  const fProf = el("div", "field");
  fProf.append(el("div", "lab", "Mức quyền"), prof, el("div", "hint", "readonly chỉ đọc; strict: mọi lệnh thay đổi đều phải duyệt; standard cho lệnh thông thường; full gần như không giới hạn (vẫn qua duyệt)."));

  const sw = el("label", "switch");
  const cb = el("input");
  cb.type = "checkbox"; cb.checked = !!(h && h.agent);
  sw.append(cb, el("span", "track"), el("span", null, "Cho agent dùng host này"));
  const fAgent = el("div", "field");
  fAgent.append(sw, el("div", "hint", "Tắt thì agent không thấy host này."));

  const allow = chipInput(h && h.allow, "Gõ pattern rồi Enter", "Cho phép chạy ngay");
  const deny = chipInput(h && h.deny, "Gõ pattern rồi Enter", "Chặn");
  const fAllow = el("div", "field"); fAllow.append(el("div", "lab", "Cho phép chạy ngay (allow)"), allow.node, el("div", "hint", "Lệnh khớp pattern được chạy không cần hỏi (nếu profile cho phép)."));
  const fDeny = el("div", "field"); fDeny.append(el("div", "lab", "Chặn (deny)"), deny.node, el("div", "hint", "Lệnh khớp pattern bị chặn."));

  const tunnels = chipInput(h && h.tunnels, "host:port rồi Enter, vd 127.0.0.1:5432", "Cho phép tunnel tới");
  const fTun = field("Cho phép tunnel tới (host:port nhìn từ server)", tunnels.node, "Để trống = không cho tunnel. Mỗi lần mở tunnel agent vẫn phải được bạn duyệt.");
  const badTunnel = (v) => {
    const i = v.lastIndexOf(":");
    const host = v.slice(0, i), port = v.slice(i + 1);
    return i < 1 || !/^[A-Za-z0-9._:\[\]-]+$/.test(host) || !/^\d+$/.test(port) || Number(port) < 1 || Number(port) > 65535;
  };
  const iProxy = mkInput("text", h ? h.proxy_command || "" : "", "vd: tailscale --socket=/run/user/1000/ts.sock nc %h %p");
  const fProxy = field("Proxy command (tùy chọn)", iProxy, "Lệnh chạy trên máy này, nối SSH qua stdin/stdout như ProxyCommand của OpenSSH (%h = địa chỉ, %p = port). Để trống = kết nối thẳng.");
  form.append(fName, row, fUser, fKey, fProf, fAgent, fDesc, fAllow, fDeny, fTun, fProxy);
  if (name) layer.body.appendChild(checkSection(name));
  layer.body.appendChild(form);
  let dirty = false;
  ["input", "change"].forEach((t) => form.addEventListener(t, () => { dirty = true; }));
  form.addEventListener("click", (e) => { if (e.target.closest(".chips button")) dirty = true; });
  layer.dirty = () => dirty;
  iName.setAttribute("data-autofocus", "");
  if (name) iHost.setAttribute("data-autofocus", "");

  const cancel = button("Hủy", "ghost");
  cancel.addEventListener("click", layer.close);
  const save = button("Lưu", "primary");
  save.type = "submit";
  save.setAttribute("form", form.id);
  layer.foot.append(cancel, save);

  form.addEventListener("submit", (ev) => {
    ev.preventDefault();
    let bad = null;
    const need = (f, i, cond, msg) => { if (cond) { setErr(f, msg); bad = bad || i; } else setErr(f, ""); };
    need(fName, iName, !iName.value.trim(), "Nhập tên host");
    need(fHost, iHost, !iHost.value.trim(), "Nhập địa chỉ");
    const port = Number(iPort.value);
    need(fPort, iPort, !(Number.isInteger(port) && port >= 1 && port <= 65535), "Port 1–65535");
    const badT = tunnels.get().filter(badTunnel);
    setErr(fTun, badT.length ? "Không đúng dạng host:port (port 1–65535): " + badT.join(", ") : "");
    if (badT.length) bad = bad || tunnels.input;
    if (bad) { bad.focus(); return; }
    const host = {
      host: iHost.value.trim(), port, user: iUser.value.trim(), key: sel.value,
      profile: (prof.querySelector("input:checked") || {}).value || "standard", agent: cb.checked,
      description: iDesc.value.trim(), allow: allow.get(), deny: deny.get(), tunnels: tunnels.get(),
      proxy_command: iProxy.value.trim(),
    };
    busy(save, async () => {
      const o = await admin("host-set", iName.value.trim(), { host });
      if (o) { ok(o); layer.close(); loadHosts().catch(fail); }
    });
  });
  layer.focusFirst();
}
$("hostadd").addEventListener("click", () => openHostDrawer("", null).catch(fail));
$("reload").addEventListener("click", (e) => busy(e.currentTarget, async () => { const o = await admin("reload", ""); if (o) { ok(o); refresh(); } }));

// ---- keychain ----
function shortFp(fp) { return fp.length > 26 ? fp.slice(0, 18) + "…" + fp.slice(-6) : fp; }
function usedBy(key) { return Object.keys(hostData.Hosts).filter((n) => hostData.Hosts[n].key === key).sort(); }

async function loadKeychain() {
  const g = nextGen("keychain");
  await loadStatus();
  const hd = await call("GET", "/api/hosts").catch(() => null);
  const miss = !!status.VaultMissing;
  const locked = !!status.Locked;
  const raw = !miss && !locked ? await call("GET", "/api/keys") : [];
  if (stale("keychain", g)) return; // a newer load renders; everything below is synchronous
  if (hd) hostData = hd;
  const hero = $("vaultcard");
  hero.replaceChildren();
  $("keygen").parentNode.classList.toggle("hidden", miss);
  if (miss) {
    hero.className = "card vault-hero locked";
    const big = el("div", "big");
    big.appendChild(icon("lock"));
    const txt = el("div", "txt");
    txt.append(el("h2", null, "Chưa có vault"), el("p", "muted", "Tạo vault ở màn Bắt đầu để lưu key và mật khẩu SSH."));
    const ctl = el("div", "ctl");
    const b = button("Tạo vault", "primary", "plus");
    b.addEventListener("click", () => { location.hash = "#setup"; });
    ctl.appendChild(b);
    hero.append(big, txt, ctl);
    $("keylist").replaceChildren(emptyLine("Chưa có vault, nên chưa có key nào."));
    $("pwlist").replaceChildren(emptyLine("Chưa có vault, nên chưa lưu mật khẩu nào."));
    return;
  }
  loadTelegram().catch(() => {});
  hero.className = "card vault-hero " + (status.Locked ? "locked" : "open");
  const big = el("div", "big");
  big.appendChild(icon(status.Locked ? "lock" : "unlock"));
  const txt = el("div", "txt");
  txt.append(el("h2", null, status.Locked ? "Vault đang khóa" : "Vault đang mở"),
    el("p", "muted", "Chế độ: " + (status.Passphrase ? "passphrase" : "keyring của hệ điều hành")));
  const ctl = el("div", "ctl");
  let pass = null;
  if (status.Locked && status.Passphrase) {
    pass = el("input", "input");
    pass.type = "password"; pass.placeholder = "Passphrase"; pass.autocomplete = "off";
    pass.setAttribute("aria-label", "Passphrase của vault");
    ctl.appendChild(pass);
  }
  const tg = button(status.Locked ? "Mở khóa" : "Khóa", status.Locked ? "primary" : "", status.Locked ? "unlock" : "lock");
  const doUnlock = () => busy(tg, async () => {
    if (status.Locked) {
      if (!status.Passphrase) toast("Hãy xác nhận trong hộp thoại của hệ điều hành…");
      await call("POST", "/api/unlock", { pass: pass ? pass.value : "" });
      ok("Đã mở khóa vault");
    } else {
      if (!(await confirmRunning(true))) return;
      await call("POST", "/api/lock");
      ok("Đã khóa vault");
    }
    await refresh();
  });
  tg.addEventListener("click", doUnlock);
  if (pass) pass.addEventListener("keydown", (e) => { if (e.key === "Enter") doUnlock(); });
  ctl.appendChild(tg);
  hero.append(big, txt, ctl);

  const kl = $("keylist"), pl = $("pwlist");
  kl.replaceChildren();
  pl.replaceChildren();
  if (locked) {
    kl.appendChild(emptyLine("Mở khóa vault để xem key."));
    pl.appendChild(emptyLine("Mở khóa vault để xem mật khẩu đã lưu."));
    return;
  }
  const entries = raw.map((k) => { const i = k.indexOf("\t"); return { name: k.slice(0, i), info: k.slice(i + 1) }; });
  const keys = entries.filter((e) => e.info !== "password");
  const pws = entries.filter((e) => e.info === "password");
  if (!keys.length) kl.appendChild(emptyLine("Chưa có key nào. Tạo hoặc import một key ở trên."));
  keys.forEach((k) => kl.appendChild(keyItem(k, false)));
  if (!pws.length) pl.appendChild(emptyLine("Chưa lưu mật khẩu nào."));
  pws.forEach((k) => pl.appendChild(keyItem(k, true)));
}
function emptyLine(t) { return el("div", "card list-item muted", t); }
function keyItem(k, isPw) {
  const c = el("div", "card list-item");
  const tb = el("div", "tilebox");
  tb.appendChild(icon(isPw ? "lock" : "key"));
  c.appendChild(tb);
  const main = el("div", "main");
  main.appendChild(el("div", "name", k.name));
  const sub = el("div", "sub");
  const users = usedBy(k.name);
  sub.textContent = users.length ? "Đang dùng bởi: " + users.join(", ") : "Chưa host nào dùng";
  main.appendChild(sub);
  c.appendChild(main);
  const tags = el("div", "tags");
  if (isPw) tags.appendChild(el("span", "pill neutral", "mật khẩu"));
  else {
    const sp = k.info.indexOf(" ");
    const type = sp < 0 ? k.info : k.info.slice(0, sp), fp = sp < 0 ? "" : k.info.slice(sp + 1);
    tags.appendChild(el("span", "pill accent", type.replace(/^ssh-/, "")));
    if (fp) {
      const f = el("span", "fp", shortFp(fp));
      f.title = fp;
      f.appendChild(copyBtn(fp, "Sao chép fingerprint"));
      tags.appendChild(f);
    }
  }
  c.appendChild(tags);
  const del = el("button", "iconbtn");
  del.type = "button";
  del.setAttribute("aria-label", "Xóa " + k.name);
  del.title = "Xóa";
  del.appendChild(icon("trash"));
  del.addEventListener("click", () => busy(del, async () => {
    const msg = users.length ? "Đang được dùng bởi: " + users.join(", ") + ". Các host này sẽ không đăng nhập được nữa." : "Hành động này không hoàn tác được.";
    if (!(await confirmBox("Xóa " + (isPw ? "mật khẩu " : "key ") + k.name + "?", msg, { ok: "Xóa", danger: true }))) return;
    const o = await admin("key-rm", k.name);
    if (o) { ok(o); loadKeychain().catch(fail); afterKeyAction(); }
  }));
  c.appendChild(del);
  return c;
}

async function showPublicKey(name, pub) {
  const l = openLayer("modal", "Đã tạo key " + name);
  l.body.appendChild(el("p", null, "Thêm public key này vào ~/.ssh/authorized_keys của user trên server, rồi gán key cho host."));
  const box = el("div", "cmdbox");
  box.append(el("pre", "keycode", pub), copyBtn(pub, "Sao chép public key"));
  box.firstChild.style.paddingRight = "44px";
  l.body.appendChild(box);
  const done = button("Xong", "primary");
  done.addEventListener("click", l.close);
  const cp = button("Sao chép public key", "", "copy");
  cp.addEventListener("click", () => copyText(pub));
  l.foot.append(cp, done);
  done.focus();
}
const afterKeyAction = () => { if (view === "setup") loadSetup().catch(fail); refresh(); };
$("keygen").addEventListener("click", genKey);
$("keyimport").addEventListener("click", importKey);
$("pwimport").addEventListener("click", savePassword);
async function genKey() {
  try {
    if (!(await needVault())) return;
    const v = await askForm({ title: "Tạo key ed25519", desc: "Key mới được sinh và lưu trong vault; private key không rời khỏi daemon.", ok: "Tạo key", fields: [{ name: "name", label: "Tên key", placeholder: "vd: web1-agent", required: true }] });
    if (!v) return;
    const pub = await admin("key-gen", v.name.trim());
    if (!pub) return;
    loadKeychain().catch(fail);
    afterKeyAction();
    showPublicKey(v.name.trim(), pub);
  } catch (e) { fail(e); }
}
async function importKey() {
  try {
    if (!(await needVault())) return;
    const v = await askForm({
      title: "Nhập key", desc: "Chọn file private key (OpenSSH hoặc PEM). Key được chuẩn hóa rồi lưu vào vault.", ok: "Import",
      fields: [
        { name: "name", label: "Tên key", required: true },
        { name: "file", label: "File private key", type: "file", required: true, errmsg: "Chọn một file" },
        { name: "pass", label: "Passphrase của key", type: "password", hint: "Chỉ cần nếu key đang được bảo vệ." },
      ],
    });
    if (!v) return;
    const o = await admin("key-import", v.name.trim(), { key: await v.file.text(), keyPassphrase: v.pass });
    if (o) { ok(o); loadKeychain().catch(fail); afterKeyAction(); }
  } catch (e) { fail(e); }
}
async function savePassword() {
  try {
    if (!(await needVault())) return;
    const v = await askForm({
      title: "Lưu mật khẩu", desc: "Dùng khi server chỉ cho đăng nhập bằng mật khẩu. Nên ưu tiên key.", ok: "Lưu",
      fields: [{ name: "name", label: "Tên mục", required: true }, { name: "pw", label: "Mật khẩu", type: "password", required: true }],
    });
    if (!v) return;
    const o = await admin("key-import", v.name.trim(), { password: v.pw });
    if (o) { ok(o); loadKeychain().catch(fail); afterKeyAction(); }
  } catch (e) { fail(e); }
}

// ---- telegram ----
let tgTimer = null;
const tgStop = () => { if (tgTimer) { clearInterval(tgTimer); tgTimer = null; } };
async function loadTelegram() {
  const box = $("tgcard");
  const hide = !!(status && status.VaultMissing);
  box.classList.toggle("hidden", hide);
  box.previousElementSibling.classList.toggle("hidden", hide);
  if (hide) return;
  const g = nextGen("telegram");
  const t = await call("GET", "/api/telegram");
  if (stale("telegram", g)) return;
  if (!t.Pairing) { tgStop(); tgForget(); } else if (!tgTimer) tgTimer = setInterval(() => { if (view === "keychain") loadTelegram().catch(() => {}); else tgStop(); }, 2000);
  box.replaceChildren(...tgNodes(t));
  tickPair();
}
// The pairing code lives only in this variable: not in storage (it would sit on disk), and a reload loses it.
let tgCode = null;
const tgRemember = (out) => { const m = /^@(\S+) (\d+)$/.exec(out || ""); if (m) tgCode = { bot: m[1], code: m[2] }; };
const tgForget = () => { tgCode = null; };
const tgCodeFor = (t) => (tgCode && tgCode.bot === (t.Bot || "").replace(/^@/, "") ? tgCode.code : "");
function tickPair() {
  document.querySelectorAll(".tgleft").forEach((n) => {
    const s = Math.max(0, Math.round((n._until - Date.now()) / 1000));
    n.textContent = s ? Math.floor(s / 60) + ":" + String(s % 60).padStart(2, "0") + "." : "0:00. Mã đã hết hạn: bắt đầu lại.";
  });
}
setInterval(tickPair, 1000);
function tgNodes(t) {
  const out = [];
  const err = t.LastError ? el("p", "tgerr", friendlyError(t.LastError)) : null;
  const privacy = el("p", "hint", "Nội dung lệnh, tên host và agent sẽ đi qua máy chủ Telegram.");
  if (t.Paired) {
    const head = el("div", "tghead");
    head.append(el("b", null, "@" + t.Bot.replace(/^@/, "")), el("span", "pill ok", "đã kết nối" + (t.User ? " · @" + t.User.replace(/^@/, "") : "")));
    const sw = el("label", "switch");
    const cb = el("input");
    cb.type = "checkbox"; cb.checked = !!t.AllowDestructive;
    cb.setAttribute("role", "switch");
    cb.addEventListener("change", async () => {
      const want = cb.checked;
      cb.disabled = true;
      try {
        const o = await admin("telegram-settings", want ? "destructive-on" : "destructive-off");
        if (o === null) cb.checked = !want; else if (o) ok(o);
      } catch (e) { cb.checked = !want; fail(e); }
      loadTelegram().catch(fail);
    });
    sw.append(cb, el("span", "track"), el("span", null, "Cho phép duyệt lệnh phá hủy qua Telegram"));
    const un = button("Ngắt kết nối", "danger");
    un.addEventListener("click", () => busy(un, async () => {
      if (!(await confirmBox("Ngắt kết nối Telegram?", "Ostiary sẽ xóa token và liên kết tài khoản; yêu cầu duyệt sẽ không còn gửi qua Telegram.", { ok: "Ngắt kết nối", danger: true }))) return;
      const o = await admin("telegram-unpair", "");
      if (o) ok(o);
      loadTelegram().catch(fail);
    }));
    const act = el("div", "tgact");
    act.appendChild(un);
    out.push(head, sw, el("p", "hint", "Khi tắt, lệnh phá hủy và tunnel chỉ được thông báo, không có nút duyệt trên Telegram."), privacy);
    if (err) out.push(err);
    out.push(act);
    return out;
  }
  if (t.Pairing) {
    const bot = t.Bot ? "@" + t.Bot.replace(/^@/, "") : "bot";
    out.push(el("p", null, "Đang chờ ghép nối với " + bot + "…"));
    // The code never comes from the server (agents can read it there): only this tab remembers it.
    const code = tgCodeFor(t);
    if (t.CandID) {
      out.push(el("div", "tgcand", "Tài khoản " + (t.CandUser ? "@" + t.CandUser + " " : "") + "(id " + t.CandID + ") muốn ghép — có phải tài khoản của bạn?"));
      if (t.CandName) out.push(el("p", "hint", "Tên hiển thị: " + t.CandName + " (do người dùng tự đặt, không đáng tin)"));
      out.push(el("p", "hint", "Chỉ xác nhận nếu username và id đúng là của bạn. Tài khoản này sẽ duyệt được yêu cầu của agent."));
      const yes = button("Xác nhận ghép nối", "primary");
      yes.addEventListener("click", () => busy(yes, async () => {
        const o = await admin("telegram-confirm", "");
        if (o) { tgForget(); ok(o); }
        loadTelegram().catch(fail);
      }));
      const act = el("div", "tgact");
      act.appendChild(yes);
      out.push(act);
    } else if (code) {
      const left = el("span", "tgleft");
      left._until = t.PairExpires * 1000;
      out.push(el("div", "tgcode", code.replace(/^(\d{3})(\d+)$/, "$1 $2")));
      const how = el("p", null, "Gửi /pair " + code + " cho " + bot + " (chat riêng). Còn ");
      how.appendChild(left);
      out.push(how);
      tickPair();
    } else {
      out.push(el("p", "hint", "Mã ghép nối không còn hiển thị sau khi tải lại trang. Hãy hủy và bắt đầu lại."));
    }
    {
      const un = button("Hủy ghép nối", "danger");
      un.addEventListener("click", () => busy(un, async () => {
        const o = await admin("telegram-unpair", "");
        if (o) { tgForget(); ok(o); }
        loadTelegram().catch(fail);
      }));
      const act2 = el("div", "tgact");
      act2.appendChild(un);
      out.push(act2);
    }
    out.push(privacy);
    if (err) out.push(err);
    return out;
  }
  out.push(el("p", null, "Duyệt lệnh ngay trên điện thoại. Làm theo 3 bước:"));
  const ol = el("ol", "tgsteps");
  ["Mở @BotFather trong Telegram", "Gõ /newbot và làm theo hướng dẫn", "Dán token bot vào ô bên dưới"].forEach((s) => ol.appendChild(el("li", null, s)));
  out.push(ol);
  const inp = el("input", "input mono");
  inp.type = "password"; inp.autocomplete = "off"; inp.spellcheck = false; inp.placeholder = "123456789:AA…";
  inp.setAttribute("aria-label", "Token bot Telegram");
  const go = button("Kết nối", "primary");
  const row = el("div", "tgrow");
  row.append(inp, go);
  const submit = () => busy(go, async () => {
    const token = inp.value.trim();
    if (!token) { inp.focus(); return; }
    inp.value = "";
    const o = await admin("telegram-pair", "", { beginPass: token });
    if (o) tgRemember(o);
    loadTelegram().catch(fail);
  });
  go.addEventListener("click", submit);
  inp.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); submit(); } });
  out.push(row, privacy);
  if (err) out.push(err);
  return out;
}

// ---- known hosts ----
let khData = [];
async function loadKnownHosts() {
  const g = nextGen("kh");
  const d = await call("GET", "/api/knownhosts");
  if (stale("kh", g)) return;
  khData = d;
  renderKnownHosts();
}
$("khsearch").addEventListener("input", () => renderKnownHosts());
function renderKnownHosts() {
  const box = $("khbox");
  box.replaceChildren();
  const q = $("khsearch").value.trim().toLowerCase();
  const rows = khData.filter((k) => !q || (k.host + " " + k.fingerprint + " " + (k.name || "")).toLowerCase().includes(q));
  if (!rows.length) {
    const e = el("div", "empty");
    e.append(icon("fingerprint", 40), el("h3", null, khData.length ? "Không có mục khớp" : "known_hosts đang trống"), el("p", null, "Host key được ghi lại khi bạn tin một host (màn hình Host hoặc CLI)."));
    box.appendChild(e);
    return;
  }
  const card = el("div", "card");
  const wrap = el("div", "tablewrap");
  const t = el("table", "cards stack");
  const hr = el("tr");
  ["Host", "Loại", "Fingerprint", "Host ostiary", ""].forEach((h) => hr.appendChild(el("th", null, h)));
  t.appendChild(el("thead")).appendChild(hr);
  const tb = el("tbody");
  rows.forEach((k) => {
    const tr = el("tr");
    tr.appendChild(el("td", "mono", k.host));
    const ty = el("td"); ty.appendChild(el("span", "pill accent", k.type.replace(/^ssh-/, ""))); tr.appendChild(ty);
    const fp = el("td", "mono nowrap", shortFp(k.fingerprint));
    fp.title = k.fingerprint;
    fp.appendChild(copyBtn(k.fingerprint, "Sao chép fingerprint"));
    tr.appendChild(fp);
    const nm = el("td");
    if (k.name) nm.appendChild(el("span", "pill ok", k.name)); else nm.appendChild(el("span", "muted", "-"));
    tr.appendChild(nm);
    const act = el("td");
    if (k.name) {
      const b = button("Tin lại host key", "", "shieldcheck");
      b.addEventListener("click", () => busy(b, async () => { const o = await admin("trust", k.name); if (o) { ok(o); loadKnownHosts().catch(fail); } }));
      act.appendChild(b);
    }
    tr.appendChild(act);
    Array.from(tr.children).forEach((c, i) => { c.dataset.label = ["Host", "Loại", "Fingerprint", "Host ostiary", ""][i]; });
    tb.appendChild(tr);
  });
  t.appendChild(tb);
  wrap.appendChild(t);
  card.appendChild(wrap);
  box.appendChild(card);
}

// ---- log & health ----
async function loadChecks() {
  const g = nextGen("checks");
  const checks = await call("GET", "/api/doctor");
  if (stale("checks", g)) return;
  const box = $("checks");
  box.replaceChildren();
  checks.forEach((c) => {
    const d = el("div", "card hcard " + (c.ok ? "ok" : "warn"));
    d.append(icon(c.ok ? "check" : "alert"), el("span", null, checkVi(c.text)));
    box.appendChild(d);
  });
}
$("rehealth").addEventListener("click", (e) => busy(e.currentTarget, loadChecks));

const DECISION_VI = { allow: "tự cho phép", approved: "đã duyệt", denied: "từ chối", forbidden: "cấm", blocked: "chặn", timeout: "hết hạn", error: "lỗi", ask: "hỏi" };
const fmtTime = (iso) => new Date(iso).toLocaleString("vi-VN");
// doctorChecks (internal/cli/human.go) texts; [regexp, replacement]. Unknown text stays as is.
const CHECK_VI = [
  [/^daemon is running$/, "Daemon đang chạy"],
  [/^daemon is not running.*/, "Daemon chưa chạy"],
  [/^daemon status: (.*)$/, "Không đọc được trạng thái daemon: $1"],
  [/^no vault; run 'ostiary init'$/, "Chưa có vault: tạo ở màn hình Hướng dẫn"],
  [/^vault is locked; run 'ostiary unlock'$/, "Vault đang khóa: mở khóa bằng chip vault ở góc trên"],
  [/^vault is unlocked$/, "Vault đã mở khóa"],
  [/^config changed on disk;.*/, "Cấu hình trên đĩa đã đổi: agent bị từ chối cho đến khi bạn đọc lại ở màn hình Host"],
  [/^approvals use OS authentication$/, "Duyệt bằng xác thực của hệ điều hành"],
  [/^approvals use codes from desktop notifications \((.*)\)$/, "Duyệt bằng mã trong thông báo trên máy ($1)"],
  [/^UI on (.*)$/, "Giao diện web chạy tại $1"],
  [/^UI is not running.*/, "Giao diện web chưa chạy"],
  [/^(\w+): ostiary hook installed$/, "$1: hook của Ostiary đã cài"],
  [/^(\w+): ostiary hook not installed; direct ssh is not blocked.*/, "$1: hook của Ostiary chưa cài, nên agent vẫn có thể chạy ssh trực tiếp (cài ở màn hình Hướng dẫn)"],
  [/^desktop notification sent.*/, "Đã gửi thông báo thử: hãy kiểm tra bạn có thấy nó"],
  [/^desktop notifications do not work \((.*?)\):.*/, "Thông báo trên máy không hoạt động ($1): mã duyệt sẽ hiện trong terminal, nên nên dùng chế độ xác thực hệ điều hành"],
  [/^the ostiary service starts before your desktop session.*/, "Dịch vụ Ostiary khởi động trước phiên desktop (unit cũ): cập nhật ở màn hình Hướng dẫn"],
  [/^(.*) has no passphrase: agents running as you can read it$/, "$1 không có passphrase: agent chạy cùng tài khoản của bạn có thể đọc được"],
];
const checkVi = (t) => { for (const [re, to] of CHECK_VI) if (re.test(t)) return t.replace(re, to); return t; };
function decisionPill(d) {
  const cls = { allow: "ok", approved: "ok", denied: "bad", blocked: "bad", error: "bad", forbidden: "forbidden", timeout: "warn", ask: "accent" }[d] || "neutral";
  return el("span", "pill " + cls, DECISION_VI[d] || d);
}
const AUDIT_COLS = ["Thời gian", "#", "Project", "Agent", "Host", "Mức", "Quyết định", "Mã thoát", "Lệnh"];
// ---- sessions:begin (also loaded by internal/ui/testdata/sessions_test.mjs) ----
// Entries arrive newest first. A session is a run of consecutive entries with the same agent and
// project (repo, else cwd) where neighbours are less than 30 minutes apart.
const SESSION_GAP_MS = 30 * 60 * 1000;
const projOf = (e) => e.repo || e.cwd || "";
function groupSessions(entries) {
  const out = [];
  entries.forEach((e) => {
    const g = out[out.length - 1];
    const t = new Date(e.time).getTime();
    if (g && (g.agent || "") === (e.agent || "") && g.proj === projOf(e) && g.oldest - t < SESSION_GAP_MS) {
      g.entries.push(e);
      g.oldest = t;
    } else out.push({ agent: e.agent || "", proj: projOf(e), entries: [e], newest: t, oldest: t });
  });
  return out;
}
// ---- sessions:end ----
let logMode = "session";
try { logMode = localStorage.getItem("ostiary-logview") === "list" ? "list" : "session"; } catch (e) { /* ignore */ }
document.querySelectorAll('input[name="logview"]').forEach((r) => {
  r.checked = r.value === logMode;
  r.addEventListener("change", () => {
    logMode = r.value;
    try { localStorage.setItem("ostiary-logview", logMode); } catch (e) { /* ignore */ }
    renderAudit();
  });
});
const baseName = (p) => p.split(/[\\/]/).filter(Boolean).pop() || p;
function auditRow(e) {
  const tr = el("tr", e.id ? "click" : "");
  const td = (cls, ...kids) => { const t = el("td", cls); kids.forEach((k) => t.append(k)); tr.appendChild(t); return t; };
  td("nowrap", fmtTime(e.time));
  td("nowrap", e.id ? "#" + e.id : "");
  const proj = projOf(e);
  td("nowrap", baseName(proj)).title = proj + (e.repo && e.cwd && e.cwd !== e.repo ? "\ncwd: " + e.cwd : "");
  td("nowrap muted", e.agent || "");
  td("mono", e.host || "");
  td("", e.level ? levelPill(e.level) : "");
  td("", decisionPill(e.decision));
  td(e.exit === undefined ? "" : e.exit === 0 ? "exit0" : "exitn", e.exit === undefined ? "" : String(e.exit));
  const full = e.cmd + (e.note ? " (" + e.note + ")" : "");
  const c = td("cmdcell", full);
  c.title = full;
  if (e.id) {
    tr.tabIndex = 0;
    tr.setAttribute("role", "button");
    tr.setAttribute("aria-label", "Xem output #" + e.id);
    tr.addEventListener("click", () => showOutput(e.id).catch(fail));
    tr.addEventListener("keydown", (ev) => { if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); showOutput(e.id).catch(fail); } });
  }
  Array.from(tr.children).forEach((t, i) => { t.dataset.label = AUDIT_COLS[i]; });
  return tr;
}
const fmtClock = (ms) => new Date(ms).toLocaleTimeString("vi-VN", { hour: "2-digit", minute: "2-digit" });
function sessionRange(g) {
  const sameDay = new Date(g.newest).toDateString() === new Date(g.oldest).toDateString();
  const from = sameDay ? new Date(g.oldest).toLocaleDateString("vi-VN") + " " + fmtClock(g.oldest) : fmtTime(g.oldest);
  return g.newest - g.oldest < 60000 ? from : from + " – " + (sameDay ? fmtClock(g.newest) : fmtTime(g.newest));
}
function sessionHeader(g, rows) {
  const tr = el("tr", "sess");
  const td = el("td");
  td.colSpan = 9;
  const b = el("button", "sessbtn");
  b.type = "button";
  b.setAttribute("aria-expanded", "true");
  const arrow = icon("chevr");
  arrow.classList.add("sesschev");
  const n = (d) => g.entries.filter((e) => e.decision === d).length;
  const badges = el("span", "sessbadges");
  [["denied", "bad", "từ chối"], ["blocked", "bad", "chặn"], ["approved", "ok", "đã duyệt"]].forEach(([d, cls, lab]) => {
    if (n(d)) badges.appendChild(el("span", "pill " + cls, n(d) + " " + lab));
  });
  b.append(arrow, el("b", null, g.agent || "agent"), el("span", "sessproj", g.proj ? baseName(g.proj) : "(không rõ project)"),
    el("span", "muted", sessionRange(g)), el("span", "pill neutral", g.entries.length + " lệnh"), badges);
  if (g.proj) b.title = g.proj;
  b.addEventListener("click", () => {
    const open = b.getAttribute("aria-expanded") !== "true";
    b.setAttribute("aria-expanded", String(open));
    rows.forEach((r) => r.classList.toggle("hidden", !open));
  });
  td.appendChild(b);
  tr.appendChild(td);
  return tr;
}
let auditData = null;
function renderAudit() {
  const r = auditData;
  if (!r) return;
  const frag = document.createDocumentFragment();
  if (logMode === "session") {
    groupSessions(r.entries).forEach((g) => {
      const rows = g.entries.map(auditRow);
      frag.appendChild(sessionHeader(g, rows));
      rows.forEach((x) => frag.appendChild(x));
    });
  } else r.entries.forEach((e) => frag.appendChild(auditRow(e)));
  if (!r.entries.length) {
    const tr = el("tr");
    const t = el("td", "muted", "Không có mục nào");
    t.colSpan = 9;
    tr.appendChild(t);
    frag.appendChild(tr);
  }
  $("auditrows").replaceChildren(frag);
  $("pageinfo").textContent = r.total ? (auditOffset + 1) + "–" + Math.min(auditOffset + PAGE, r.total) + " / " + r.total : "Không có mục nào";
  $("prev").disabled = auditOffset === 0;
  $("next").disabled = auditOffset + PAGE >= r.total;
}
async function loadAudit() {
  const q = new URLSearchParams({ host: $("fhost").value.trim(), project: $("fproject").value.trim(), decision: $("fdecision").value, since: $("fsince").value, limit: PAGE, offset: auditOffset });
  const g = nextGen("audit");
  const r = await call("GET", "/api/audit?" + q);
  if (stale("audit", g)) return;
  auditData = r;
  renderAudit();
}
async function showOutput(id) {
  const l = openLayer("drawer", "Kết quả lệnh #" + id);
  const bar = el("div", "toolbar");
  const sb = el("div", "searchbox grow");
  const grep = el("input", "input");
  grep.placeholder = "Lọc (regexp)";
  grep.setAttribute("aria-label", "Lọc output theo regexp");
  grep.spellcheck = false;
  sb.append(icon("search"), grep);
  const go = button("Lọc", "primary");
  bar.append(sb, go);
  const pre = el("pre", "outpre", "Đang tải…");
  const errLine = el("div", "err");
  errLine.setAttribute("role", "alert");
  l.body.append(bar, errLine, pre);
  let text = "";
  const load = async () => {
    let r;
    try { r = await call("GET", "/api/out/" + id + "?grep=" + encodeURIComponent(grep.value)); } catch (e) { r = null; errLine.textContent = friendlyError(e.message); }
    if (r) errLine.textContent = "";
    text = r ? r.text || "" : ""; // an error is never copyable as output
    pre.textContent = r ? text || "Lệnh không in gì" : "";
  };
  go.addEventListener("click", () => busy(go, load));
  grep.addEventListener("keydown", (e) => { if (e.key === "Enter") go.click(); });
  const cp = button("Sao chép", "", "copy");
  cp.addEventListener("click", () => copyText(text));
  const close = button("Đóng", "primary");
  close.addEventListener("click", l.close);
  l.foot.append(cp, close);
  grep.setAttribute("data-autofocus", "");
  l.focusFirst();
  await load();
}
const reload = () => { auditOffset = 0; loadAudit().catch(fail); };
$("ffilter").addEventListener("click", reload);
["fhost", "fproject", "fsince"].forEach((i) => $(i).addEventListener("keydown", (e) => { if (e.key === "Enter") reload(); }));
$("fdecision").addEventListener("change", reload);
$("prev").addEventListener("click", () => { auditOffset = Math.max(0, auditOffset - PAGE); loadAudit().catch(fail); });
$("next").addEventListener("click", () => { auditOffset += PAGE; loadAudit().catch(fail); });

// ---- overview strip (Duyệt, wide screens only) ----
const wide = matchMedia("(min-width: 860px)");
async function loadSummary() {
  const box = $("overview");
  if (!wide.matches) return;
  const g = nextGen("summary");
  const r = await call("GET", "/api/summary");
  if (stale("summary", g)) return;
  const stat = (n, label, cls) => { const s = el("span", "ovstat " + cls); s.append(el("b", null, n), document.createTextNode(" " + label)); return s; };
  const t = r.today || {};
  const kids = [el("span", "ovlabel", "Hôm nay"),
    stat(t.allow || 0, "tự cho phép", "ok"), stat(t.approved || 0, "đã duyệt", "ok"),
    stat((t.denied || 0) + (t.forbidden || 0) + (t.timeout || 0), "từ chối", "bad"), stat(t.blocked || 0, "chặn", "bad"),
    el("span", "ovsep"),
    stat(r.tunnels, "tunnel đang mở", ""),
    el("span", "ovtext", "Telegram: " + ({ paired: "đã kết nối", pairing: "đang ghép nối" }[r.telegram] || "chưa kết nối"))];
  if (r.lastBlocked) {
    const lb = el("span", "ovlast");
    lb.append(el("span", "muted", "Lệnh bị chặn gần nhất: "), el("code", null, r.lastBlocked.cmd), el("span", "muted", " · " + relTime(r.lastBlocked.time)));
    lb.title = r.lastBlocked.cmd;
    kids.push(lb);
  }
  box.replaceChildren(...kids);
  box.classList.remove("hidden");
}

// ---- live updates ----
async function refresh() {
  try { await loadStatus(); await loadPending(); } catch (e) { fail(e); }
  if (view === "approvals") loadSummary().catch(() => {});
  await setupGate();
  if (view === "setup" && !document.activeElement.matches("input")) loadSetup().catch(fail);
  if (view === "hosts") loadHosts().catch(fail);
  if (view === "keychain" && !document.activeElement.matches("input")) loadKeychain().catch(fail);
}
function conn(good) {
  $("conndot").className = "dot " + (good ? "ok" : "bad");
  $("conntext").textContent = good ? "Đã kết nối" : "Mất kết nối";
}
const es = new EventSource("/events");
let sseErrors = 0;
let esOpened = false;
es.onopen = () => { conn(true); if (upgradeWait) { upgradeWait.close(); upgradeWait = null; } if (esOpened) refresh(); esOpened = true; }; // resync what a drop missed
es.addEventListener("update", () => { sseErrors = 0; conn(true); refresh(); });
let upgradeTimer = 0;
es.onerror = () => { conn(false); if (upgradeWait && !upgradeTimer) upgradeTimer = setTimeout(() => { if (upgradeWait) sessionLost(); }, 4000); /* the new daemon has another port: this tab cannot reconnect */ call("GET", "/api/status").catch(() => {}); /* a 401 here means the session is gone, not the daemon */ if (++sseErrors === 3 && !sessionDead) toast("Mất kết nối tới daemon ostiary", "error"); };
// ---- setup ("Bắt đầu") ----
const AGENT_NAMES = { claude: "Claude Code", codex: "Codex", gemini: "Gemini CLI", antigravity: "Antigravity" };
let setupGated = false;
const initialHash = location.hash;
// Usable = the agent may see it, it has a key or password, and its host key is trusted.
const hostGaps = (n, h) => [!h.agent && "chưa bật 'agent'", !h.key && "chưa gán key hoặc mật khẩu", !hostData.Trusted[n] && "chưa Trust host key"].filter(Boolean);
const usableHosts = () => Object.keys(hostData.Hosts).filter((n) => !hostGaps(n, hostData.Hosts[n]).length);
function setupSteps(r) {
  return [r.VaultReady, usableHosts().length > 0, r.Keys > 0, (r.Agents || []).some((a) => a.Detected && a.Installed), r.Autostart];
}
function updateChip(r) {
  const n = setupSteps(r).filter(Boolean).length;
  const c = $("setupchip");
  c.classList.toggle("hidden", n === 5); // stays while unfinished, even if the guide was skipped (the only way back on narrow screens)
  c.textContent = "Thiết lập " + n + "/5";
}
// First refresh after load: show the checklist when onboarding is unfinished
// (a #req=N or other deep link always wins).
async function setupGate() {
  const first = !setupGated;
  setupGated = true;
  let r;
  try { r = await call("GET", "/api/setup"); } catch (e) { return; }
  hostData = await call("GET", "/api/hosts").catch(() => hostData);
  updateChip(r);
  if (first && !initialHash && (!r.VaultReady || (!r.Skipped && setupSteps(r).some((d) => !d)))) location.hash = "#setup";
}
async function setupAct(b, fn) { // run an action button, then re-render
  await busy(b, async () => { await fn(); });
  await loadSetup().catch(fail);
  refresh();
}
function stepCard(n, o) {
  const c = el("li", "step" + (o.done ? " done" : "") + (o.current ? " current" : "") + (o.optional ? " optional" : "") + (o.warn ? " warn" : ""));
  const ic = el("span", "stepic");
  if (o.done) ic.appendChild(icon("check")); else if (o.warn) ic.textContent = "!"; else ic.textContent = o.optional ? "+" : String(n);
  const body = el("div", "stepbody");
  const head = el("div", "stephead");
  head.appendChild(el("h2", null, o.title));
  if (o.done) head.appendChild(el("span", "pill ok", "Xong"));
  else if (o.warn) head.appendChild(el("span", "pill warn", "Cần cho agent"));
  else if (o.optional) head.appendChild(el("span", "pill", "Tùy chọn"));
  body.append(head, el("p", "muted", o.desc));
  if (o.hint) body.appendChild(el("p", "hint", o.hint));
  if (o.controls && o.controls.length) { const a = el("div", "stepact"); a.append(...o.controls); body.appendChild(a); }
  if (o.extra) body.appendChild(o.extra);
  c.append(ic, body);
  return c;
}
async function passphraseInit() {
  const v = await askForm({
    title: "Dùng passphrase", desc: "Vault được mã hóa bằng passphrase này; bạn nhập lại mỗi lần mở khóa. Ostiary không thể khôi phục nếu bạn quên.", ok: "Tạo vault",
    fields: [{ name: "p1", label: "Passphrase", type: "password", required: true, autocomplete: "new-password" }, { name: "p2", label: "Nhập lại", type: "password", required: true, autocomplete: "new-password" }],
    validate: (v) => (v.p1.length < 8 ? { p1: "Passphrase cần ít nhất 8 ký tự" } : v.p1 !== v.p2 ? { p2: "Hai passphrase không khớp" } : {}),
  });
  if (!v) return;
  return admin("init", "passphrase", { pass: v.p1 });
}
async function loadSetup() {
  await loadStatus();
  const r = await call("GET", "/api/setup");
  hostData = await call("GET", "/api/hosts").catch(() => hostData);
  updateChip(r);
  const box = $("setupbox");
  const ready = r.VaultReady, locked = r.Locked;
  const done = setupSteps(r);
  const n = done.filter(Boolean).length;
  const cur = done.indexOf(false);
  const out = [];

  const head = el("div", "setuphead");
  const bar = el("div", "progress");
  bar.setAttribute("role", "img");
  bar.setAttribute("aria-label", "Đã xong " + n + " trên 5 bước");
  done.forEach((_, i) => bar.appendChild(el("span", i < n ? "on" : ""))); // a count, not a per-step map
  const ht = el("div", "txt");
  ht.append(el("h2", null, n === 5 ? "Mọi thứ đã sẵn sàng" : "Thiết lập Ostiary"), el("p", "muted", n === 5 ? "Cả 5 bước đã xong." : "Làm lần lượt từng bước để agent dùng được SSH an toàn."));
  head.append(ht, el("span", "count5", n + "/5"), bar);

  // 1 vault
  const c1 = [];
  if (!ready) {
    const b = button("Tạo vault", "primary lg");
    b.addEventListener("click", () => setupAct(b, async () => { const o = await admin("init", "keyring"); if (o) ok(o); }));
    const l = button("Dùng passphrase thay vì keyring", "ghost");
    l.addEventListener("click", () => setupAct(l, async () => { const o = await passphraseInit(); if (o) ok(o); }));
    c1.push(b, l);
  } else if (locked) {
    const b = button("Mở khóa", "primary lg", "unlock");
    b.addEventListener("click", () => setupAct(b, toggleVault));
    c1.push(b);
  }
  out.push(stepCard(1, { title: "Tạo vault", desc: ready ? (locked ? "Vault đã có nhưng đang khóa. Mở khóa để tiếp tục." : "Vault lưu private key và mật khẩu, mã hóa trên máy này.") : "Vault là nơi lưu private key và mật khẩu SSH, mã hóa trên máy này.", done: ready, controls: c1 }));

  // 2 host: done only when an agent could really use one
  const c2 = [];
  const off = locked || !ready;
  const hn = Object.keys(hostData.Hosts).sort();
  const okHosts = usableHosts().length > 0;
  let ex2 = null;
  if (r.Hosts <= 0) {
    const b = button("Thêm host", "primary lg", "plus");
    b.disabled = off;
    b.addEventListener("click", () => busy(b, () => openHostDrawer("", null)));
    c2.push(b);
  } else if (!okHosts) {
    ex2 = el("div", "agentrows");
    hn.slice(0, 5).forEach((n) => {
      const h = hostData.Hosts[n];
      const row = el("div", "agentrow");
      row.append(el("b", null, n), el("span", "muted", hostGaps(n, h).join(", ")));
      const ed = button("Sửa host");
      ed.addEventListener("click", () => busy(ed, () => openHostDrawer(n, h)));
      row.appendChild(ed);
      if (!hostData.Trusted[n]) {
        const t = button("Tin host key", "primary");
        t.addEventListener("click", () => setupAct(t, async () => { const o = await admin("trust", n); if (o) ok(o); }));
        row.appendChild(t);
      }
      ex2.appendChild(row);
    });
  }
  out.push(stepCard(2, { title: "Thêm host", desc: "Máy chủ mà agent sẽ SSH tới. Cần ít nhất một host đã bật 'agent', có key hoặc mật khẩu và đã Trust host key.", done: okHosts, controls: c2, extra: ex2, hint: r.Hosts <= 0 && off ? "Cần tạo và mở khóa vault ở bước 1 trước." : "" }));

  // 3 key
  const c3 = [["Tạo key", genKey, "plus"], ["Nhập key", importKey, "upload"], ["Lưu mật khẩu", savePassword, "lock"]].map(([t, f, i]) => {
    const b = button(t, r.Keys > 0 ? "" : "primary", i);
    b.disabled = off;
    b.addEventListener("click", () => setupAct(b, f));
    return b;
  });
  out.push(stepCard(3, { title: "Thêm key hoặc mật khẩu", desc: "Thông tin đăng nhập để Ostiary dùng thay agent; agent không bao giờ thấy chúng.", done: r.Keys > 0, controls: r.Keys > 0 ? [] : c3, hint: off && r.Keys <= 0 ? "Cần tạo và mở khóa vault ở bước 1 trước." : "" }));

  // 4 agents
  const rows = el("div", "agentrows");
  (r.Agents || []).forEach((a) => {
    const row = el("div", "agentrow");
    row.appendChild(el("b", null, AGENT_NAMES[a.Name] || a.Name));
    row.appendChild(el("span", "pill " + (a.Installed ? "ok" : ""), a.Installed ? "Đã cài" : a.Detected ? "Chưa cài" : "Không thấy trên máy"));
    if (a.Detected && !a.Installed) {
      const b = button("Cài", "primary");
      b.addEventListener("click", () => setupAct(b, async () => { const o = await admin("hooks", a.Name); if (o) ok(o); }));
      row.appendChild(b);
    }
    rows.appendChild(row);
  });
  const missing = (r.Agents || []).filter((a) => a.Detected && !a.Installed).map((a) => AGENT_NAMES[a.Name] || a.Name);
  const ex4 = el("div");
  if ((r.Agents || []).length) ex4.appendChild(rows);
  if (missing.length) ex4.appendChild(el("p", "hint", "Chưa cài hook cho " + missing.join(", ") + ": lệnh SSH của agent này chưa đi qua Ostiary."));
  out.push(stepCard(4, { title: "Kết nối AI agent", desc: "Cài hook để lệnh SSH của agent đi qua Ostiary.", done: done[3], extra: ex4.children.length ? ex4 : null }));

  // 5 autostart
  const sw = el("label", "switch");
  const cb = el("input");
  cb.type = "checkbox"; cb.checked = !!r.Autostart;
  cb.setAttribute("role", "switch");
  cb.addEventListener("change", async () => {
    const want = cb.checked;
    cb.disabled = true;
    try {
      const o = await admin("autostart", want ? "on" : "off");
      if (o === null) cb.checked = !want; else if (o) ok(o);
    } catch (e) { cb.checked = !want; fail(e); }
    cb.disabled = false;
    loadSetup().catch(fail);
    refresh();
  });
  sw.append(cb, el("span", "track"), el("span", null, r.Autostart ? "Đang bật" : "Đang tắt"));
  out.push(stepCard(5, { title: "Tự chạy khi đăng nhập", desc: "Ostiary khởi động cùng máy để không bỏ lỡ yêu cầu duyệt.", done: r.Autostart, controls: [sw] }));

  if (r.PolkitMissing) {
    const cmd = "sudo \"$(command -v ostiary)\" install-polkit";
    const cb2 = el("div", "cmdbox");
    cb2.append(el("pre", "cmd", cmd), copyBtn(cmd, "Sao chép lệnh"));
    const ex = el("div");
    ex.append(cb2, el("p", "muted", "rồi khởi động lại Ostiary."));
    out.push(stepCard(6, { title: "Duyệt bằng mật khẩu máy", desc: "Để duyệt bằng hộp thoại mật khẩu của hệ điều hành thay vì mã, chạy một lần trong terminal:", optional: true, extra: ex }));
  }
  if (r.CLIHint) { // informational: agents cannot find `ostiary` without it
    const cb3 = el("div", "cmdbox");
    cb3.append(el("pre", "cmd", r.CLIHint), copyBtn(r.CLIHint, "Sao chép lệnh"));
    const ex = el("div");
    ex.append(cb3, el("p", "muted", "Nếu /usr/local/bin chưa có, chạy `sudo mkdir -p /usr/local/bin` trước."));
    out.push(stepCard(7, { title: "Lệnh ostiary cho agent", desc: "App macOS không đặt lệnh ostiary vào PATH, nên agent (skill, MCP, hook) sẽ báo không tìm thấy lệnh. Chạy một lần trong terminal:", warn: true, extra: ex }));
  }
  const first = out.findIndex((_, i) => i < 5 && !done[i]);
  if (first >= 0) out[first].classList.add("current");

  const list = el("ol", "steps");
  list.append(...out);
  const foot = el("div", "setupfoot");
  if (n === 5) {
    const p = el("div", "card success");
    p.appendChild(icon("shieldcheck"));
    p.appendChild(el("p", null, "Xong! Agent giờ dùng được các host bạn bật 'agent'."));
    const g = button("Về màn Duyệt", "primary lg");
    g.addEventListener("click", () => { location.hash = "#approvals"; });
    p.appendChild(g);
    foot.appendChild(p);
  } else {
    if (r.VaultReady) {
      const h = button("Ẩn hướng dẫn", "ghost");
      h.addEventListener("click", () => busy(h, async () => { await call("POST", "/api/setup/skip", { skip: true }); location.hash = "#approvals"; await setupGate(); }));
      foot.appendChild(h);
    }
  }
  box.replaceChildren(head, list, foot);
}
$("opensetup").addEventListener("click", () => busy($("opensetup"), async () => { await call("POST", "/api/setup/skip", { skip: false }); location.hash = "#setup"; }));
$("setupchip").addEventListener("click", () => { location.hash = "#setup"; });

function route() { // #req=N focuses a request; #hosts, #keychain... deep-link a view
  const h = location.hash.slice(1);
  showView(Object.hasOwn(VIEWS, h) ? h : "approvals");
  if (h.startsWith("req=")) loadPending().catch(fail);
}
window.addEventListener("hashchange", route);
route();
refresh();
