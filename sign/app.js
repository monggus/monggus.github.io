// 서결 서명 페이지. 문서는 이 브라우저에서만 복호화된다. 열쇠(#k=)는 서버로 보내지 않는다.
// 문서 내용과 이름은 믿을 수 없는 입력으로 다룬다: DOM 에는 textContent 로만 넣는다.
// pdf.js 는 필요할 때 불러온다. 오래된 브라우저에서 실패해도 안내를 보여 줄 수 있게 한다.
let pdfjs = null;
async function loadPdf() {
  if (pdfjs) return pdfjs;
  try {
    if (!Promise.withResolvers) {
      Promise.withResolvers = () => { let resolve, reject; const promise = new Promise((a, b) => { resolve = a; reject = b; }); return { promise, resolve, reject }; };
    }
    pdfjs = await import("./pdf.min.mjs");
    pdfjs.GlobalWorkerOptions.workerSrc = "./pdf.worker.min.mjs";
    return pdfjs;
  } catch { throw new Problem("unsupported"); }
}

const API = "https://tajkcrgxwevbjfrhupal.supabase.co/functions/v1/seogyeol";
const $ = (id) => document.getElementById(id);
const utf8 = new TextEncoder();

// 새 형식: #비밀(16바이트). 예전 형식: #t=토큰&k=열쇠. 이미 보낸 링크가 있어 둘 다 받는다.
// 명단 개인 링크: #공유비밀.사람.코드. 누르면 입력 없이 본인 줄로 간다.
const rawFragment = location.hash.slice(1);
const personal = /^([A-Za-z0-9_-]{22})\.([A-Za-z0-9_-]{22})\.(\d{6})$/.exec(rawFragment);
const fragment = personal ? personal[1] : rawFragment;
const params = new URLSearchParams(fragment);
const legacy = params.has("t");
const keyText = params.get("k") ?? "";
let token = params.get("t") ?? "";
let linkSecret = null, accessCode = "", proof = null;

let cryptoKey, envelopeId, signerId, manifest, docHash, manifestRev = 0, rosterMode = false;
let isRoster = false;       // 명단 문서: 명단 표는 보여 주지 않고 안내와 서명만 받는다
let isVote = false;         // 의결서: 문서를 확인한 뒤 가결·부결을 고르고 서명한다
let pendingName = null;     // 빈 줄에 쓸 이름. 명단에 없는 분이 입력한 이름
let mine = [];              // 내 칸. {spec, text, image(base64), el}
let mineFor = null;         // mine 을 만든 서명자. 사람이 바뀌면 다시 만든다
let docUrl = null, docReady = null, expiresAt = null;
const state = { focus: null };
const readManifest = async (sealed) => JSON.parse(new TextDecoder().decode(await decrypt(fromB64(sealed), `manifest:${envelopeId}`)));
function node(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text != null) e.textContent = text;
  return e;
}

// MARK: 암호

const fromB64 = (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
function toB64(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i += 0x8000) out += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(out);
}
const b64url = (bytes) => toB64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

/** 앱(RemoteCrypto)과 같은 계산: 비밀 하나에서 용도별 값을 따로 뽑아 토큰을 아는 서버가 열쇠를 못 만들게 한다 */
async function derive(info) {
  const base = await crypto.subtle.importKey("raw", linkSecret, "HKDF", false, ["deriveBits"]);
  return new Uint8Array(await crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: utf8.encode("seogyeol-link-v1"), info: utf8.encode(info) }, base, 256));
}

const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");

async function decrypt(bytes, aad) {
  return new Uint8Array(await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: bytes.subarray(0, 12), additionalData: utf8.encode(aad) }, cryptoKey, bytes.subarray(12)));
}
async function encrypt(bytes, aad) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: utf8.encode(aad) }, cryptoKey, bytes));
  const out = new Uint8Array(12 + ct.length);
  out.set(iv); out.set(ct, 12);
  return out;
}

async function api(body) {
  let res;
  try {
    res = await fetch(API, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ ...body, token, ...(proof ? { proof } : {}), ...(rosterMode && signerId ? { signer_id: signerId } : {}) }) });
  } catch { throw new Problem("network"); }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Problem(data.error ?? "server_error", data.left);
  return data;
}

class Problem extends Error { constructor(code, left) { super(code); this.code = code; this.left = left; } }

const MESSAGES = {
  not_found: ["링크를 찾을 수 없습니다", "보낸 사람에게 다시 요청해 주십시오."],
  bad_link: ["링크가 올바르지 않습니다", "링크 전체가 복사되었는지 확인해 주십시오."],
  expired: ["서명 기한이 지났습니다", "보낸 사람에게 다시 요청해 주십시오."],
  cancelled: ["보낸 사람이 취소한 문서입니다", "더 이상 서명할 수 없습니다."],
  declined: ["서명이 중단된 문서입니다", "서명자 중 한 명이 거절했습니다."],
  code_required: ["담당자에게 문의해 주십시오", "이 명단은 보안코드가 있어야 서명할 수 있습니다."],
  code_locked: ["코드 입력 오류로 잠겼습니다", "보낸 사람에게 잠금 해제를 요청해 주십시오."],
  unsupported: ["이 브라우저에서는 열 수 없습니다", "운영체제나 브라우저를 업데이트한 뒤 다시 열어 주십시오."],
  removed: ["서명 대상에서 제외되었습니다", "자세한 내용은 보낸 사람에게 문의해 주십시오."],
  changed: ["문서 설정이 변경되었습니다", "이 링크를 다시 열어 서명해 주십시오."],
  already_signed: ["이미 서명했습니다", "같은 링크로 다시 서명할 수 없습니다."],
  completed: ["서명이 종료된 문서입니다", "더 이상 서명을 받지 않습니다."],
  waiting: ["앞 순서 서명을 기다리고 있습니다", "앞 서명자가 완료한 뒤 다시 열어 주십시오."],
  network: ["연결할 수 없습니다", "인터넷 연결을 확인한 뒤 다시 열어 주십시오."],
  tampered: ["문서를 신뢰할 수 없습니다", "보낸 문서와 다릅니다. 서명하지 말고 보낸 사람에게 알려 주십시오."],
  server_error: ["일시적인 문제가 발생했습니다", "잠시 후 다시 시도해 주십시오."],
};

// 상태 표시용 선 아이콘. 이모지는 공적인 문서에 가벼워 보여 쓰지 않는다.
const ICONS = {
  check: ["M20 6 9 17l-5-5"],
  clock: ["M12 7v5l3 2", "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18"],
  alert: ["M12 9v4", "M12 17h.01", "M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0"],
  list: ["M9 6h12", "M9 12h12", "M9 18h12", "M4 6h.01", "M4 12h.01", "M4 18h.01"],
  lock: ["M7 11V7a5 5 0 0 1 10 0v4", "M5 11h14v10H5z"],
  stop: ["M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18", "M5.6 5.6l12.8 12.8"],
};

function iconNode(name) {
  const NS = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(NS, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("class", `mark ${name}`);
  svg.setAttribute("aria-hidden", "true");
  for (const d of ICONS[name]) {
    const p = document.createElementNS(NS, "path");
    p.setAttribute("d", d);
    svg.append(p);
  }
  return svg;
}

function notice(mark, title, text) {
  $("pages").hidden = true; $("bar").hidden = true; $("intro").hidden = true; $("form").hidden = true;
  const box = $("notice");
  box.hidden = false;
  box.classList.remove("entry");
  box.replaceChildren();
  const m = iconNode(mark);
  const h = document.createElement("h1"); h.textContent = title;
  const p = document.createElement("p"); p.textContent = text;
  box.append(m, h, p);
  return box;
}
const showProblem = (code) => { const [t, p] = MESSAGES[code] ?? MESSAGES.server_error; notice(code === "waiting" ? "clock" : "alert", t, p); };

// MARK: 시작

async function start() {
  try {
    if (legacy) {
      if (!token || !keyText) return showProblem("bad_link");
      // 잘린 열쇠는 다시 눌러도 소용없으니 서버 문제처럼 안내하지 않는다
      try { cryptoKey = await crypto.subtle.importKey("raw", fromB64(keyText), "AES-GCM", false, ["encrypt", "decrypt"]); }
      catch { return showProblem("bad_link"); }
    } else {
      if (!/^[A-Za-z0-9_-]{22}$/.test(fragment)) return showProblem("bad_link");
      linkSecret = fromB64(fragment);
      token = b64url(await derive("token"));
    }
    await openEnvelope();
  } catch (e) {
    showProblem(e instanceof Problem ? e.code : e.name === "OperationError" ? "bad_link" : "server_error");
  }
}

/** 보안코드 입력. 틀린 횟수는 서버가 센다. */
function askCode(message) {
  const box = notice("lock", "보안코드를 입력해 주십시오", message ?? "보낸 사람에게 별도로 받은 6자리 코드입니다.");
  const input = document.createElement("input");
  input.type = "text"; input.inputMode = "numeric"; input.autocomplete = "off";
  input.className = "code-input"; input.setAttribute("aria-label", "보안코드");
  const go = document.createElement("button");
  go.type = "button"; go.className = "primary"; go.textContent = "확인"; go.disabled = true;
  input.addEventListener("input", () => { input.value = input.value.replace(/\D/g, "").slice(0, 6); go.disabled = input.value.length !== 6; });
  const submit = async () => {
    if (go.disabled) return;
    go.disabled = true;
    accessCode = input.value;
    try {
      proof = b64url(await derive(`proof|${accessCode}`));
      await openEnvelope();
    } catch (e) {
      showProblem(e instanceof Problem ? e.code : "server_error");
    }
  };
  go.addEventListener("click", submit);
  input.addEventListener("keydown", (e) => { if (e.key === "Enter") submit(); });
  box.append(input, go);
  input.focus();
}

async function openEnvelope() {
  let opened;
  try {
    opened = await api({ action: "open" });
  } catch (e) {
    if (e instanceof Problem && e.code === "code_required") return askCode();
    if (e instanceof Problem && e.code === "code_wrong") return askCode(`코드가 일치하지 않습니다. ${e.left}회 더 틀리면 잠깁니다.`);
    throw e;
  }
  try {
    if (opened.state === "waiting") return showProblem("waiting");
    envelopeId = opened.envelope_id; signerId = opened.signer_id; manifestRev = opened.rev ?? 0;
    if (opened.can_decline === false) { $("decline").hidden = true; isRoster = true; }
    if (!legacy) {
      // 서버가 내준 감싼 열쇠를 링크 비밀로 푼다. 서버는 이 열쇠를 만들 수 없다.
      const wrap = await crypto.subtle.importKey("raw", await derive(`wrap|${accessCode}`), "AES-GCM", false, ["decrypt"]);
      const sealed = fromB64(opened.wrapped_key);
      const raw = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: sealed.subarray(0, 12), additionalData: utf8.encode(`wrap:${envelopeId}:${signerId ?? "group"}`) }, wrap, sealed.subarray(12));
      cryptoKey = await crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
    }
    manifest = await readManifest(opened.manifest);
    document.title = `${manifest.title} · 서결`;
    isVote = manifest.kind === "vote";
    if (isVote) $("decline").hidden = true;    // 반대는 부결로 표시한다
    if (opened.state === "roster") return showRoster(opened);
    if (opened.state === "signed") return showSigned(opened.signed_at, opened.final_url);
    expiresAt = opened.expires_at;
    docUrl = opened.doc_url;
    if (isRoster) return showForm();           // 본인 링크로 온 명단: 표 없이 바로 서명
    showIntro();
  } catch (e) {
    showProblem(e instanceof Problem ? e.code : e.name === "OperationError" ? "bad_link" : "server_error");
  }
}

/** 명단 공유 링크: 이름(보안코드를 건 명단은 코드까지)을 넣으면 본인 줄로 간다. 다른 사람의 이름과 서명 여부는 보여 주지 않는다. */
function showRoster(opened) {
  rosterMode = true; isRoster = true;
  if (opened.final_url) return showSigned(null, opened.final_url, false, true);
  $("decline").hidden = true;
  const coded = opened.coded === true;
  const box = notice("list", manifest.title, coded
    ? `${manifest.from}님의 참석 확인 요청입니다. 이름과 보안코드를 입력해 주십시오.`
    : `${manifest.from}님의 참석 확인 요청입니다. 이름을 입력해 주십시오.`);
  const brand = document.createElement("img");
  brand.src = "./icon-180.png"; brand.alt = ""; brand.className = "brand-mark";
  box.firstChild.replaceWith(brand);
  box.classList.add("entry");    // 키보드가 올라와도 로고가 밀려나지 않게 위쪽 여백을 줄인다
  const field = (label, numeric) => {
    const input = document.createElement("input");
    input.type = "text"; input.className = "entry-input"; input.setAttribute("aria-label", label); input.placeholder = label;
    if (numeric) { input.inputMode = "numeric"; input.autocomplete = "one-time-code"; input.maxLength = 6; }
    else { input.autocomplete = "name"; input.maxLength = 40; }
    return input;
  };
  const nameInput = field("이름", false);
  const codeInput = coded ? field("보안코드", true) : null;
  const go = document.createElement("button");
  go.type = "button"; go.className = "primary"; go.textContent = "확인"; go.disabled = true;
  const info = document.createElement("p"); info.className = "entry-info"; info.setAttribute("role", "status");
  const extra = document.createElement("div");
  const ready = () => nameInput.value.trim().length > 0 && (!coded || codeInput.value.length === 6);
  const refresh = () => { go.disabled = !ready(); extra.replaceChildren(); info.textContent = ""; };
  const enter = async (fresh, id, typed) => {
    signerId = id; pendingName = typed;
    box.replaceChildren();
    const spin = document.createElement("div"); spin.className = "spinner"; box.append(spin);
    try {
      // 명단이 바뀌었을 수 있으니 방금 받은 최신 칸으로 서명한다
      manifest = await readManifest(fresh.manifest);
      manifestRev = fresh.rev ?? 0;
      docUrl = fresh.doc_url; expiresAt = fresh.expires_at;
      showForm();
    } catch (e) { showProblem(e instanceof Problem ? e.code : "server_error"); }
  };
  const norm = (t) => t.normalize("NFC").replace(/\s+/g, "").toLowerCase();
  const NOT_MATCHED = coded ? "이름 또는 보안코드가 일치하지 않습니다." : "명단에서 찾을 수 없습니다. 보낸 사람에게 문의해 주십시오.";
  /** 이름이 같은 사람이 있을 수 있어 차례로 확인한다 */
  const tryCode = async (people) => {
    let last = null;
    for (const person of people) {
      signerId = person.id;
      proof = b64url(await derive(`proof|${person.id}|${codeInput.value}`));
      try { return { person, fresh: await api({ action: "open" }) }; }
      catch (e) {
        signerId = null; proof = null;
        if (!(e instanceof Problem) || (e.code !== "code_wrong" && e.code !== "code_locked")) throw e;
        last = e;
      }
    }
    if (last?.code === "code_locked") info.textContent = "입력 오류가 많아 잠겼습니다. 담당자에게 문의해 주십시오.";
    else info.textContent = last?.left ? `${NOT_MATCHED} ${last.left}회 더 틀리면 잠깁니다.` : NOT_MATCHED;
    // 틀린 코드를 지우고 바로 다시 입력하게 한다
    codeInput.value = "";
    codeInput.focus();
    return null;
  };
  const check = async () => {
    if (!ready()) return;
    go.disabled = true; extra.replaceChildren(); info.textContent = "";
    try {
      const fresh = await api({ action: "open" });
      const latest = await readManifest(fresh.manifest);
      const status = new Map(fresh.signers.map((p) => [p.id, p.status]));
      const typed = nameInput.value.trim();
      const same = latest.signers.filter((p) => !p.blank && status.has(p.id) && norm(p.name) === norm(typed));
      if (coded) {
        // 코드가 맞기 전에는 그 이름이 있는지, 서명했는지 알려 주지 않는다
        if (!same.length) { info.textContent = NOT_MATCHED; return; }
        const free = same.filter((p) => status.get(p.id) !== "signed");
        const done = same.filter((p) => status.get(p.id) === "signed");
        const passed = await tryCode([...free, ...done]);
        if (!passed) return;
        if (status.get(passed.person.id) === "signed") {
          signerId = null; proof = null;
          info.textContent = "이미 서명하셨습니다.";
          return;
        }
        return await enter(passed.fresh, passed.person.id, null);
      }
      const free = same.find((p) => status.get(p.id) !== "signed");
      if (free) { signerId = free.id; return await enter(fresh, free.id, null); }
      if (same.length) { info.textContent = "이미 서명된 이름입니다."; return; }
      // 같은 QR 을 여러 명이 동시에 열어도 부딪히지 않게 남은 빈 줄 중 하나를 무작위로 고른다
      const blanks = latest.signers.filter((p) => p.blank && status.has(p.id) && status.get(p.id) !== "signed");
      if (!blanks.length) { info.textContent = NOT_MATCHED; return; }
      info.textContent = "명단에 없는 이름입니다. 이 이름으로 서명하시겠습니까?";
      const yes = document.createElement("button");
      yes.type = "button"; yes.className = "ghost"; yes.textContent = "이 이름으로 서명";
      yes.addEventListener("click", () => enter(fresh, blanks[Math.floor(Math.random() * blanks.length)].id, typed));
      extra.append(yes);
    } catch (e) { showProblem(e instanceof Problem ? e.code : "server_error"); }
    finally { go.disabled = !ready(); }
  };
  nameInput.addEventListener("input", refresh);
  codeInput?.addEventListener("input", () => { codeInput.value = codeInput.value.replace(/\D/g, "").slice(0, 6); refresh(); });
  for (const input of [nameInput, codeInput]) input?.addEventListener("keydown", (e) => { if (e.key === "Enter" && !e.isComposing) check(); });
  go.addEventListener("click", check);
  if (manifest.note) box.append(node("p", "note", manifest.note));
  box.append(nameInput);
  if (codeInput) box.append(codeInput);
  box.append(go, info, extra);
  nameInput.focus();
  if (personal && coded) openPersonal();

  /** 문자로 받은 링크. 잘못됐으면 입력 화면을 그대로 두고 안내한다. */
  async function openPersonal() {
    const hex = [...fromB64(personal[2])].map((b) => b.toString(16).padStart(2, "0")).join("");
    const id = `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
    box.hidden = true;
    try {
      signerId = id;
      proof = b64url(await derive(`proof|${id}|${personal[3]}`));
      const fresh = await api({ action: "open" });
      const mine = fresh.signers.find((p) => p.id === id);
      if (mine?.status === "signed") {
        signerId = null; proof = null;
        box.hidden = false;
        notice("check", "이미 서명하셨습니다", "감사합니다. 더 하실 일은 없습니다.");
        return;
      }
      box.hidden = false;
      await enter(fresh, id, null);
    } catch (e) {
      signerId = null; proof = null;
      box.hidden = false;
      if (e instanceof Problem && !["code_wrong", "code_locked", "not_found"].includes(e.code)) return showProblem(e.code);
      info.textContent = e instanceof Problem && e.code === "code_locked"
        ? "입력 오류가 많아 잠겼습니다. 담당자에게 문의해 주십시오."
        : "링크가 변경되었습니다. 이름과 보안코드를 입력해 주십시오.";
    }
  }
}

async function fetchBytes(url) {
  let res;
  try { res = await fetch(url); } catch { throw new Problem("network"); }
  if (!res.ok) throw new Problem("not_found");
  return new Uint8Array(await res.arrayBuffer());
}

/** 내 칸을 준비한다. 이름·날짜처럼 알 수 있는 값은 미리 채운다. */
function ensureMine() {
  if (mineFor === signerId) return;
  mineFor = signerId;
  const me = manifest.signers.find((s) => s.id === signerId);
  const today = new Date();
  const todayText = `${today.getFullYear()}년 ${today.getMonth() + 1}월 ${today.getDate()}일`;
  mine = manifest.fields.filter((f) => f.signer === signerId).map((spec) => ({
    spec,
    image: null,
    // 빈 줄은 이름을 직접 적는다
    text: spec.kind === "name" ? (me?.blank ? pendingName : me?.name) : spec.kind === "email" ? (me?.email || null) : spec.kind === "date" ? todayText : null,
    el: null,
  }));
}

const myName = () => { const me = manifest.signers.find((s) => s.id === signerId); return (me?.blank ? pendingName : me?.name) ?? ""; };

/** 문서를 받아 복호화하고, 보낸 문서와 같은지 확인한다 */
async function loadDocument() {
  const pdfBytes = await decrypt(await fetchBytes(docUrl), `doc:${envelopeId}`);
  docHash = hex(await crypto.subtle.digest("SHA-256", pdfBytes));
  if (docHash !== manifest.doc_sha256) throw new Problem("tampered");
  // pdf.js 는 받은 버퍼를 워커로 넘기므로 복사본을 준다
  const lib = await loadPdf();
  return lib.getDocument({
    data: pdfBytes.slice(), isEvalSupported: false, cMapUrl: "./cmaps/", cMapPacked: true, standardFontDataUrl: "./standard_fonts/",
  }).promise;
}

function showOnly(id) {
  for (const part of ["intro", "pages", "form", "notice"]) $(part).hidden = part !== id;
  $("bar").hidden = id !== "pages";
  window.scrollTo(0, 0);
}

// MARK: 안내

/** 첫 화면: 누가 무엇을 요청했는지 먼저 보여 준다. 그동안 문서를 뒤에서 받아 둔다. */
function showIntro() {
  ensureMine();
  docReady = loadDocument();
  docReady.catch(() => {});     // 누르기 전의 실패는 눌렀을 때 안내한다
  const box = $("intro");
  box.replaceChildren();
  const brand = node("img", "hero-mark"); brand.src = "./icon-180.png"; brand.alt = "";
  const card = node("dl", "card facts");
  const row = (label, value) => { if (value) card.append(node("dt", null, label), node("dd", null, value)); };
  row(isVote ? "안건" : "문서", manifest.title);
  row(isVote ? "위원" : "받는 분", myName() && `${myName()}님`);
  if (expiresAt) { const d = new Date(expiresAt); row("기한", `${d.getFullYear()}년 ${d.getMonth() + 1}월 ${d.getDate()}일까지`); }
  const steps = node("ol", "steps");
  for (const t of isVote ? ["안건 확인", "의결·서명", "완료"] : ["문서 확인", "서명", "완료"]) steps.append(node("li", null, t));
  const go = node("button", "primary", isVote ? "안건 확인하기" : "문서 확인하기");
  go.type = "button";
  go.addEventListener("click", async () => {
    go.disabled = true; go.textContent = "문서를 여는 중입니다";
    try { await showDocument(await docReady); }
    catch (e) { showProblem(e instanceof Problem ? e.code : "server_error"); }
  });
  box.append(brand, node("h1", null, `${manifest.from}님이 ${isVote ? "의결" : "서명"}을 요청했습니다`), card);
  if (manifest.note) box.append(node("p", "note", manifest.note));
  box.append(steps, go);
  $("top").hidden = true;
  showOnly("intro");
}

// MARK: 문서

async function showDocument(doc) {
  $("title").textContent = manifest.title;
  $("from").textContent = `${manifest.from}님의 ${isVote ? "의결" : "서명"} 요청`;
  $("who").textContent = myName() ? `${myName()}님` : "";
  $("top").hidden = false;
  showOnly("pages");
  if (!$("pages").childElementCount) {
    if (isVote) {
      // 다른 위원의 의결서는 보여 주지 않는다. 본인 것과 안건만 보인다.
      const others = new Set(manifest.fields.filter((f) => f.signer !== signerId).map((f) => f.page));
      const own = new Set(mine.map((f) => f.spec.page));
      await layoutPages(doc, $("pages"), (p) => own.has(p) || !others.has(p), false);
    } else {
      await layoutPages(doc, $("pages"), () => true, true);
    }
  }
  refreshBar();
  if (isVote) return;
  // 서명할 곳이 뒤쪽 쪽에 있어도 바로 찾게 첫 칸으로 데려간다
  const first = mine.find((f) => !satisfied(f));
  if (first) focusField(first);
}

async function layoutPages(doc, host, wanted, withFields) {
  const painter = new IntersectionObserver((entries) => {
    for (const e of entries) if (e.isIntersecting) { painter.unobserve(e.target); e.target.paint(); }
  }, { rootMargin: "600px" });

  for (let n = 1; n <= doc.numPages; n++) {
    if (!wanted(n - 1)) continue;
    const page = await doc.getPage(n);
    const base = page.getViewport({ scale: 1 });   // 회전과 크롭을 반영한 보이는 크기
    const box = document.createElement("div");
    box.className = "page";
    box.style.aspectRatio = `${base.width} / ${base.height}`;
    box.style.width = "100%";
    box.style.maxWidth = `${Math.max(base.width * 1.5, 420)}px`;
    const canvas = document.createElement("canvas");
    box.append(canvas);
    box.paint = async () => {
      const width = Math.min(box.clientWidth * Math.max(window.devicePixelRatio || 1, 2), 2200);
      const viewport = page.getViewport({ scale: width / base.width });
      canvas.width = Math.round(viewport.width);
      canvas.height = Math.round(viewport.height);
      await page.render({ canvasContext: canvas.getContext("2d"), viewport }).promise;
    };
    if (withFields) for (const f of mine.filter((m) => m.spec.page === n - 1)) box.append(makeField(f));
    host.append(box);
    painter.observe(box);
  }
}

function makeField(f) {
  const el = document.createElement("button");
  el.type = "button";
  el.className = `field ${f.spec.kind}`;
  el.style.left = `${f.spec.x * 100}%`;
  el.style.top = `${f.spec.y * 100}%`;
  el.style.width = `${f.spec.w * 100}%`;
  el.style.height = `${f.spec.h * 100}%`;
  el.addEventListener("click", () => openInput(f));
  f.el = el;
  paintField(f);
  return el;
}

const fieldTitle = (spec) => spec.label || KIND[spec.kind];
const KIND = { signature: "서명", initials: "이니셜", stamp: "도장", name: "이름", date: "날짜", email: "이메일", text: "글자", checkbox: "체크" };
const isImage = (k) => k === "signature" || k === "initials" || k === "stamp";
const filled = (f) => isImage(f.spec.kind) ? !!f.image : f.spec.kind === "checkbox" ? f.text === "true" : !!f.text;
const satisfied = (f) => filled(f) || !f.spec.required;

function paintField(f) {
  const el = f.el;
  el.replaceChildren();
  el.classList.toggle("filled", filled(f));
  el.classList.toggle("focus", state.focus === f);
  el.setAttribute("aria-label", `${fieldTitle(f.spec)}${f.spec.required ? "" : "(선택)"}${filled(f) ? ", 입력됨" : ", 비어 있음"}`);
  if (f.spec.kind === "checkbox") {
    el.textContent = f.text === "true" ? "✓" : "";
  } else if (isImage(f.spec.kind) && f.image) {
    const img = document.createElement("img");
    img.alt = "";
    img.src = `data:image/png;base64,${f.image}`;
    el.append(img);
  } else if (f.text) {
    const v = document.createElement("span"); v.className = "value"; v.textContent = f.text;
    el.append(v);
  } else {
    const l = document.createElement("span"); l.className = "label"; l.textContent = fieldTitle(f.spec) + (f.spec.required ? "" : "(선택)");
    el.append(l);
  }
}

function refreshBar() {
  if (isVote) {
    $("progress").textContent = "";
    $("next").hidden = false; $("next").textContent = "의결하기";
    $("finish").hidden = true; $("consent-text").hidden = true;
    return;
  }
  const left = mine.filter((f) => !satisfied(f));
  $("progress").textContent = `${mine.length - left.length}/${mine.length}칸`;
  $("next").hidden = left.length === 0;
  if (left.length) {
    // 다음에 할 일을 버튼에 적는다
    const next = left.includes(state.focus) ? state.focus : left[0];
    const what = next.spec.kind === "signature" ? "서명하기" : `${fieldTitle(next.spec)} 입력하기`;
    $("next").textContent = left.length > 1 ? `${what} · ${left.length}곳 남음` : what;
  }
  $("finish").hidden = left.length > 0;
  $("consent-text").hidden = left.length > 0;
}

function focusField(f) {
  const before = state.focus;
  state.focus = f;
  if (before) paintField(before);
  if (f) { paintField(f); f.el.scrollIntoView({ behavior: "smooth", block: "center" }); }
}

$("next").addEventListener("click", () => {
  if (isVote) return showForm();
  const left = mine.filter((f) => !satisfied(f));
  if (!left.length) return refreshBar();
  // 한 번 누르면 다음 빈 칸으로 가서 바로 입력을 연다. 눌러야 할 곳을 찾아 헤매지 않게 한다.
  openInput(left.includes(state.focus) ? state.focus : left[0]);
});

// MARK: 입력

const dialog = $("input");
let commit = null;

function openInput(f) {
  focusField(f);
  if (f.spec.kind === "checkbox") {
    f.text = f.text === "true" ? "false" : "true";
    paintField(f); refreshBar();
    return;
  }
  const body = $("input-body");
  body.replaceChildren();
  $("input-title").textContent = fieldTitle(f.spec);
  $("input-clear").hidden = true;
  $("input-ok").disabled = false;
  if (f.spec.kind === "stamp") commit = stampInput(f, body);
  else if (isImage(f.spec.kind)) commit = padInput(f, body);
  else commit = textInput(f, body);
  dialog.showModal();
  dialog.scrollTop = 0;
}

function textInput(f, body) {
  const input = document.createElement("input");
  input.type = f.spec.kind === "email" ? "email" : "text";
  input.maxLength = 200;
  input.value = f.text ?? "";
  body.append(input);
  setTimeout(() => input.focus(), 50);
  return () => { f.text = input.value.trim() || null; };
}

/** 서명 필기구. 앱(SignPen)과 이름을 맞춘다. 고른 것은 이 브라우저에만 기억한다. */
const PENS = [
  { id: "fountain", label: "만년필" },
  { id: "ballpoint", label: "볼펜" },
  { id: "felt", label: "사인펜" },
];
function savedPen() {
  try { const v = localStorage.getItem("seogyeol.pen"); if (PENS.some((p) => p.id === v)) return v; } catch {}
  return "fountain";
}

/** 한 획을 그린다. 점은 [x, y, 시각, 필압]. */
function drawStroke(c, s, scale) {
  const pts = s.pts;
  c.strokeStyle = "#111"; c.fillStyle = "#111"; c.lineCap = "round"; c.lineJoin = "round";
  if (pts.length === 1) {
    const r = (s.pen === "ballpoint" ? 1.2 : s.pen === "felt" ? 2.6 : 2) * scale;
    c.beginPath(); c.arc(pts[0][0], pts[0][1], r, 0, Math.PI * 2); c.fill();
    return;
  }
  if (s.pen !== "fountain") {
    c.lineWidth = (s.pen === "ballpoint" ? 2.2 : 5) * scale;
    c.beginPath();
    pts.forEach(([x, y], i) => {
      if (i === 0) c.moveTo(x, y);
      else { const [a, b] = pts[i - 1]; c.quadraticCurveTo(a, b, (a + x) / 2, (b + y) / 2); }
    });
    c.stroke();
    return;
  }
  // 만년필: 느리게 그을수록, 펜촉 각도(45°)와 엇갈릴수록 굵어진다. 굵기는 이웃과 섞어 매끄럽게 잇는다.
  const widths = pts.map((p, i) => {
    if (i === 0) return 3 * scale;
    const [x0, y0, t0] = pts[i - 1], [x1, y1, t1] = p;
    const dist = Math.hypot(x1 - x0, y1 - y0);
    const speed = dist / Math.max(t1 - t0, 1) / scale;           // 화면 pt/ms
    const nib = 0.55 + 0.45 * Math.abs(Math.sin(Math.atan2(y1 - y0, x1 - x0) - Math.PI / 4));
    const press = p[3] > 0 && p[3] !== 0.5 ? 0.6 + p[3] : 1;      // 손가락은 0.5 로 와서 무시한다
    return Math.min(7, Math.max(1.4, (5.2 - speed * 2.2) * nib * press)) * scale;
  });
  const smooth = widths.map((w, i) => (widths[Math.max(0, i - 1)] + w * 2 + widths[Math.min(widths.length - 1, i + 1)]) / 4);
  for (let i = 1; i < pts.length; i++) {
    const [a, b] = pts[i - 1], [x, y] = pts[i];
    const pa = i > 1 ? [(pts[i - 2][0] + a) / 2, (pts[i - 2][1] + b) / 2] : [a, b];
    c.lineWidth = smooth[i];
    c.beginPath(); c.moveTo(pa[0], pa[1]); c.quadraticCurveTo(a, b, (a + x) / 2, (b + y) / 2); c.stroke();
  }
}

/** 서명 그림판. 대화상자와 간편 서명 화면이 함께 쓴다. */
function makePad(onChange) {
  let pen = savedPen();
  const pens = document.createElement("div");
  pens.className = "pens"; pens.setAttribute("role", "radiogroup"); pens.setAttribute("aria-label", "필기구");
  for (const p of PENS) {
    const b = document.createElement("button");
    b.type = "button"; b.textContent = p.label; b.dataset.pen = p.id;
    b.setAttribute("role", "radio");
    b.addEventListener("click", () => {
      pen = p.id;
      try { localStorage.setItem("seogyeol.pen", pen); } catch {}
      for (const other of pens.children) other.setAttribute("aria-checked", String(other.dataset.pen === pen));
    });
    b.setAttribute("aria-checked", String(p.id === pen));
    pens.append(b);
  }
  const pad = document.createElement("canvas");
  pad.className = "pad";
  pad.setAttribute("role", "img");
  pad.setAttribute("aria-label", "여기에 서명해 주십시오");
  const ctx = pad.getContext("2d");
  let scale = 1, strokes = [], current = null;

  const size = () => {
    if (!pad.clientWidth) return;
    scale = window.devicePixelRatio || 1;
    pad.width = pad.clientWidth * scale; pad.height = pad.clientHeight * scale;
    redraw();
  };
  const redraw = () => { ctx.clearRect(0, 0, pad.width, pad.height); strokes.forEach((s) => drawStroke(ctx, s, scale)); };
  const at = (e) => { const r = pad.getBoundingClientRect(); return [(e.clientX - r.left) * scale, (e.clientY - r.top) * scale, e.timeStamp, e.pressure ?? 0]; };

  pad.addEventListener("pointerdown", (e) => {
    // 화면에 나타나기 전에 만들어졌거나 폭이 바뀌었으면 그리기 전에 크기를 맞춘다
    if (!strokes.length && pad.width !== Math.round(pad.clientWidth * (window.devicePixelRatio || 1))) size();
    pad.setPointerCapture(e.pointerId); current = { pen, pts: [at(e)] }; strokes.push(current); redraw(); onChange();
  });
  // 그리는 손짓을 브라우저가 글자 선택·길게 누르기로도 받으면, 그 뒤의 첫 누름이 선택을 푸는 데 쓰여 버튼이 반응하지 않는다
  pad.addEventListener("touchstart", (e) => e.preventDefault(), { passive: false });
  pad.addEventListener("pointermove", (e) => { if (current) { current.pts.push(at(e)); redraw(); } });
  const up = () => { current = null; onChange(); };
  pad.addEventListener("pointerup", up);
  pad.addEventListener("pointercancel", up);
  requestAnimationFrame(size);

  return {
    nodes: [pens, pad],
    isEmpty: () => strokes.length === 0,
    clear: () => { strokes = []; redraw(); onChange(); },
    /** 그린 곳만 잘라 투명 PNG 로 만든다 */
    png: () => {
      const all = strokes.flatMap((s) => s.pts);
      const xs = all.map((p) => p[0]), ys = all.map((p) => p[1]);
      const m = 10 * scale;
      const x0 = Math.max(0, Math.min(...xs) - m), y0 = Math.max(0, Math.min(...ys) - m);
      const x1 = Math.min(pad.width, Math.max(...xs) + m), y1 = Math.min(pad.height, Math.max(...ys) + m);
      const out = document.createElement("canvas");
      out.width = Math.max(1, x1 - x0); out.height = Math.max(1, y1 - y0);
      const c = out.getContext("2d");
      c.translate(-x0, -y0);
      strokes.forEach((s) => drawStroke(c, s, scale));
      return out.toDataURL("image/png").split(",")[1];
    },
  };
}

function padInput(f, body) {
  const pad = makePad(() => { $("input-ok").disabled = pad.isEmpty(); });
  const hint = document.createElement("p");
  hint.className = "hint";
  hint.textContent = "손가락이나 마우스로 서명해 주십시오.";
  body.append(...pad.nodes, hint);
  const clear = $("input-clear");
  clear.hidden = false;
  clear.onclick = pad.clear;
  $("input-ok").disabled = true;
  return () => { f.image = pad.png(); };
}

/** 이름으로 도장 모양을 만든다(앱의 StampMaker 와 같은 배치: 오른쪽 위부터 세로로) */
function drawStamp(canvas, name) {
  const side = 600;
  canvas.width = canvas.height = side;
  const c = canvas.getContext("2d");
  c.clearRect(0, 0, side, side);
  const chars = [...name.trim()];
  if (!chars.length) return false;
  const cells = chars.length === 3 ? [...chars, "인"] : chars;
  const columns = cells.length <= 2 ? 1 : Math.ceil(cells.length / 2);
  const rows = Math.ceil(cells.length / columns);
  const ink = "#c21f1c";
  c.strokeStyle = ink; c.lineWidth = 24;
  c.beginPath(); c.arc(side / 2, side / 2, side / 2 - 30, 0, Math.PI * 2); c.stroke();
  const area = 408, cw = area / columns, ch = area / rows;
  c.fillStyle = ink; c.textAlign = "center"; c.textBaseline = "middle";
  c.font = `700 ${Math.min(cw, ch) * .92}px "Apple SD Gothic Neo", "Noto Serif KR", "Malgun Gothic", serif`;
  cells.forEach((ch1, i) => {
    const col = columns - 1 - Math.floor(i / rows), row = i % rows;
    c.fillText(ch1, 96 + cw * (col + .5), 96 + ch * (row + .5));
  });
  return true;
}

function stampInput(f, body) {
  const me = manifest.signers.find((s) => s.id === signerId);
  const input = document.createElement("input");
  input.type = "text"; input.maxLength = 8; input.value = pendingName ?? me?.name ?? ""; input.placeholder = "도장에 새길 이름";
  input.setAttribute("aria-label", "도장에 새길 이름");
  const preview = document.createElement("canvas");
  preview.className = "stamp-preview";
  const hint = document.createElement("p");
  hint.className = "hint";
  hint.textContent = "이름으로 만든 도장 이미지이며, 등록 인감이 아닙니다.";
  body.append(input, preview, hint);
  const sync = () => { const ok = drawStamp(preview, input.value); if (dialog.open) $("input-ok").disabled = !ok; };
  input.addEventListener("input", sync);
  sync();
  return () => { f.image = preview.toDataURL("image/png").split(",")[1]; };
}

$("input-ok").addEventListener("click", () => {
  if ($("input-ok").disabled) return;
  commit?.(); dialog.close(); paintField(state.focus); refreshBar();
  const next = mine.find((f) => !satisfied(f));
  if (next) focusField(next);
});
// 글자 칸에서 키보드의 완료·이동을 누르면 입력이 사라지지 않고 넣기로 처리한다
$("input-form").addEventListener("submit", (e) => { e.preventDefault(); $("input-ok").click(); });
$("input-cancel").addEventListener("click", () => dialog.close());

// MARK: 제출

const fieldShape = (f) => [f.id, f.page, f.x, f.y, f.w, f.h, f.kind, f.required].join("|");

/**
 * 보던 사이 보낸 사람이 명단이나 칸을 고쳤을 때. 내 칸이 그대로이면 사람이 다시 할 일이 없으니 새 판으로 조용히 다시 보낸다.
 * 내 칸이 바뀌었으면 false: 바뀐 칸을 보고 다시 서명해야 한다.
 */
async function catchUp() {
  const fresh = await api({ action: "open" });
  if (!fresh.manifest) return false;
  const latest = await readManifest(fresh.manifest);
  const shape = (m) => m.fields.filter((f) => f.signer === signerId).map(fieldShape).sort().join("\n");
  if (!shape(latest) || shape(latest) !== shape(manifest)) return false;
  manifest = latest;
  manifestRev = fresh.rev ?? 0;
  return true;
}

/** 빈 줄을 동시에 고른 사람이 먼저 서명했으면, 다시 그리게 하지 않고 남은 다른 빈 줄로 옮긴다 */
async function moveToAnotherBlank() {
  if (!manifest.signers.find((p) => p.id === signerId)?.blank) return false;
  const fresh = await api({ action: "open" });
  if (!fresh.signers) return false;
  const latest = await readManifest(fresh.manifest);
  const left = new Set(fresh.signers.filter((s) => s.status !== "signed").map((s) => s.id));
  const key = (spec) => `${spec.kind}|${spec.label ?? ""}|${spec.required}`;
  const wanted = mine.map((f) => key(f.spec)).sort().join("\n");
  for (const person of latest.signers.filter((p) => p.blank && left.has(p.id) && p.id !== signerId)) {
    const specs = latest.fields.filter((f) => f.signer === person.id);
    if (specs.map(key).sort().join("\n") !== wanted) continue;
    for (const f of mine) f.spec = specs.splice(specs.findIndex((s) => key(s) === key(f.spec)), 1)[0];
    signerId = person.id;
    manifest = latest;
    manifestRev = fresh.rev ?? 0;
    return true;
  }
  return false;
}

const CONSENT = "문서를 읽었고, 전자적으로 서명하는 데 동의합니다. 서명 시각과 IP·브라우저 정보가 기록에 남습니다.";

$("finish").addEventListener("click", () => {
  if (mine.some((f) => !satisfied(f))) return;
  submit($("finish"));
});

/** 누르는 것이 곧 동의다. 동의 문구는 버튼 바로 위에 보이고, 서명과 함께 기록된다. */
async function submit(button) {
  const label = button.textContent;
  button.disabled = true; button.textContent = "보내는 중…";
  try {
    // 칸 id 와 서명자가 바뀔 수 있어 보낼 때마다 새로 봉한다
    const send = async () => {
      const payload = {
        v: 1, doc_sha256: docHash, consent: CONSENT, signed_at_client: new Date().toISOString(),
        fields: mine.map((f) => ({ id: f.spec.id, text: isImage(f.spec.kind) ? null : f.text, image: f.image })),
      };
      const sealed = await encrypt(utf8.encode(JSON.stringify(payload)), `result:${envelopeId}:${signerId}`);
      return api({ action: "submit", consent: true, doc_hash: docHash, result: toB64(sealed), rev: manifestRev });
    };
    let done;
    for (let tries = 0; !done; tries++) {
      try {
        done = await send();
      } catch (e) {
        const again = tries < 4 && e instanceof Problem &&
          (e.code === "changed" ? await catchUp() : e.code === "already_signed" && rosterMode ? await moveToAnotherBlank() : false);
        if (!again) throw e;
      }
    }
    showSigned(done.signed_at, null, rosterMode);
  } catch (e) {
    const code = e instanceof Problem ? e.code : "server_error";
    if (code === "network" || code === "server_error" || code === "code_locked") {
      // 입력을 잃지 않고 다시 시도할 수 있게 둔다
      button.disabled = false; button.textContent = label;
      alert(code === "code_locked"
        ? "링크가 잠겼습니다. 보낸 사람에게 잠금 해제를 요청한 뒤 다시 눌러 주십시오. 입력 내용은 유지됩니다."
        : "전송하지 못했습니다. 입력 내용은 유지되니 연결을 확인하고 다시 눌러 주십시오.");
    } else if (code === "already_signed" && rosterMode) {
      // 빈 줄은 여러 사람이 동시에 고를 수 있다. 막다른 안내 대신 처음으로 돌아갈 길을 준다.
      const box = notice("alert", "이미 서명된 줄입니다", "처음부터 다시 진행해 주십시오.");
      const b = document.createElement("button");
      b.type = "button"; b.className = "primary"; b.textContent = "다시 열기";
      b.addEventListener("click", () => location.reload());
      box.append(b);
      $("top").hidden = true;
    } else showProblem(code);
  }
}

// MARK: 간편 서명
// 명단과 의결서는 문서 위의 칸을 찾아 누르게 하지 않는다. 필요한 것만 한 화면에 모아 받고, 값은 보낸 사람의 문서 칸에 들어간다.

function showForm() {
  ensureMine();
  if (!docHash) docHash = manifest.doc_sha256;   // 명단은 표를 받지 않는다. 설명서에 든 원본 해시로 어느 문서에 서명하는지 남긴다.
  const host = $("form");
  host.replaceChildren();
  const name = myName();
  const checks = [];      // 채워지지 않았으면 [그 자리의 요소, 안내]를 돌려준다
  const info = node("p", "form-info"); info.setAttribute("role", "status");

  if (isVote) {
    $("top").hidden = false;
  } else {
    $("top").hidden = true;
    const brand = node("img", "hero-mark"); brand.src = "./icon-180.png"; brand.alt = "";
    host.append(brand, node("h1", null, manifest.title), node("p", "lead", `${manifest.from}님의 참석 확인 요청`));
    if (manifest.note) host.append(node("p", "note", manifest.note));
    const extra = materialPages();
    if (extra.length) host.append(materialButton(extra));
  }

  const card = node("section", "card");
  if (name) card.append(node("h2", null, `${name}님`));
  card.append(node("p", "lead", isVote ? "의견을 선택하고 서명해 주십시오." : "서명하시면 참석 명단에 기록됩니다."));

  const choices = mine.filter((f) => f.spec.choice);
  if (choices.length) {
    const group = node("div", "choices"); group.setAttribute("role", "radiogroup"); group.setAttribute("aria-label", "의결");
    for (const f of choices) {
      const b = node("button", null, fieldTitle(f.spec));
      b.type = "button"; b.setAttribute("role", "radio"); b.setAttribute("aria-checked", String(f.text === "true"));
      b.addEventListener("click", () => {
        for (const other of choices) other.text = other === f ? "true" : "false";
        [...group.children].forEach((c, i) => c.setAttribute("aria-checked", String(choices[i] === f)));
        info.textContent = "";
      });
      group.append(b);
    }
    card.append(group);
    checks.push(() => (choices.some((f) => f.text === "true") ? null : [group, "의견을 선택해 주십시오."]));
  }

  for (const f of mine) {
    if (f.spec.choice) continue;
    const title = fieldTitle(f.spec) + (f.spec.required ? "" : "(선택)");
    if (f.spec.kind === "checkbox") {
      const row = node("label", "check-row");
      const box = document.createElement("input"); box.type = "checkbox"; box.checked = f.text === "true";
      box.addEventListener("change", () => { f.text = box.checked ? "true" : "false"; });
      row.append(box, node("span", null, title));
      card.append(row);
      checks.push(() => (satisfied(f) ? null : [row, `${fieldTitle(f.spec)} 항목을 확인해 주십시오.`]));
    } else if (f.spec.kind === "stamp") {
      const block = node("div", "form-field");
      block.append(node("span", "form-label", title));
      const commit = stampInput(f, block);
      card.append(block);
      checks.push(() => { if (block.querySelector("input").value.trim()) commit(); else f.image = null; return satisfied(f) ? null : [block, "도장에 새길 이름을 입력해 주십시오."]; });
    } else if (isImage(f.spec.kind)) {
      const block = node("div", "form-field");
      const head = node("div", "form-head");
      const clear = node("button", "link", "지우기"); clear.type = "button"; clear.hidden = true;
      head.append(node("span", "form-label", title), clear);
      const pad = makePad(() => { clear.hidden = pad.isEmpty(); info.textContent = ""; });
      clear.addEventListener("click", pad.clear);
      block.append(head, ...pad.nodes);
      card.append(block);
      checks.push(() => { f.image = pad.isEmpty() ? null : pad.png(); return satisfied(f) ? null : [block, `${fieldTitle(f.spec)}을 그려 주십시오.`]; });
    } else if (f.spec.kind === "date" || (f.text && f.spec.kind !== "text")) {
      // 날짜와 이미 아는 이름·이메일은 묻지 않는다
    } else {
      const block = node("label", "form-field");
      const input = document.createElement("input");
      input.type = f.spec.kind === "email" ? "email" : "text"; input.maxLength = 200; input.value = f.text ?? "";
      input.setAttribute("aria-label", fieldTitle(f.spec));
      if (f.spec.kind === "name") input.autocomplete = "name";
      block.append(node("span", "form-label", title), input);
      card.append(block);
      checks.push(() => { f.text = input.value.trim() || null; return satisfied(f) ? null : [block, `${fieldTitle(f.spec)} 항목을 입력해 주십시오.`]; });
    }
  }
  host.append(card);

  const go = node("button", "primary", isVote ? "동의하고 제출" : "동의하고 서명 완료");
  go.type = "button";
  go.addEventListener("click", () => {
    let missing;
    try { missing = checks.map((c) => c()).find(Boolean); }
    catch (e) { info.textContent = "입력을 확인하지 못했습니다. 서명을 지우고 다시 그려 주십시오."; console.error(e); return; }
    if (missing) {
      info.textContent = missing[1];
      missing[0].scrollIntoView({ behavior: "smooth", block: "center" });
      return;
    }
    info.textContent = "";
    submit(go);
  });
  host.append(node("p", "consent-text", CONSENT), info, go);
  if (isVote) {
    const back = node("button", "link", "문서 다시 보기"); back.type = "button";
    back.addEventListener("click", () => { showOnly("pages"); });
    host.append(back);
  }
  showOnly("form");
}

/** 명단에 함께 붙인 회의 자료. 칸이 하나도 없는 쪽만 해당하고, 명단 표가 있는 쪽은 보여 주지 않는다. */
function materialPages() {
  if (!Number.isInteger(manifest.pages) || !docUrl) return [];
  const used = new Set(manifest.fields.map((f) => f.page));
  return [...Array(manifest.pages).keys()].filter((p) => !used.has(p));
}

function materialButton(pages) {
  const wrap = node("div", "material");
  const b = node("button", "ghost", `회의 자료 보기 · ${pages.length}쪽`); b.type = "button";
  b.addEventListener("click", async () => {
    b.disabled = true; b.textContent = "자료를 여는 중입니다";
    try {
      const doc = await loadDocument();
      b.remove();
      await layoutPages(doc, wrap, (p) => pages.includes(p), false);
    } catch (e) {
      b.disabled = false; b.textContent = "회의 자료를 열지 못했습니다. 다시 시도";
    }
  });
  wrap.append(b);
  return wrap;
}

function showSigned(at, finalUrl, offerNext = false, rosterDone = false) {
  $("top").hidden = true;
  const when = at ? new Date(at).toLocaleString("ko-KR") : "";
  const voted = isVote ? mine.find((f) => f.spec.choice && f.text === "true") : null;
  // 명단이 끝난 뒤 공유 링크를 연 사람은 서명했는지 알 수 없다. 서명을 마쳤다고 말하지 않는다.
  const title = rosterDone ? "완성된 명단입니다" : isVote ? "의결서가 제출되었습니다" : isRoster ? "참석 서명이 완료되었습니다" : "서명이 완료되었습니다";
  const box = notice("check", title, rosterDone
    ? "서명이 종료된 문서입니다. 완성본을 내려받을 수 있습니다."
    : finalUrl
    ? "모든 서명이 완료되었습니다. 완성본을 내려받아 보관해 주십시오."
    : isVote
    ? `${voted ? `'${fieldTitle(voted.spec)}' 의견으로 ` : ""}${when}에 기록되었습니다. 이 창은 닫으셔도 됩니다.`
    : isRoster
    ? `${when}에 기록되었습니다. 이 창은 닫으셔도 됩니다.`
    : `${when}에 기록되었습니다. 모든 서명이 완료되면 이 링크에서 완성본을 받을 수 있습니다.`);
  if (finalUrl) {
    const b = document.createElement("button");
    b.type = "button"; b.className = "primary"; b.textContent = "완성본 내려받기";
    b.addEventListener("click", () => downloadFinal(finalUrl, b));
    box.append(b);
  }
  if (offerNext) {
    const b = document.createElement("button");
    b.type = "button"; b.className = "ghost"; b.textContent = "이 기기로 다른 사람도 서명하기";
    b.addEventListener("click", () => location.reload());
    box.append(b);
  }
}

async function downloadFinal(url, button) {
  button.disabled = true;
  try {
    const pdf = await decrypt(await fetchBytes(url), `final:${envelopeId}`);
    const hash = hex(await crypto.subtle.digest("SHA-256", pdf));
    const link = document.createElement("a");
    link.href = URL.createObjectURL(new Blob([pdf], { type: "application/pdf" }));
    link.download = `${manifest.title.replace(/[\\/:*?"<>|]/g, "-")}_서명완료.pdf`;
    document.body.append(link);
    link.click();
    link.remove();
    button.parentElement.querySelector(".download-info")?.remove();
    const info = document.createElement("div");
    info.className = "download-info";
    const hint = document.createElement("p");
    hint.textContent = "파일이 받아지지 않으면 Safari나 Chrome에서 열어 주십시오.";
    const c = document.createElement("code");
    c.textContent = `SHA-256 ${hash}`;
    info.append(hint, c);
    button.after(info);
  } catch (e) {
    alert("내려받지 못했습니다. 페이지를 다시 열어 주십시오.");
  } finally { button.disabled = false; }
}

// MARK: 거절

$("decline").addEventListener("click", () => $("decline-dialog").showModal());
$("decline-cancel").addEventListener("click", () => $("decline-dialog").close());
$("decline-ok").addEventListener("click", async () => {
  $("decline-dialog").close();
  try {
    const reason = $("decline-reason").value.trim();
    const sealed = reason ? toB64(await encrypt(utf8.encode(reason), `decline:${envelopeId}:${signerId}`)) : null;
    await api({ action: "decline", reason: sealed });
    notice("stop", "서명을 거절했습니다", "보낸 사람에게 전달됩니다.");
    $("top").hidden = true;
  } catch (e) { showProblem(e instanceof Problem ? e.code : "server_error"); }
});

// 링크가 모두 같은 주소에 # 뒤만 달라, 다른 링크를 붙여 넣어도 새로 읽지 않는다
addEventListener("hashchange", () => location.reload());

start();
