"use strict";
const $ = s => document.querySelector(s);
let csrf = "", files = [], folders = [], filter = "all", folder = "",
    view = "library", selecting = false, selected = new Set(),
    lbIndex = 0, query = "";

const fmtSize = n => {
  if (n < 1024) return n + " بايت";
  const u = ["KB","MB","GB","TB"]; let i = -1;
  do { n /= 1024; i++; } while (n >= 1024 && i < u.length - 1);
  return n.toFixed(n >= 100 ? 0 : 1) + " " + u[i];
};
const fmtDur = s => s ? Math.floor(s/60) + ":" + String(Math.floor(s%60)).padStart(2,"0") : "";
const fmtDate = ts => new Date(ts*1000).toLocaleDateString("ar-IQ",
  {weekday:"long", day:"numeric", month:"long", year:"numeric"});
const esc = s => s.replace(/[&<>"']/g, c =>
  ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));

function toast(msg){
  const t = $("#toast"); t.textContent = msg; t.hidden = false;
  clearTimeout(t._h); t._h = setTimeout(() => t.hidden = true, 3400);
}
async function api(path, opts = {}){
  const r = await fetch(path, {headers: {"X-CSRF": csrf,
    ...(opts.body ? {"Content-Type":"application/json"} : {})}, ...opts});
  if (r.status === 401) { showPin(); throw new Error("auth"); }
  return r;
}

/* ---------------- PIN ---------------- */
function showPin(){
  $("#app").hidden = true; $("#pin-screen").hidden = false;
  setTimeout(() => $("#pin-input").focus(), 60);
}
$("#pin-form").addEventListener("submit", async e => {
  e.preventDefault();
  const pin = $("#pin-input").value.trim();
  const r = await fetch("/api/login", {method:"POST",
    headers:{"Content-Type":"application/json"}, body: JSON.stringify({pin})});
  const data = await r.json().catch(() => ({}));
  if (r.ok){ csrf = data.csrf;
    document.querySelector(".pin-card").classList.add("unlocking");
    setTimeout(enterApp, 480); }
  else if (r.status === 429)
    $("#pin-error").textContent = "محاولات هواي — انتظر ربع ساعة وارجع.";
  else { const card = document.querySelector(".pin-card");
    card.classList.remove("shake"); void card.offsetWidth;
    card.classList.add("shake");
    $("#pin-error").textContent =
    "الرمز غلط" + (data.left != null ? `، بقى ${data.left} محاولات` : ""); }
  $("#pin-input").value = "";
});

/* ---------------- APP ---------------- */
async function enterApp(){
  $("#pin-screen").hidden = true; $("#app").hidden = false;
  history.replaceState(null, "", "/");   // drop the device token from URL
  requestAnimationFrame(syncPills);
  loadFiles().then(syncPills);
}
async function loadStats(){
  try{ const s = await api("/api/stats");
    $("#storage-line").textContent =
      `${s.files} ملف • ${fmtSize(s.bytes)} • بلا حدود ∞`;
  }catch(e){}
}
async function loadFiles(){
  if (!files.length){
    try {
      const cached = JSON.parse(localStorage.getItem("rd-files") || "null");
      if (cached && view !== "trash"){
        files = cached.files || []; folders = cached.folders || [];
        renderFolders(); renderGallery();
      }
    } catch (e) {}
  }
  const path = view === "trash" ? "/api/trash"
    : `/api/files?filter=${filter}&q=${encodeURIComponent(query)}`;
  const data = await (await api(path)).json();
  files = data.files || [];
  if (data.folders) folders = data.folders;
  if (view !== "trash" && !query && filter === "all"){
    try { localStorage.setItem("rd-files",
      JSON.stringify({files, folders})); } catch (e) {}
  }
  renderFolders(); renderGallery();
}
function renderFolders(){
  const wrap = $("#folder-chips");
  const show = view !== "trash" && folders.length > 0;
  wrap.hidden = !show;
  if (!show) return;
  wrap.innerHTML = `<button data-f="" class="${folder===""?"on":""}">كل الألبومات</button>` +
    folders.map(f => `<button data-f="${esc(f)}" class="${folder===f?"on":""}">${esc(f)}</button>`).join("");
  wrap.querySelectorAll("button").forEach(b => b.onclick = () => {
    folder = b.dataset.f; renderFolders(); renderGallery();
  });
  $("#folder-list").innerHTML = folders.map(f => `<option value="${esc(f)}">`).join("");
}
function visibleFiles(){
  return folder ? files.filter(f => f.folder === folder) : files;
}
function tileHTML(f, i = 0){
  const sel = selected.has(f.id) ? " selected" : "";
  let face;
  if (f.thumb)
    face = `<img loading="lazy" decoding="async" src="/api/file/${f.id}/thumb" alt="">`;
  else
    face = `<div class="file-face">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M7 3h7l4 4v14a1 1 0 0 1-1 1H7a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1Z"/><path d="M14 3v4h4"/></svg>
      <span>${esc(f.name)}</span><small>${fmtSize(f.size)}</small></div>`;
  const badge = !f.verified ? `<span class="badge">دا يتوثّق…</span>`
    : f.kind === "video"
    ? `<span class="badge">▶ ${fmtDur(f.duration)}</span>` : "";
  return `<button class="tile${sel}" style="--i:${Math.min(i,18)}" data-id="${f.id}" aria-label="${esc(f.name)}">
    ${face}${badge}<span class="check">✓</span></button>`;
}
function renderGallery(){
  const list = visibleFiles();
  const g = $("#gallery");
  $("#empty").hidden = list.length > 0;
  if (!list.length){ g.innerHTML = ""; return; }
  let html = "", lastDay = "", ti = 0;
  for (const f of list){
    const day = fmtDate(f.created_at);
    if (day !== lastDay){
      if (lastDay) html += "</div>";
      html += `<h2 class="date-head">${esc(day)}</h2><div class="grid">`;
      lastDay = day;
    }
    html += tileHTML(f, ti++);
  }
  g.innerHTML = html + "</div>";
  g.querySelectorAll(".tile img").forEach(img => {
    if (img.complete && img.naturalWidth) img.classList.add("loaded");
    else img.addEventListener("load", () => img.classList.add("loaded"));
  });
  g.querySelectorAll(".tile").forEach(t => t.onclick = () => {
    const id = +t.dataset.id;
    if (selecting){
      selected.has(id) ? selected.delete(id) : selected.add(id);
      t.classList.toggle("selected", selected.has(id));
      updateSelectionBar();
    } else if (view === "trash"){
      if (confirm("استرجاع هذا الملف من المهملات؟")) restoreFile(id);
    } else openLightbox(list.findIndex(f => f.id === id));
  });
}

/* ---------------- sliding pills ---------------- */
function movePill(pill, btn){
  if (!pill || !btn) return;
  pill.style.width = btn.offsetWidth + "px";
  pill.style.left = btn.offsetLeft + "px";
}
function syncPills(){
  movePill($("#seg-pill"), $("#segmented button.on"));
  movePill($("#tab-pill"), $("#tabbar button.on"));
}
addEventListener("resize", syncPills);

/* ---------------- filters / search / tabs ---------------- */
$("#segmented").querySelectorAll("button").forEach(b => b.onclick = () => {
  filter = b.dataset.filter;
  $("#segmented").querySelectorAll("button")
    .forEach(x => x.classList.toggle("on", x === b));
  syncPills(); loadFiles();
});
let searchTimer;
$("#search").addEventListener("input", e => {
  clearTimeout(searchTimer);
  searchTimer = setTimeout(() => { query = e.target.value.trim(); loadFiles(); }, 280);
});
$("#tabbar").querySelectorAll("button").forEach(b => b.onclick = () => {
  const v = b.dataset.view;
  if (v === "upload") return openSheet();
  view = v === "trash" ? "trash" : "library";
  $("#tabbar").querySelectorAll("button")
    .forEach(x => x.classList.toggle("on", x === b));
  syncPills();
  $("#view-title").textContent =
    v === "trash" ? "المهملات" : v === "albums" ? "الألبومات" : "مكتبتي";
  $("#segmented").style.display = v === "trash" ? "none" : "";
  if (v === "albums" && folders.length) folder = folders[0];
  if (v === "library") folder = "";
  loadFiles();
});

/* ---------------- selection ---------------- */
function setSelecting(on){
  selecting = on; selected.clear();
  document.body.classList.toggle("selecting", on);
  $("#select-btn").textContent = on ? "إلغاء" : "تحديد";
  updateSelectionBar(); renderGallery();
}
function updateSelectionBar(){
  $("#selection-bar").hidden = !(selecting && selected.size);
  $("#selection-count").textContent = `${selected.size} محدد`;
}
$("#select-btn").onclick = () => setSelecting(!selecting);
$("#sel-cancel").onclick = () => setSelecting(false);
$("#sel-delete").onclick = async () => {
  if (!confirm(`حذف ${selected.size} ملف؟ يبقن بالمهملات ٣٠ يوم.`)) return;
  const batch = await api("/api/files/batch", {method:"POST",
    body: JSON.stringify({action:"delete", ids:[...selected]})});
  if (!batch.ok)  // older server: per-file loop
    for (const id of selected)
      await api(`/api/file/${id}/delete`, {method:"POST", body:"{}"});
  toast("انحذفن — يبقن بالمهملات ٣٠ يوم");
  setSelecting(false); loadStats(); loadFiles();
};
$("#sel-download").onclick = () => {
  [...selected].forEach((id, i) =>
    setTimeout(() => { location.href = `/api/file/${id}/download`; }, i * 600));
};

/* ---------------- lightbox ---------------- */
function openLightbox(i){
  lbIndex = i; $("#lightbox").hidden = false;
  document.body.style.overflow = "hidden"; showLb(0);
  const tile = document.querySelector(
    `.tile[data-id="${visibleFiles()[i].id}"]`);
  const media = $("#lb-stage img, #lb-stage video");
  if (tile && media && media.animate){
    const r = tile.getBoundingClientRect();
    media.animate([
      {transform: `translate(${r.left + r.width/2 - innerWidth/2}px,` +
        `${r.top + r.height/2 - innerHeight/2}px) scale(${r.width/innerWidth})`,
       borderRadius: "18px", opacity: .55},
      {transform: "none", borderRadius: "0", opacity: 1}
    ], {duration: 460, easing: "cubic-bezier(.22,1,.36,1)"});
  }
}
function closeLightbox(){
  $("#lightbox").hidden = true; $("#lb-stage").innerHTML = "";
  document.body.style.overflow = "";
}
function showLb(dir = 0){
  const list = visibleFiles(), f = list[lbIndex];
  if (!f) return closeLightbox();
  $("#lb-counter").textContent = `${lbIndex + 1} / ${list.length}`;
  $("#lb-meta").innerHTML =
    `<b>${esc(f.name)}</b><small>${fmtSize(f.size)} · ${fmtDate(f.created_at)}` +
    `${f.verified ? " · موثّق ✓" : " · غير موثّق"}</small>`;
  const stage = $("#lb-stage");
  if (f.kind === "photo"){
    // Sharp immediately: the 1600px preview is generated at upload
    // and served from local disk; the original swaps in when it has
    // fully arrived (and only if the browser can decode it, e.g.
    // HEIC outside Safari keeps the preview instead of breaking).
    stage.innerHTML = `<img src="/api/file/${f.id}/thumb?w=1600" alt="${esc(f.name)}">`;
    const img = stage.querySelector("img"), full = new Image();
    full.onload = () => { if (img.isConnected && full.naturalWidth)
      img.src = full.src; };
    full.src = `/api/file/${f.id}/content`;
  }
  else if (f.kind === "video")
    stage.innerHTML = `<video src="/api/file/${f.id}/content" controls playsinline
      ${f.thumb ? `poster="/api/file/${f.id}/thumb?w=960"` : ""}></video>`;
  // Neighbours' detail previews warm in the background so swiping
  // lands on an already-sharp image (immutable-cached by the server).
  for (const n of [list[lbIndex - 1], list[lbIndex + 1]])
    if (n && n.kind === "photo")
      new Image().src = `/api/file/${n.id}/thumb?w=1600`;
  else
    stage.innerHTML = `<div class="file-view"><h3>${esc(f.name)}</h3>
      <p>${fmtSize(f.size)}</p><p>هذا النوع ينزل حتى يفتح بتطبيقه.</p></div>`;
  if (dir && stage.firstElementChild)
    stage.firstElementChild.classList.add(dir > 0 ? "slide-in-l" : "slide-in-r");
  $("#lb-download").href = `/api/file/${f.id}/download`;
  $("#lb-delete").onclick = async () => {
    if (!confirm("حذف هذا الملف؟ يبقى بالمهملات ٣٠ يوم.")) return;
    await api(`/api/file/${f.id}/delete`, {method:"POST", body:"{}"});
    toast("انحذف — بالمهملات ٣٠ يوم");
    closeLightbox(); loadStats(); loadFiles();
  };
  $("#lb-share").onclick = async () => {
    const url = location.origin + `/api/file/${f.id}/download`;
    if (navigator.share) navigator.share({title: f.name, url}).catch(() => {});
    else { await navigator.clipboard.writeText(url); toast("اننسخ الرابط"); }
  };
}
$("#lb-close").onclick = closeLightbox;
let touchX = null;
$("#lb-stage").addEventListener("touchstart", e => touchX = e.touches[0].clientX, {passive:true});
$("#lb-stage").addEventListener("touchend", e => {
  if (touchX === null) return;
  const dx = e.changedTouches[0].clientX - touchX; touchX = null;
  const list = visibleFiles();
  if (dx < -50 && lbIndex < list.length - 1) { lbIndex++; showLb(1); }
  if (dx > 50 && lbIndex > 0) { lbIndex--; showLb(-1); }
}, {passive:true});
document.addEventListener("keydown", e => {
  if ($("#lightbox").hidden) return;
  const list = visibleFiles();
  if (e.key === "Escape") closeLightbox();
  if (e.key === "ArrowLeft" && lbIndex < list.length - 1) { lbIndex++; showLb(1); }
  if (e.key === "ArrowRight" && lbIndex > 0) { lbIndex--; showLb(-1); }
});
async function restoreFile(id){
  await api(`/api/file/${id}/restore`, {method:"POST", body:"{}"});
  toast("استرجع ✓"); loadStats(); loadFiles();
}

/* ---------------- upload ---------------- */
function openSheet(){
  $("#upload-sheet").hidden = false; $("#sheet-backdrop").hidden = false;
}
function closeSheet(){
  $("#upload-sheet").hidden = true; $("#sheet-backdrop").hidden = true;
}
$("#upload-btn").onclick = openSheet;
$("#empty-upload").onclick = openSheet;
$("#sheet-close").onclick = closeSheet;
$("#sheet-backdrop").onclick = closeSheet;
const dz = $("#drop-zone"), fi = $("#file-input");
dz.onclick = () => fi.click();
fi.onchange = () => { queueFiles([...fi.files]); fi.value = ""; };
["dragover","dragleave","drop"].forEach(ev =>
  dz.addEventListener(ev, e => {
    e.preventDefault();
    dz.classList.toggle("over", ev === "dragover");
    if (ev === "drop") queueFiles([...e.dataTransfer.files]);
  }));

const CHUNK = 4 * 1024 * 1024;
const PARALLEL = 4;
async function queueFiles(list){
  for (const file of list) uploadOne(file);
}
async function uploadOne(file){
  const folderName = $("#upload-folder").value.trim();
  const row = document.createElement("div");
  row.className = "q-item";
  row.innerHTML = `<div class="q-info"><b>${esc(file.name)}</b>
    <small>${fmtSize(file.size)}</small>
    <div class="q-bar"><i style="width:0%"></i></div></div>
    <span class="q-state">دا يرفع…</span>`;
  $("#upload-queue").prepend(row);
  const bar = row.querySelector(".q-bar i"), state = row.querySelector(".q-state");
  const small = row.querySelector("small");
  try {
    const init = await (await api("/api/upload/init", {method:"POST",
      body: JSON.stringify({name: file.name, folder: folderName,
                            size: file.size})})).json();
    const offsets = [];
    for (let o = 0; o < file.size; o += CHUNK) offsets.push(o);
    if (!offsets.length) offsets.push(0);
    let sent = 0, next = 0;
    const t0 = performance.now();
    const tick = () => {
      const pct = file.size ? sent / file.size : 1;
      bar.style.width = Math.round(pct * 70) + "%";
      const secs = (performance.now() - t0) / 1000;
      if (secs > 0.4 && sent > 0){
        const mbps = sent / secs / 1048576;
        const left = mbps > 0 ? (file.size - sent) / 1048576 / mbps : 0;
        small.textContent = `${fmtSize(file.size)} · ${mbps.toFixed(1)} MB/s` +
          (left > 1 ? ` · بقى ${Math.ceil(left)} ث` : "");
      }
    };
    async function worker(){
      while (next < offsets.length){
        const offset = offsets[next++];
        const slice = file.slice(offset, offset + CHUNK);
        for (let attempt = 0; ; attempt++){
          try {
            const r = await fetch("/api/upload/chunk", {method:"POST",
              headers: {"X-CSRF": csrf, "X-Upload-Id": init.upload_id,
                        "X-Offset": String(offset)},
              body: slice});
            if (!r.ok) throw new Error("chunk");
            break;
          } catch (e){
            if (attempt >= 4) throw e;
            await new Promise(r => setTimeout(r, 800 * 2 ** attempt));
          }
        }
        sent += slice.size; tick();
      }
    }
    await Promise.all(Array.from(
      {length: Math.min(PARALLEL, offsets.length)}, worker));
    if (!init.upload_id) throw new Error("init");
    const done = await (await api("/api/upload/complete", {method:"POST",
      body: JSON.stringify({upload_id: init.upload_id})})).json();
    if (!done.job_id) throw new Error("complete");
    state.textContent = "دا يتشفّر ويتوثّق…";
    let unknownPolls = 0;
    for (;;){
      await new Promise(r => setTimeout(r, 900));
      const job = await (await api(`/api/jobs/${done.job_id}`)).json();
      // Server restart wipes the in-memory jobs dict: "unknown"
      // forever must surface as an error, not an endless spinner.
      // (Staging resume still finishes the upload server-side.)
      if (job.state === "unknown" && ++unknownPolls > 10)
        throw new Error("job lost");
      if (job.progress) bar.style.width =
        Math.max(70, Math.min(99, job.progress)) + "%";
      if (job.state === "done"){
        bar.style.width = "100%"; state.textContent = "انحفظ موثّقاً ✓"; state.classList.add("done");
        small.textContent = fmtSize(file.size);
        toast(`انحفظ ${file.name} ✓`);
        if (view !== "trash") loadFiles();
        break;
      }
      if (job.state === "error") throw new Error(job.error || "job");
    }
  } catch (e){
    state.textContent = "فشل — حاول مرة ثانية";
    state.classList.add("err");
  }
}

/* ---------------- boot ---------------- */
(async () => {
  if ("serviceWorker" in navigator)
    navigator.serviceWorker.register("/sw.js").catch(() => {});
  const r = await fetch("/api/me");
  if (r.ok){ csrf = (await r.json()).csrf; enterApp(); }
  else showPin();
})();
