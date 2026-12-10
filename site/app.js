document.documentElement.classList.add("js");
document.getElementById("y").textContent = new Date().getFullYear();
const toggle = document.getElementById("navToggle");
const nav = document.getElementById("nav");
toggle?.addEventListener("click", () => {
  const open = nav.classList.toggle("open");
  toggle.setAttribute("aria-expanded", open ? "true" : "false");
});
nav?.querySelectorAll("a").forEach((a) =>
  a.addEventListener("click", () => {
    nav.classList.remove("open");
    toggle?.setAttribute("aria-expanded", "false");
  })
);

/* Hero entrance ([data-arrive] rise, staggered) + section reveal on scroll. */
(() => {
  const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const arrive = document.querySelectorAll("[data-arrive]");
  arrive.forEach((el, i) => el.style.setProperty("--d", (0.08 + i * 0.11).toFixed(2) + "s"));
  requestAnimationFrame(() => requestAnimationFrame(() => arrive.forEach((el) => el.classList.add("is-arrived"))));
  const sections = document.querySelectorAll("[data-reveal]");
  if (reduce || !("IntersectionObserver" in window)) { sections.forEach((s) => s.classList.add("is-in")); return; }
  const io = new IntersectionObserver((entries) => {
    entries.forEach((e) => { if (e.isIntersecting) { e.target.classList.add("is-in"); io.unobserve(e.target); } });
  }, { rootMargin: "0px 0px -8% 0px", threshold: 0.08 });
  sections.forEach((s) => io.observe(s));
})();

/* Card spotlight follows the pointer (pdc .prompt --mx/--my). */
document.querySelectorAll(".card").forEach((c) =>
  c.addEventListener("pointermove", (e) => {
    const r = c.getBoundingClientRect();
    c.style.setProperty("--mx", e.clientX - r.left + "px");
    c.style.setProperty("--my", e.clientY - r.top + "px");
  })
);

/* Chamber: a light network graph behind the chat — drifting nodes,
   proximity links and a few packets travelling along them.
   Brand palette only (ice/cyan, blue, magenta). No dependencies.
   Off for prefers-reduced-motion; paused while the tab is hidden. */
document.querySelectorAll("canvas.chamber").forEach((cv) => {
  if (!cv.getContext) return;
  const mq = window.matchMedia("(prefers-reduced-motion: reduce)");
  const ctx = cv.getContext("2d");
  const COLORS = ["143,230,255", "59,199,255", "30,48,243", "226,30,128"];
  const LINK = 150;
  let w = 0, h = 0, dpr = 1, nodes = [], packets = [], raf = 0, last = 0;

  function resize() {
    dpr = Math.min(window.devicePixelRatio || 1, 2);
    w = cv.clientWidth; h = cv.clientHeight;
    cv.width = Math.round(w * dpr); cv.height = Math.round(h * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    const n = Math.max(18, Math.min(64, Math.round((w * h) / 26000)));
    nodes = Array.from({ length: n }, () => ({
      x: Math.random() * w, y: Math.random() * h,
      vx: (Math.random() - .5) * 12, vy: (Math.random() - .5) * 12,
      r: 1 + Math.random() * 1.6,
      c: COLORS[Math.random() < .55 ? (Math.random() < .5 ? 0 : 1) : (Math.random() < .6 ? 2 : 3)],
    }));
    packets = [];
  }

  function spawnPacket() {
    const a = nodes[(Math.random() * nodes.length) | 0];
    let best = null, bd = LINK * LINK;
    for (const b of nodes) {
      if (b === a) continue;
      const d = (a.x - b.x) ** 2 + (a.y - b.y) ** 2;
      if (d < bd && Math.random() < .6) { bd = d; best = b; }
    }
    if (best) packets.push({ a, b: best, t: 0, sp: .35 + Math.random() * .5, c: Math.random() < .5 ? COLORS[0] : COLORS[3] });
  }

  function frame(now) {
    const dt = Math.min(.05, (now - (last || now)) / 1000); last = now;
    // idle (but keep ticking cheaply) while its layer is hidden or inert
    if (cv.closest("[hidden],[inert]")) { raf = requestAnimationFrame(frame); return; }
    if (cv.clientWidth !== w || cv.clientHeight !== h) resize();
    ctx.clearRect(0, 0, w, h);
    const cx = w / 2, cy = h * .46;
    for (const p of nodes) {
      p.x += p.vx * dt; p.y += p.vy * dt;
      if (p.x < -20) p.x = w + 20; else if (p.x > w + 20) p.x = -20;
      if (p.y < -20) p.y = h + 20; else if (p.y > h + 20) p.y = -20;
    }
    ctx.lineWidth = 1;
    for (let i = 0; i < nodes.length; i++) {
      const a = nodes[i];
      for (let j = i + 1; j < nodes.length; j++) {
        const b = nodes[j], dx = a.x - b.x, dy = a.y - b.y, d2 = dx * dx + dy * dy;
        if (d2 > LINK * LINK) continue;
        const k = 1 - Math.sqrt(d2) / LINK;
        ctx.strokeStyle = `rgba(${a.c === COLORS[3] || b.c === COLORS[3] ? "120,80,220" : "59,140,255"},${(k * .28).toFixed(3)})`;
        ctx.beginPath(); ctx.moveTo(a.x, a.y); ctx.lineTo(b.x, b.y); ctx.stroke();
      }
    }
    for (const p of nodes) {
      // quieter near the centre so the copy stays readable
      const dc = Math.hypot(p.x - cx, p.y - cy) / Math.hypot(cx, cy);
      const al = .35 + .55 * Math.min(1, dc * 1.4);
      ctx.fillStyle = `rgba(${p.c},${al.toFixed(3)})`;
      ctx.shadowColor = `rgba(${p.c},.9)`; ctx.shadowBlur = 8;
      ctx.beginPath(); ctx.arc(p.x, p.y, p.r, 0, Math.PI * 2); ctx.fill();
    }
    if (packets.length < 7 && Math.random() < .04) spawnPacket();
    for (let i = packets.length - 1; i >= 0; i--) {
      const k = packets[i]; k.t += k.sp * dt;
      if (k.t >= 1) { packets.splice(i, 1); continue; }
      const x = k.a.x + (k.b.x - k.a.x) * k.t, y = k.a.y + (k.b.y - k.a.y) * k.t;
      ctx.fillStyle = `rgba(${k.c},.95)`; ctx.shadowColor = `rgba(${k.c},1)`; ctx.shadowBlur = 14;
      ctx.beginPath(); ctx.arc(x, y, 1.8, 0, Math.PI * 2); ctx.fill();
    }
    ctx.shadowBlur = 0;
    raf = requestAnimationFrame(frame);
  }

  function start() { if (!raf && !mq.matches && !document.hidden) { last = 0; raf = requestAnimationFrame(frame); } }
  function stop() { cancelAnimationFrame(raf); raf = 0; }
  function sync() { stop(); if (mq.matches) ctx.clearRect(0, 0, w, h); else start(); }

  resize();
  let rt; window.addEventListener("resize", () => { clearTimeout(rt); rt = setTimeout(resize, 150); });
  document.addEventListener("visibilitychange", sync);
  (mq.addEventListener ? mq.addEventListener("change", sync) : mq.addListener(sync));
  start();
});
