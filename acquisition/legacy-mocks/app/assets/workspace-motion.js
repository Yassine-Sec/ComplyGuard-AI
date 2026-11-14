(() => {
  if (!document.body || document.querySelector(".workspace-motion")) return;
  const layer = document.createElement("div");
  layer.className = "workspace-motion";
  layer.setAttribute("aria-hidden", "true");
  layer.innerHTML = `<svg viewBox="0 0 680 760" preserveAspectRatio="xMidYMid meet" focusable="false">
    <path class="trace-grid" d="M452 38h138v82H452zM488 64h64M488 82h42M90 268h152v70H90zM121 291h90M121 311h62M383 390h164v74H383zM414 414h97M414 435h68" />
    <path class="trace-line" d="M70 563h26m220-8h27m231-135h36M494 168v40m-42 270v33" />
    <path class="trace-route" pathLength="1" d="M83 698V516c0-34 27-61 61-61h154c42 0 76-34 76-76V291c0-39 32-71 71-71h79V93c0-31 25-56 56-56h56" />
    <circle class="trace-node" cx="83" cy="516" r="6"/><circle class="trace-node" cx="374" cy="379" r="6"/><circle class="trace-node" cx="503" cy="220" r="6"/><circle class="trace-node" cx="580" cy="93" r="6"/>
    <circle class="trace-halo" cx="83" cy="698" r="11"/><circle class="trace-dot" cx="83" cy="698" r="4"/>
  </svg>`;
  document.body.insertBefore(layer, document.body.firstChild);

  const path = layer.querySelector(".trace-route");
  const dot = layer.querySelector(".trace-dot");
  const halo = layer.querySelector(".trace-halo");
  const reduced = window.matchMedia("(prefers-reduced-motion: reduce)");
  let animation = 0;
  let startedAt = 0;
  const stop = () => { if (animation) cancelAnimationFrame(animation); animation = 0; };
  const tick = (now) => {
    if (reduced.matches || document.hidden) { stop(); return; }
    if (!startedAt) startedAt = now;
    const distance = ((now - startedAt) % 28000) / 28000 * path.getTotalLength();
    const point = path.getPointAtLength(distance);
    dot.setAttribute("cx", point.x);
    dot.setAttribute("cy", point.y);
    halo.setAttribute("cx", point.x);
    halo.setAttribute("cy", point.y);
    animation = requestAnimationFrame(tick);
  };
  const start = () => { if (!reduced.matches && !document.hidden && !animation) animation = requestAnimationFrame(tick); };
  document.addEventListener("visibilitychange", () => { if (document.hidden) stop(); else { startedAt = 0; start(); } });
  if (reduced.addEventListener) reduced.addEventListener("change", () => { if (reduced.matches) stop(); else { startedAt = 0; start(); } });
  start();
})();
