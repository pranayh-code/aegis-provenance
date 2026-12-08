const routes = new Map([
  ["overview", "Overview"],
  ["distribute", "Distribute"],
  ["decrypt", "Decrypt"],
  ["investigate", "Investigate"],
  ["ledger", "Audit ledger"],
]);

const views = document.querySelectorAll("[data-view]");
const navigation = document.querySelectorAll(".navigation [data-route]");
const pageTitle = document.querySelector("#page-title");

function selectRoute(route) {
  const destination = routes.has(route) ? route : "overview";
  for (const view of views) {
    view.hidden = view.dataset.view !== destination;
  }
  for (const link of navigation) {
    if (link.dataset.route === destination) {
      link.setAttribute("aria-current", "page");
    } else {
      link.removeAttribute("aria-current");
    }
  }
  const label = routes.get(destination);
  pageTitle.textContent = label;
  document.title = `${label} · Aegis Provenance`;
}

window.aegisNavigate = (route) => {
  const destination = routes.has(route) ? route : "overview";
  selectRoute(destination);
  if (location.hash !== `#${destination}`) {
    location.hash = destination;
  }
};

addEventListener("hashchange", () => {
  selectRoute(location.hash.slice(1));
  scrollTo({ top: 0, behavior: "instant" });
});

selectRoute(location.hash.slice(1));
for (const link of document.querySelectorAll("[data-route]")) {
  link.addEventListener("click", (event) => {
    if (event.button === 0 && !event.metaKey && !event.ctrlKey && !event.shiftKey && !event.altKey) {
      selectRoute(link.dataset.route);
    }
  });
}
for (const icon of document.querySelectorAll(".icon")) {
  icon.setAttribute("aria-hidden", "true");
}

const canvas = document.querySelector("#forensic-canvas");
const context = canvas.getContext("2d");
const tau = 2 * Math.PI;

function line(fromX, fromY, toX, toY) {
  context.beginPath();
  context.moveTo(fromX, fromY);
  context.lineTo(toX, toY);
  context.stroke();
}

function ring(x, y, radius, start = 0, end = tau) {
  context.beginPath();
  context.arc(x, y, radius, start, end);
  context.stroke();
}

function brackets(x, y, radius) {
  const length = 13;
  for (const [horizontal, vertical] of [[-1, -1], [-1, 1], [1, -1], [1, 1]]) {
    const edgeX = x + radius * horizontal;
    const edgeY = y + radius * vertical;
    context.beginPath();
    context.moveTo(edgeX - length * horizontal, edgeY);
    context.lineTo(edgeX, edgeY);
    context.lineTo(edgeX, edgeY - length * vertical);
    context.stroke();
  }
}

function drawFingerprint() {
  const ink = context.createLinearGradient(-72, -86, 80, 110);
  ink.addColorStop(0, "#72ede5");
  ink.addColorStop(0.46, "#abfff2");
  ink.addColorStop(1, "#399eaa");
  context.strokeStyle = ink;
  context.shadowColor = "#39e2df";
  context.shadowBlur = 5;
  context.lineCap = "round";

  // Interrupted whorl ridges, with the contour distorted near the lower delta.
  for (let index = 0; index < 15; index += 1) {
    const radiusX = 6.5 + 4.8 * index;
    const radiusY = 7 + 5.95 * index;
    const angleOffset = .06 * index;
    const start = 1.4 + angleOffset;
    const end = start + tau - (index < 3 ? .16 : .22 + .028 * index);
    const breaks = index % 3 === 1
      ? [[start, start + 2.04], [start + 2.15, end]]
      : [[start, end]];

    context.globalAlpha = .91 - Math.abs(7 - index) * .035;
    context.lineWidth = index < 12 ? 1.55 : 1.2;
    for (const [from, to] of breaks) {
      context.beginPath();
      for (let angle = from; angle < to + .025; angle += .035) {
        const sway = 1 + .09 * Math.sin(2 * angle + index * .045);
        const delta = Math.max(0, Math.sin(angle));
        const x = radiusX * Math.cos(angle) * sway + 13 * (index / 14) * delta ** 2;
        const y = radiusY * Math.sin(angle) * (1 + .06 * Math.cos(2 * angle)) + index * .35;
        if (angle === from) context.moveTo(x, y);
        else context.lineTo(x, y);
      }
      context.stroke();
    }
  }

  context.shadowBlur = 0;
  context.globalAlpha = 1;
}

function drawTelemetry(width, height) {
  const centerX = width * (width < 200 ? .49 : .53);
  const centerY = height * .51;
  const scale = Math.min(width / (width < 200 ? 192 : 303), height / 315);

  for (let x = centerX % 21; x < width; x += 21) {
    context.strokeStyle = "#5e97b417";
    line(x, 0, x, height);
  }
  for (let y = centerY % 21; y < height; y += 21) {
    context.strokeStyle = "#5e97b417";
    line(0, y, width, y);
  }

  context.save();
  context.translate(centerX, centerY);
  context.scale(scale, scale);
  const halo = context.createRadialGradient(0, 0, 4, 0, 0, 145);
  halo.addColorStop(0, "#236c7d76");
  halo.addColorStop(.48, "#194c636a");
  halo.addColorStop(1, "#15405600");
  context.fillStyle = halo;
  context.fillRect(-145, -145, 290, 290);

  context.strokeStyle = "#3c748640";
  context.lineWidth = 1;
  line(-165, 0, 165, 0);
  line(0, -151, 0, 151);
  for (const radius of [103, 121, 139]) ring(0, 0, radius);

  context.strokeStyle = "#78dddf74";
  ring(0, 0, 124, .31, 2.15);
  ring(0, 0, 124, 3.42, 5.2);
  context.strokeStyle = "#41a5b38c";
  ring(0, 0, 112, -.33, .88);
  ring(0, 0, 112, 2.71, 3.67);

  context.strokeStyle = "#e4b17b94";
  context.lineWidth = 2;
  ring(0, 0, 124, 5.39, 5.52);
  ring(0, 0, 124, 2.32, 2.38);

  context.lineWidth = 1;
  for (let index = 0; index < 64; index += 1) {
    const angle = index * tau / 64;
    const endRadius = index % 4 === 0 ? 143 : 139;
    context.strokeStyle = index % 4 === 0 ? "#76c9d17c" : "#538b9b73";
    line(133 * Math.cos(angle), 133 * Math.sin(angle), endRadius * Math.cos(angle), endRadius * Math.sin(angle));
  }
  context.strokeStyle = "#81e8e5a4";
  brackets(0, 0, 95);

  context.save();
  context.rotate(-.24);
  drawFingerprint();
  context.restore();

  const scan = context.createLinearGradient(-104, 24, 104, 24);
  scan.addColorStop(0, "#50e8ee00");
  scan.addColorStop(.5, "#a4f9ebdf");
  scan.addColorStop(1, "#50e8ee00");
  context.fillStyle = scan;
  context.fillRect(-104, 24, 208, 1.1);
  context.globalAlpha = .44;
  context.fillRect(-89, 26, 178, 1);
  context.globalAlpha = 1;

  context.strokeStyle = "#e2a66581";
  line(99, -64, 123, -87);
  line(123, -87, 157, -87);
  context.fillStyle = "#e2ae76";
  context.fillRect(155, -89, 4, 4);
  context.strokeStyle = "#6dced581";
  line(-93, 59, -122, 88);
  line(-122, 88, -156, 88);
  context.fillStyle = "#83e4e6";
  context.fillRect(-157, 87, 3, 3);
  context.restore();
}

function resizeGraphic() {
  const { width, height } = canvas.getBoundingClientRect();
  if (width === 0 || height === 0) return;
  const density = Math.min(2, devicePixelRatio || 1);
  canvas.width = Math.round(width * density);
  canvas.height = Math.round(height * density);
  context.setTransform(density, 0, 0, density, 0, 0);
  drawTelemetry(width, height);
}

if (context) {
  new ResizeObserver(resizeGraphic).observe(canvas.parentElement);
  resizeGraphic();
}
