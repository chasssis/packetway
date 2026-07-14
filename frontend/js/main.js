import * as THREE from "three";
import { OrbitControls } from "three/addons/controls/OrbitControls.js";
import { makeVehicle } from "./vehicles.js";
import { initHud } from "./hud.js";
import { connect } from "./net.js";
import { initThreatMonitor } from "./threats.js";

// World layout — must match the lanes in vehicles.js
const LANES_HALF = 24;          // road extends x in [-24, 24]
const Z_FAR = -150, Z_NEAR = 56;
const ROAD_LEN = Z_NEAR - Z_FAR;
const MAX_VEHICLES = 340;

// ---------- renderer / scene / camera ----------
const canvas = document.getElementById("scene");
const renderer = new THREE.WebGLRenderer({ canvas, antialias: false });
renderer.setPixelRatio(1); // ascii quantizes anyway; native DPR is wasted work

const scene = new THREE.Scene();
scene.background = new THREE.Color(0x000000);
scene.fog = new THREE.Fog(0x000000, 95, 360);

const camera = new THREE.PerspectiveCamera(53, innerWidth / innerHeight, 0.1, 800);
camera.position.set(0, 17, 62); // closer than the old default: vehicles need
                                // to span whole glyph cells, not hide in one

const controls = new OrbitControls(camera, renderer.domElement);
controls.target.set(0, 2, -22);
controls.enableDamping = true;
controls.dampingFactor = 0.06;
controls.enablePan = false;
controls.minDistance = 28;
controls.maxDistance = 230;
controls.minPolarAngle = 0.2;
controls.maxPolarAngle = 1.5;   // stay above the asphalt
controls.update();

// ---------- lights ----------
// whisper-cyan key, magenta rim: faces pick up a hue by orientation but the
// field reads monochrome until surfaces turn. UI stays monochrome.
scene.add(new THREE.AmbientLight(0xffffff, 0.22));
const key = new THREE.DirectionalLight(0xcfeaee, 2.4);
key.position.set(-20, 70, -120);
scene.add(key);
const rim = new THREE.DirectionalLight(0xf06ad0, 0.9);
rim.position.set(40, 36, 90);
scene.add(rim);

// ---------- shared textures ----------
function glowTex() {
  const c = document.createElement("canvas"); c.width = c.height = 64;
  const x = c.getContext("2d");
  const grd = x.createRadialGradient(32, 32, 0, 32, 32, 32);
  grd.addColorStop(0, "rgba(255,255,255,1)"); grd.addColorStop(0.35, "rgba(255,255,255,0.7)");
  grd.addColorStop(1, "rgba(255,255,255,0)");
  x.fillStyle = grd; x.fillRect(0, 0, 64, 64);
  const t = new THREE.CanvasTexture(c); t.colorSpace = THREE.SRGBColorSpace; return t;
}
const glowTexture = glowTex();

function roadTex() {
  const c = document.createElement("canvas"); c.width = c.height = 256;
  const x = c.getContext("2d");
  x.fillStyle = "#141618"; x.fillRect(0, 0, 256, 256); // lifted just enough
                                            // that the roadbed quantizes to
                                            // sparse '.' cells, not to void
  const px = (wx) => ((wx + LANES_HALF) / (LANES_HALF * 2)) * 256;
  // outer edge lines: bone white
  x.shadowColor = "#ffffff"; x.shadowBlur = 5;
  x.fillStyle = "rgba(232,232,232,0.7)";
  x.fillRect(px(-23) - 2, 0, 4, 256); x.fillRect(px(23) - 2, 0, 4, 256);
  // median: bright double line
  x.fillStyle = "rgba(255,255,255,0.85)";
  x.fillRect(px(-0.7) - 1.5, 0, 3, 256); x.fillRect(px(0.7) - 1.5, 0, 3, 256);
  // dashed lane lines: grey
  x.shadowBlur = 3;
  x.fillStyle = "rgba(181,181,181,0.4)";
  for (const wx of [-15, -9, -3, 3, 9, 15])
    for (let y = 0; y < 256; y += 56) x.fillRect(px(wx) - 1.5, y, 3, 34);
  x.shadowBlur = 0;
  const t = new THREE.CanvasTexture(c); t.wrapS = t.wrapT = THREE.RepeatWrapping;
  t.colorSpace = THREE.SRGBColorSpace; return t;
}

function windowTex() {
  const c = document.createElement("canvas"); c.width = 64; c.height = 128;
  const x = c.getContext("2d"); x.fillStyle = "#070a10"; x.fillRect(0, 0, 64, 128);
  for (let gy = 6; gy < 124; gy += 9) for (let gx = 5; gx < 60; gx += 8) {
    if (Math.random() < 0.6) continue;
    x.globalAlpha = 0.35 + Math.random() * 0.5;
    const r = Math.random();
    x.fillStyle = r < 0.55 ? "#e8e8e8" : (r < 0.85 ? "#b5b5b5" : "#8c8c8c");
    x.fillRect(gx, gy, 4, 5);
  }
  x.globalAlpha = 1;
  const t = new THREE.CanvasTexture(c); t.colorSpace = THREE.SRGBColorSpace; return t;
}

// ---------- sky: pure ink — the glyph field carries the atmosphere ----------

// ---------- horizon moon (calm, no stripes) ----------
const moonMat = new THREE.ShaderMaterial({
  transparent: true, depthWrite: false, fog: false,
  vertexShader: "varying vec2 vUv; void main(){ vUv=uv; gl_Position=projectionMatrix*modelViewMatrix*vec4(position,1.0); }",
  fragmentShader: `varying vec2 vUv;
    void main(){
      vec2 p = vUv*2.0-1.0;
      float r = length(p);
      float disc = 1.0 - smoothstep(0.92, 1.0, r);
      vec3 col = mix(vec3(0.95), vec3(0.38), smoothstep(0.0, 1.0, r));
      if (disc < 0.01) discard;
      gl_FragColor = vec4(col, disc * 0.9);
    }`,
});
const moon = new THREE.Mesh(new THREE.PlaneGeometry(78, 78), moonMat);
moon.position.set(-120, 96, -360);
scene.add(moon);

function billboard(map, color, pos, size, opt = {}) {
  const s = new THREE.Sprite(new THREE.SpriteMaterial({
    map, color, transparent: true, fog: false, depthWrite: false,
    opacity: opt.opacity ?? 1, blending: opt.blending ?? THREE.AdditiveBlending }));
  s.position.copy(pos); s.scale.setScalar(size); scene.add(s); return s;
}
billboard(glowTexture, 0xd6dade, new THREE.Vector3(-120, 96, -358), 220, { opacity: 0.2 });  // moon halo
billboard(glowTexture, 0x2e2e2e, new THREE.Vector3(0, 14, -352), 640, { opacity: 0.14 });    // horizon wash

// ---------- stars ----------
const STARS = 620;
const starGeo = new THREE.BufferGeometry();
const starPos = new Float32Array(STARS * 3);
for (let i = 0; i < STARS; i++) {
  starPos[i * 3] = (Math.random() - 0.5) * 700;
  starPos[i * 3 + 1] = 60 + Math.random() * 260;
  starPos[i * 3 + 2] = -150 - Math.random() * 280;
}
starGeo.setAttribute("position", new THREE.BufferAttribute(starPos, 3));
const stars = new THREE.Points(starGeo, new THREE.PointsMaterial({
  size: 1.5, color: 0xffffff, transparent: true, opacity: 0.7,
  fog: false, depthWrite: false, blending: THREE.AdditiveBlending, sizeAttenuation: false }));
scene.add(stars);

// ---------- the grid (faint bone-grey graph paper) ----------
const gridMat = new THREE.ShaderMaterial({
  transparent: true, depthWrite: false, blending: THREE.AdditiveBlending,
  uniforms: { time: { value: 0 }, color: { value: new THREE.Color(0x8c9297) } },
  vertexShader: `varying vec2 vUv; varying vec3 vW;
    void main(){ vUv=uv; vW=(modelMatrix*vec4(position,1.0)).xyz;
      gl_Position=projectionMatrix*modelViewMatrix*vec4(position,1.0); }`,
  fragmentShader: `varying vec2 vUv; varying vec3 vW;
    uniform float time; uniform vec3 color;
    void main(){
      vec2 g = vec2(vW.x / 6.0, (vW.z - time * 9.0) / 6.0);
      vec2 f = abs(fract(g) - 0.5);
      float d = min(f.x, f.y);
      float line = 1.0 - smoothstep(0.0, 0.06, d);
      float distFade = smoothstep(-340.0, 30.0, vW.z) * 0.4 + 0.06;
      float roadMask = smoothstep(24.0, 30.0, abs(vW.x));      // keep grid off the asphalt
      gl_FragColor = vec4(color, line * distFade * roadMask * 0.75);
    }`,
});
const grid = new THREE.Mesh(new THREE.PlaneGeometry(760, 520), gridMat);
grid.rotation.x = -Math.PI / 2;
grid.position.set(0, -0.05, -120);
scene.add(grid);

// ---------- road ----------
const road = roadTex(); road.repeat.set(1, ROAD_LEN / 24);
const roadMesh = new THREE.Mesh(new THREE.PlaneGeometry(LANES_HALF * 2, ROAD_LEN),
  new THREE.MeshBasicMaterial({ map: road }));
roadMesh.rotation.x = -Math.PI / 2;
roadMesh.position.set(0, 0, (Z_FAR + Z_NEAR) / 2);
scene.add(roadMesh);

// ---------- wireframe mountains (cool, subtle) ----------
function ridge(z, color, opacity, amp) {
  const W = 820, H = 120, geo = new THREE.PlaneGeometry(W, H, 110, 7);
  const pos = geo.attributes.position;
  for (let i = 0; i < pos.count; i++) {
    const x = pos.getX(i), y = pos.getY(i);
    const t = (y + H / 2) / H;
    const h = (Math.sin(x * 0.021) * 0.5 + 0.5) * amp
            + (Math.sin(x * 0.057 + 2.1) * 0.5 + 0.5) * amp * 0.45
            + Math.abs(Math.sin(x * 0.013 + 5.0)) * amp * 0.6;
    pos.setY(i, -H / 2 + t * h);
    pos.setZ(i, Math.sin(x * 0.07 + t * 4.0) * 1.5);
  }
  geo.computeVertexNormals();
  const m = new THREE.Mesh(geo, new THREE.MeshBasicMaterial({
    color, wireframe: true, transparent: true, opacity,
    blending: THREE.AdditiveBlending, depthWrite: false, fog: false }));
  m.position.set(0, H / 2 - 60, z);
  scene.add(m);
  return m;
}
ridge(-310, 0x565b60, 0.22, 95);
ridge(-255, 0x8c9297, 0.28, 75);

// ---------- city skyline ----------
const cityTex = windowTex();
const city = new THREE.Group();
for (let i = 0; i < 30; i++) {
  const w = 8 + Math.random() * 16, h = 16 + Math.random() * 74, d = 8 + Math.random() * 14;
  const m = new THREE.MeshStandardMaterial({
    color: 0x0e1012, emissive: 0xffffff, emissiveMap: cityTex,
    emissiveIntensity: 0.7, roughness: 1, metalness: 0,
  });
  const b = new THREE.Mesh(new THREE.BoxGeometry(w, h, d), m);
  b.position.set(-170 + i * 11.5 + (Math.random() - 0.5) * 6, h / 2 - 2, -150 - Math.random() * 46);
  city.add(b);
}
scene.add(city);

// ---------- streetlights ----------
const poleMat = new THREE.MeshStandardMaterial({ color: 0x141618, roughness: 0.8 });
const lampMat = new THREE.MeshBasicMaterial({ color: 0xffffff });
for (let z = -140; z <= 48; z += 28) {
  for (const s of [-1, 1]) {
    const g = new THREE.Group();
    const pole = new THREE.Mesh(new THREE.BoxGeometry(0.22, 8.4, 0.22), poleMat);
    pole.position.y = 4.2; g.add(pole);
    const arm = new THREE.Mesh(new THREE.BoxGeometry(2.6, 0.14, 0.14), poleMat);
    arm.position.set(-s * 1.3, 8.2, 0); g.add(arm);
    const lamp = new THREE.Mesh(new THREE.BoxGeometry(0.5, 0.1, 0.22), lampMat);
    lamp.position.set(-s * 2.5, 8.1, 0); g.add(lamp);
    const glow = new THREE.Sprite(new THREE.SpriteMaterial({
      map: glowTexture, color: 0xe8e8e8, transparent: true,
      blending: THREE.AdditiveBlending, depthWrite: false, opacity: 0.5 }));
    glow.scale.setScalar(2.4); glow.position.set(-s * 2.5, 8.0, 0); g.add(glow);
    const pool = new THREE.Sprite(new THREE.SpriteMaterial({
      map: glowTexture, color: 0xb5b5b5, transparent: true,
      blending: THREE.AdditiveBlending, depthWrite: false, opacity: 0.08 }));
    pool.scale.set(7, 3.5, 1); pool.position.set(-s * 2.5, 0.4, 0); g.add(pool);
    g.position.set(s * 26.5, 0, z + (s > 0 ? 14 : 0));
    scene.add(g);
  }
}

// ---------- night air: drifting dust ----------
const DUST = 760;
const dustGeo = new THREE.BufferGeometry();
const dustPos = new Float32Array(DUST * 3);
const dustVel = new Float32Array(DUST);
for (let i = 0; i < DUST; i++) {
  dustPos[i * 3] = (Math.random() - 0.5) * 130;
  dustPos[i * 3 + 1] = 0.5 + Math.random() * 26;
  dustPos[i * 3 + 2] = Z_FAR + Math.random() * ROAD_LEN;
  dustVel[i] = 6 + Math.random() * 14;
}
dustGeo.setAttribute("position", new THREE.BufferAttribute(dustPos, 3));
scene.add(new THREE.Points(dustGeo, new THREE.PointsMaterial({
  size: 0.4, map: glowTexture, color: 0xb5b5b5, transparent: true,
  blending: THREE.AdditiveBlending, depthWrite: false, opacity: 0.34, sizeAttenuation: true })));

// ---------- shard bursts (a dropped packet "crashes out") ----------
const effects = [];
function spawnBurst(pos, colorHex) {
  const N = 40, geo = new THREE.BufferGeometry(), arr = new Float32Array(N * 3), vel = [];
  for (let i = 0; i < N; i++) {
    arr[i * 3] = pos.x; arr[i * 3 + 1] = pos.y + 0.5; arr[i * 3 + 2] = pos.z;
    const a = Math.random() * 6.28, b = (Math.random() - 0.5) * 3, s = 4 + Math.random() * 10;
    vel.push(new THREE.Vector3(Math.cos(a) * s, Math.abs(Math.sin(a)) * s, b));
  }
  geo.setAttribute("position", new THREE.BufferAttribute(arr, 3));
  const mat = new THREE.PointsMaterial({ size: 1.5, map: glowTexture,
    color: new THREE.Color(colorHex).lerp(new THREE.Color(0xe8e8e8), 0.5),
    transparent: true, blending: THREE.AdditiveBlending, depthWrite: false, opacity: 1, sizeAttenuation: true });
  const pts = new THREE.Points(geo, mat); scene.add(pts);
  let life = 0;
  effects.push({ update(dt) {
    life += dt;
    const p = geo.attributes.position.array;
    for (let i = 0; i < N; i++) {
      p[i*3]+=vel[i].x*dt; p[i*3+1]+=vel[i].y*dt; p[i*3+2]+=vel[i].z*dt;
      vel[i].y -= 14 * dt;
      vel[i].multiplyScalar(0.94);
    }
    geo.attributes.position.needsUpdate = true;
    mat.opacity = Math.max(0, 1 - life / 0.75); mat.size = 1.5 + life * 3;
    if (life >= 0.75) { scene.remove(pts); geo.dispose(); mat.dispose(); return false; }
    return true;
  } });
}

const ctx = { scene, glowTexture, spawnBurst };

// ---------- ascii pass ----------
// The scene renders into a texture, then a fullscreen quad samples it once
// per character cell and replaces the cell with a glyph from the atlas.
// Ramp ORDER is the whole brightness mapping — reorder it and the image
// inverts or bands.
const RAMP = " .':~+=o*%#@";
const CELL_PX = 64;

function buildAtlas() {
  const c = document.createElement("canvas");
  c.width = CELL_PX * RAMP.length;
  c.height = CELL_PX;
  const x = c.getContext("2d");
  x.fillStyle = "#000";
  x.fillRect(0, 0, c.width, c.height);
  x.fillStyle = "#fff";
  x.font = `500 ${CELL_PX * 0.78}px "IBM Plex Mono", monospace`;
  x.textAlign = "center";
  x.textBaseline = "middle";
  for (let i = 0; i < RAMP.length; i++) {
    x.fillText(RAMP[i], i * CELL_PX + CELL_PX / 2, CELL_PX * 0.54);
  }
  const tex = new THREE.CanvasTexture(c);
  // glyphs are drawn at 64px but sampled down to ~9px cells — without
  // mipmaps that undersample aliases dense glyphs into grey smudges
  tex.generateMipmaps = true;
  tex.minFilter = THREE.LinearMipmapLinearFilter;
  tex.magFilter = THREE.LinearFilter;
  return tex;
}

const rt = new THREE.WebGLRenderTarget(1, 1);

const asciiShader = new THREE.ShaderMaterial({
  uniforms: {
    uScene: { value: rt.texture },
    uAtlas: { value: buildAtlas() },
    uGlyphs: { value: RAMP.length },
    uCell: { value: 9 },
    uResolution: { value: new THREE.Vector2(1, 1) },
    uGamma: { value: 0.62 },
    uBg: { value: new THREE.Color(0x0a0a0a) },
  },
  vertexShader: /* glsl */ `
    void main() { gl_Position = vec4(position.xy, 0.0, 1.0); }
  `,
  fragmentShader: /* glsl */ `
    // highp: the dither hash and cell math lose precision on mobile mediump
    precision highp float;
    uniform sampler2D uScene;
    uniform sampler2D uAtlas;
    uniform float uGlyphs;
    uniform float uCell;
    uniform vec2 uResolution;
    uniform float uGamma;
    uniform vec3 uBg;

    void main() {
      vec2 cell = floor(gl_FragCoord.xy / uCell);
      // sample once at the cell centre so the whole cell agrees on one glyph
      vec2 sceneUv = (cell + 0.5) * uCell / uResolution;
      vec3 src = texture2D(uScene, sceneUv).rgb;

      float lum = dot(src, vec3(0.2126, 0.7152, 0.0722));
      lum = pow(clamp(lum, 0.0, 1.0), uGamma);

      // sub-glyph dither: a static per-cell jitter breaks the banded bars
      // that smooth gradients otherwise quantize into
      float jitter = fract(sin(dot(cell, vec2(12.9898, 78.233))) * 43758.5453);
      lum += (jitter - 0.5) * 0.7 / (uGlyphs - 1.0);

      float idx = floor(clamp(lum, 0.0, 1.0) * (uGlyphs - 1.0) + 0.5);
      vec2 inCell = fract(gl_FragCoord.xy / uCell);
      float glyph = texture2D(uAtlas, vec2((idx + inCell.x) / uGlyphs, inCell.y)).r;

      // glyphs inherit the scene's own brightness, lifted so midtones survive
      vec3 inkColor = src * (1.8 + lum);
      gl_FragColor = vec4(mix(uBg, inkColor, glyph), 1.0);
    }
  `,
});

const postScene = new THREE.Scene();
const postCam = new THREE.OrthographicCamera(-1, 1, 1, -1, 0, 1);
postScene.add(new THREE.Mesh(new THREE.PlaneGeometry(2, 2), asciiShader));

// the atlas is drawn before the webfont arrives; redraw it once fonts land
if (document.fonts && document.fonts.ready) {
  document.fonts.ready.then(() => {
    asciiShader.uniforms.uAtlas.value.dispose();
    asciiShader.uniforms.uAtlas.value = buildAtlas();
  });
}

// ---------- vehicles + threat monitor + network ----------
const vehicles = new Map();
const incoming = [];
function spawn(packet) {
  if (vehicles.size >= MAX_VEHICLES) return;
  const v = makeVehicle(packet, ctx);
  vehicles.set(v.id, v);
}

const hud = initHud();
const monitor = initThreatMonitor({ onAlert: (a) => hud.addThreatAlert(a) });
connect({
  onHello: (m) => { hud.setLegend(m.legend || []); hud.setMode(m.mode === "live" ? "live" : (m.mode === "offline" ? "off" : "sim")); },
  onStatus: (s) => hud.setMode(s),
  onPacket: (p) => { if (incoming.length < 260) incoming.push(p); },
});

// ---------- click to inspect (vs. orbit drag) ----------
const raycaster = new THREE.Raycaster();
const ndc = new THREE.Vector2();
let downXY = null;
canvas.addEventListener("pointerdown", (e) => { downXY = [e.clientX, e.clientY]; });
canvas.addEventListener("pointerup", (e) => {
  if (!downXY) return;
  const moved = Math.hypot(e.clientX - downXY[0], e.clientY - downXY[1]);
  downXY = null;
  if (moved > 6) return;
  ndc.set((e.clientX / innerWidth) * 2 - 1, -(e.clientY / innerHeight) * 2 + 1);
  raycaster.setFromCamera(ndc, camera);
  const hits = [];
  for (const v of vehicles.values()) if (!v.fading) hits.push(v.hit);
  const hit = raycaster.intersectObjects(hits, false)[0];
  if (hit) hud.showInspector(hit.object.userData.vehicle.packet);
});

// ---------- flag popup bubbles (HTML overlay that tracks flagged vehicles) ----------
const bubbleLayer = document.getElementById("bubbles");
const MAX_BUBBLES = 8;
const bubblePool = [];
for (let i = 0; i < MAX_BUBBLES; i++) {
  const b = document.createElement("div");
  b.className = "bubble";
  const dot = document.createElement("span"); dot.className = "bdot";
  const txt = document.createElement("span"); txt.className = "btxt";
  b.append(dot, txt); b.style.display = "none";
  bubbleLayer.appendChild(b);
  bubblePool.push(b);
}
const _proj = new THREE.Vector3();
function updateBubbles() {
  const flagged = [];
  for (const v of vehicles.values()) if (v.packet.threat && !v.fading) flagged.push(v);
  flagged.sort((a, b) =>
    a.group.position.distanceToSquared(camera.position) -
    b.group.position.distanceToSquared(camera.position));
  let used = 0;
  for (const v of flagged) {
    if (used >= MAX_BUBBLES) break;
    _proj.copy(v.group.position); _proj.y += 2.6;
    _proj.project(camera);
    if (_proj.z > 1 || Math.abs(_proj.x) > 1.1 || Math.abs(_proj.y) > 1.1) continue;
    const b = bubblePool[used++];
    b.style.display = "flex";
    b.style.left = ((_proj.x * 0.5 + 0.5) * innerWidth) + "px";
    b.style.top = ((-_proj.y * 0.5 + 0.5) * innerHeight) + "px";
    b.classList.toggle("high", v.packet.threat === "high");
    const reason = v.packet.threatReason || "flagged";
    const txt = b.lastChild;
    if (txt.textContent !== reason) txt.textContent = reason;
  }
  for (let i = used; i < MAX_BUBBLES; i++) bubblePool[i].style.display = "none";
}

// ---------- resize ----------
function resize() {
  camera.aspect = innerWidth / innerHeight; camera.updateProjectionMatrix();
  renderer.setSize(innerWidth, innerHeight);
  rt.setSize(innerWidth, innerHeight);
  asciiShader.uniforms.uResolution.value.set(innerWidth, innerHeight);
}
addEventListener("resize", resize);
resize();

// ---------- loop ----------
let last = performance.now();
function frame(now) {
  const dt = Math.min(0.05, (now - last) / 1000); last = now;
  const time = now / 1000;
  controls.update();

  let budget = 12;
  while (incoming.length && budget-- > 0) {
    const p = incoming.shift();
    const flag = monitor.inspect(p);     // watch for suspicious traffic
    if (flag) { p.threat = flag.level; p.threatReason = flag.reason; }
    hud.onPacket(p);
    spawn(p);
  }

  road.offset.y -= dt * 0.22;
  gridMat.uniforms.time.value = time;
  stars.material.opacity = 0.55 + Math.sin(time * 0.8) * 0.14;

  const dp = dustGeo.attributes.position.array;
  for (let i = 0; i < DUST; i++) {
    dp[i * 3 + 2] += dustVel[i] * dt;
    if (dp[i * 3 + 2] > Z_NEAR) { dp[i * 3 + 2] = Z_FAR; dp[i * 3] = (Math.random() - 0.5) * 130; }
  }
  dustGeo.attributes.position.needsUpdate = true;

  for (const [id, v] of vehicles) if (!v.update(dt, time)) { v.dispose(); vehicles.delete(id); }
  for (let i = effects.length - 1; i >= 0; i--) if (!effects[i].update(dt)) effects.splice(i, 1);

  hud.setLoad(vehicles.size, MAX_VEHICLES);
  hud.renderGauge(dt);
  updateBubbles();
  renderer.setRenderTarget(rt);
  renderer.render(scene, camera);
  renderer.setRenderTarget(null);
  renderer.render(postScene, postCam);
  requestAnimationFrame(frame);
}
requestAnimationFrame(frame);
