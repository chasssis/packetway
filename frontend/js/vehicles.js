import * as THREE from "three";

// Per-vehicle identity: brightness step, protocol label, base size, travel
// direction bias and speed bias. Keys match backend/classifier.py.
// The world is monochrome — identity reads through shape, brightness, and the
// glyph shown in the HUD. Saturated magenta is reserved for flagged threats.
export const VEHICLES = {
  wedge:    { label: "Wedge",       proto: "ICMP",       color: 0xffffff, glyph: "^", size: 1.05, dir: 1,  speed: 0.9 },
  convoy:   { label: "Van convoy",  proto: "TCP bulk",   color: 0xbfc6cb, glyph: "≡", size: 0.95, dir: 1,  speed: 1.1 },
  bike:     { label: "Motorcycle",  proto: "UDP",        color: 0xd6dade, glyph: "~", size: 0.85, dir: 1,  speed: 1.45 },
  police:   { label: "Interceptor", proto: "SYN / scan", color: 0xeef1f2, glyph: "!", size: 1.0,  dir: 1,  speed: 2.0 },
  coupe:    { label: "Coupe",       proto: "HTTP/HTTPS", color: 0xe8e8e8, glyph: "=", size: 1.0,  dir: 1,  speed: 1.2 },
  taxi:     { label: "Taxi",        proto: "DNS",        color: 0xf2f2ee, glyph: "+", size: 1.0,  dir: 1,  speed: 1.0 },
  scooter:  { label: "Scooter",     proto: "ARP",        color: 0x9aa1a7, glyph: ".", size: 0.75, dir: 1,  speed: 0.55 },
  semi:     { label: "18-wheeler",  proto: "TCP >1MB",   color: 0xdfe3e6, glyph: "#", size: 1.45, dir: 1,  speed: 0.4 },
  pickup:   { label: "Pickup",      proto: "Fragmented", color: 0xc9cfd4, glyph: "%", size: 1.05, dir: 1,  speed: 1.0 },
  towtruck: { label: "Tow truck",   proto: "Retransmit", color: 0xb5bcc2, glyph: "<", size: 1.05, dir: -1, speed: 0.6 },
};

export const THREAT_ACCENT = 0xf06ad0; // the one saturated color in the scene

const clamp = (v, a, b) => Math.min(b, Math.max(a, v));
const FADE = new THREE.Color(0x565b60); // high latency dulls the paint

// ---------- shared materials / textures ----------
function mat(color, { ei = 0.34, rough = 0.42, metal = 0.35 } = {}) {
  return new THREE.MeshStandardMaterial({
    color, roughness: rough, metalness: metal,
    emissive: color, emissiveIntensity: ei,
  });
}
const GLASS = () => new THREE.MeshStandardMaterial({
  color: 0x101214, roughness: 0.15, metalness: 0.6,
  emissive: 0x2b2f32, emissiveIntensity: 0.35,
});
const TIRE = () => new THREE.MeshStandardMaterial({ color: 0x0a0a0a, roughness: 0.95 });
function neon(color, opacity = 1) {
  return new THREE.MeshBasicMaterial({
    color, transparent: true, opacity,
    blending: THREE.AdditiveBlending, depthWrite: false,
  });
}

let _trailTex = null;
function trailTex() {
  if (_trailTex) return _trailTex;
  const c = document.createElement("canvas"); c.width = 128; c.height = 32;
  const x = c.getContext("2d");
  const g = x.createLinearGradient(0, 0, 128, 0);
  g.addColorStop(0, "rgba(255,255,255,0)");
  g.addColorStop(0.7, "rgba(255,255,255,0.45)");
  g.addColorStop(1, "rgba(255,255,255,0.95)");
  x.fillStyle = g; x.fillRect(0, 0, 128, 32);
  _trailTex = new THREE.CanvasTexture(c);
  _trailTex.colorSpace = THREE.SRGBColorSpace;
  return _trailTex;
}

function box(w, h, d, m) { return new THREE.Mesh(new THREE.BoxGeometry(w, h, d), m); }

function addWheels(group, posns, r = 0.24, w = 0.18) {
  const tire = TIRE();
  for (const [x, z] of posns) {
    const cyl = new THREE.Mesh(new THREE.CylinderGeometry(r, r, w, 12), tire);
    cyl.rotation.x = Math.PI / 2;
    cyl.position.set(x, r, z);
    group.add(cyl);
  }
}

function glowSprite(ctx, color, scale, opacity = 0.9) {
  const s = new THREE.Sprite(new THREE.SpriteMaterial({
    map: ctx.glowTexture, color, transparent: true,
    blending: THREE.AdditiveBlending, depthWrite: false, opacity,
  }));
  if (Array.isArray(scale)) s.scale.set(scale[0], scale[1], 1);
  else s.scale.setScalar(scale);
  return s;
}

// headlights at +x (front), taillights at -x, plus underglow
function addLights(group, ctx, { front, rear, width, y = 0.34, glowColor, glowLen }) {
  for (const s of [-1, 1]) {
    const head = glowSprite(ctx, 0xffffff, 0.55, 0.95);
    head.position.set(front, y, s * width * 0.5);
    group.add(head);
    const tail = glowSprite(ctx, 0x8c8c8c, 0.42, 0.9);
    tail.position.set(rear, y, s * width * 0.5);
    group.add(tail);
  }
  const under = glowSprite(ctx, glowColor, [glowLen, 0.9], 0.5);
  under.position.set(0, 0.05, 0);
  group.add(under);
  return under;
}

function neonOutline(mesh, color, opacity = 0.8) {
  const e = new THREE.LineSegments(
    new THREE.EdgesGeometry(mesh.geometry),
    new THREE.LineBasicMaterial({ color, transparent: true, opacity }));
  e.position.copy(mesh.position);
  e.rotation.copy(mesh.rotation);
  e.scale.copy(mesh.scale).multiplyScalar(1.002);
  return e;
}

// small neon strip along the sides
function sideStripes(group, color, len, z, y = 0.3) {
  for (const s of [-1, 1]) {
    const strip = box(len, 0.045, 0.045, neon(color, 0.95));
    strip.position.set(0, y, s * z);
    group.add(strip);
  }
}

// generic sedan shell shared by police / taxi
function sedan(color) {
  const group = new THREE.Group(); const mats = [];
  const bm = mat(color); mats.push(bm);
  const body = box(2.3, 0.32, 1.02, bm); body.position.y = 0.4; group.add(body);
  const nose = box(0.5, 0.22, 0.98, bm); nose.position.set(1.35, 0.34, 0); group.add(nose);
  const cabin = box(1.15, 0.3, 0.9, GLASS()); cabin.position.set(-0.1, 0.7, 0); group.add(cabin);
  addWheels(group, [[0.85, 0.56], [0.85, -0.56], [-0.85, 0.56], [-0.85, -0.56]]);
  return { group, mats, bodyLen: 2.9, width: 1.05 };
}

// ---------- builders ----------
function build(kind, cfg, ctx) {
  const C = cfg.color;
  switch (kind) {

    case "coupe": {
      const group = new THREE.Group(); const mats = [];
      const bm = mat(C, { ei: 0.3, metal: 0.5 }); mats.push(bm);
      const body = box(2.45, 0.26, 1.04, bm); body.position.y = 0.36; group.add(body);
      const nose = box(0.7, 0.16, 0.98, bm);
      nose.position.set(1.45, 0.3, 0); nose.rotation.z = 0.07; group.add(nose);
      const cabin = box(1.0, 0.24, 0.88, GLASS());
      cabin.position.set(-0.25, 0.6, 0); group.add(cabin);
      const wing = box(0.14, 0.05, 1.0, bm); wing.position.set(-1.2, 0.62, 0); group.add(wing);
      for (const s of [-1, 1]) {
        const strut = box(0.05, 0.16, 0.06, bm);
        strut.position.set(-1.2, 0.52, s * 0.4); group.add(strut);
      }
      sideStripes(group, C, 2.3, 0.55, 0.3);
      addWheels(group, [[0.85, 0.56], [0.85, -0.56], [-0.85, 0.56], [-0.85, -0.56]]);
      addLights(group, ctx, { front: 1.75, rear: -1.3, width: 0.85, glowColor: C, glowLen: 3.2 });
      return { group, mats, behavior: "cruise", bodyLen: 3.0, sway: 0.012 };
    }

    case "wedge": {
      const group = new THREE.Group(); const mats = [];
      const bm = mat(0x16181a, { ei: 0.1, metal: 0.7, rough: 0.3 }); mats.push(bm);
      const rear = box(1.5, 0.32, 1.1, bm); rear.position.set(-0.55, 0.4, 0); group.add(rear);
      const front = box(1.4, 0.2, 1.04, bm);
      front.position.set(0.75, 0.33, 0); front.rotation.z = 0.1; group.add(front);
      const canopy = box(0.85, 0.2, 0.8, GLASS());
      canopy.position.set(-0.35, 0.62, 0); group.add(canopy);
      const outlines = [];
      for (const m of [rear, front, canopy]) {
        const o = neonOutline(m, C, 0.85); group.add(o); outlines.push(o);
      }
      addWheels(group, [[0.95, 0.56], [0.95, -0.56], [-0.95, 0.56], [-0.95, -0.56]]);
      addLights(group, ctx, { front: 1.5, rear: -1.35, width: 0.9, glowColor: C, glowLen: 3.6 });
      return { group, mats, behavior: "wedge", outlines, bodyLen: 3.0, trailBoost: 1.8, sway: 0.008 };
    }

    case "bike": {
      const group = new THREE.Group(); const mats = [];
      const lean = new THREE.Group(); group.add(lean);
      const bm = mat(C, { ei: 0.3 }); mats.push(bm);
      const tire = TIRE();
      for (const x of [0.5, -0.5]) {
        const wheel = new THREE.Mesh(new THREE.TorusGeometry(0.24, 0.07, 8, 18), tire);
        wheel.position.set(x, 0.3, 0); lean.add(wheel);
      }
      const frame = box(1.0, 0.09, 0.1, bm); frame.position.set(0, 0.42, 0); lean.add(frame);
      const tank = box(0.42, 0.18, 0.22, bm); tank.position.set(0.08, 0.54, 0); lean.add(tank);
      const fork = box(0.06, 0.4, 0.06, bm);
      fork.position.set(0.48, 0.5, 0); fork.rotation.z = -0.4; lean.add(fork);
      const dark = mat(0x141618, { ei: 0.08 }); mats.push(dark);
      const torso = box(0.26, 0.42, 0.24, dark);
      torso.position.set(-0.18, 0.78, 0); torso.rotation.z = -0.5; lean.add(torso);
      const helmet = new THREE.Mesh(new THREE.SphereGeometry(0.13, 10, 10), mat(C, { ei: 0.5 }));
      helmet.position.set(0.04, 0.95, 0); lean.add(helmet); mats.push(helmet.material);
      const head = glowSprite(ctx, 0xffffff, 0.5, 0.95);
      head.position.set(0.72, 0.45, 0); lean.add(head);
      const tail = glowSprite(ctx, 0x8c8c8c, 0.32, 0.9);
      tail.position.set(-0.72, 0.42, 0); lean.add(tail);
      const under = glowSprite(ctx, C, [1.8, 0.6], 0.45);
      under.position.set(0, 0.05, 0); lean.add(under);
      return { group, mats, behavior: "bike", lean, bodyLen: 1.6, sway: 0 };
    }

    case "police": {
      const s = sedan(0xeef1f2);
      // lightbar strobes bright-white / near-dark — a blink, not a color
      const red = box(0.22, 0.1, 0.34, neon(0xffffff, 1));
      red.position.set(0.12, 0.92, 0.22); s.group.add(red);
      const blue = box(0.22, 0.1, 0.34, neon(0x63686c, 1));
      blue.position.set(0.12, 0.92, -0.22); s.group.add(blue);
      const redGlow = glowSprite(ctx, 0xffffff, 1.6, 0.0); redGlow.position.set(0.12, 1.0, 0.25); s.group.add(redGlow);
      const blueGlow = glowSprite(ctx, 0xbfc6cb, 1.6, 0.0); blueGlow.position.set(0.12, 1.0, -0.25); s.group.add(blueGlow);
      sideStripes(s.group, 0xdfe3e6, 2.1, 0.54, 0.36);
      addLights(s.group, ctx, { front: 1.65, rear: -1.25, width: 0.85, glowColor: 0xdfe3e6, glowLen: 3.2 });
      return { group: s.group, mats: s.mats, behavior: "police",
               red, blue, redGlow, blueGlow, bodyLen: 3.0, sway: 0.014 };
    }

    case "taxi": {
      const s = sedan(C);
      const sign = box(0.42, 0.15, 0.14, neon(0xffffff, 1));
      sign.position.set(-0.1, 0.93, 0); s.group.add(sign);
      const signGlow = glowSprite(ctx, 0xffffff, 1.4, 0.5);
      signGlow.position.set(-0.1, 1.0, 0); s.group.add(signGlow);
      const band = box(2.32, 0.07, 1.06, new THREE.MeshStandardMaterial({ color: 0x101214, roughness: 0.8 }));
      band.position.y = 0.46; s.group.add(band);
      addLights(s.group, ctx, { front: 1.65, rear: -1.25, width: 0.85, glowColor: C, glowLen: 3.0 });
      return { group: s.group, mats: s.mats, behavior: "taxi", sign, signGlow, bodyLen: 3.0, sway: 0.012 };
    }

    case "scooter": {
      const group = new THREE.Group(); const mats = [];
      const bm = mat(C, { ei: 0.32 }); mats.push(bm);
      const tire = TIRE();
      for (const x of [0.38, -0.38]) {
        const wheel = new THREE.Mesh(new THREE.CylinderGeometry(0.16, 0.16, 0.1, 10), tire);
        wheel.rotation.x = Math.PI / 2; wheel.position.set(x, 0.16, 0); group.add(wheel);
      }
      const deck = box(0.7, 0.07, 0.3, bm); deck.position.set(-0.05, 0.3, 0); group.add(deck);
      const column = box(0.07, 0.55, 0.07, bm);
      column.position.set(0.36, 0.6, 0); column.rotation.z = -0.25; group.add(column);
      const bars = box(0.05, 0.05, 0.42, bm); bars.position.set(0.43, 0.86, 0); group.add(bars);
      const dark = mat(0x141618, { ei: 0.08 }); mats.push(dark);
      const torso = box(0.24, 0.44, 0.26, dark); torso.position.set(-0.1, 0.66, 0); group.add(torso);
      const helmet = new THREE.Mesh(new THREE.SphereGeometry(0.12, 10, 10), mat(0xe8e8e8, { ei: 0.4 }));
      helmet.position.set(-0.08, 0.98, 0); group.add(helmet); mats.push(helmet.material);
      const crate = box(0.36, 0.32, 0.36, mat(C, { ei: 0.45 }));
      crate.position.set(-0.62, 0.56, 0); group.add(crate); mats.push(crate.material);
      group.add(neonOutline(crate, 0xe8e8e8, 0.6));
      const head = glowSprite(ctx, 0xffffff, 0.36, 0.9);
      head.position.set(0.55, 0.5, 0); group.add(head);
      const under = glowSprite(ctx, C, [1.3, 0.5], 0.4);
      under.position.set(0, 0.05, 0); group.add(under);
      return { group, mats, behavior: "scooter", bodyLen: 1.4, sway: 0 };
    }

    case "semi": {
      const group = new THREE.Group(); const mats = [];
      const bm = mat(C, { ei: 0.25, metal: 0.45 }); mats.push(bm);
      const cab = box(1.15, 0.95, 1.14, bm); cab.position.set(1.95, 0.78, 0); group.add(cab);
      const wind = box(0.1, 0.4, 1.0, GLASS()); wind.position.set(2.55, 0.92, 0); group.add(wind);
      const dark = new THREE.MeshStandardMaterial({ color: 0x121416, roughness: 0.75 });
      const chassis = box(4.6, 0.18, 0.9, dark); chassis.position.set(-0.2, 0.42, 0); group.add(chassis);
      const trailer = box(3.7, 1.15, 1.16, new THREE.MeshStandardMaterial({
        color: 0x16181b, roughness: 0.6, metalness: 0.3,
        emissive: 0x0e0f10, emissiveIntensity: 0.4 }));
      trailer.position.set(-0.85, 1.1, 0); group.add(trailer);
      const tEdge = neonOutline(trailer, C, 0.9); group.add(tEdge);
      for (const s of [-1, 1]) {
        const stack = new THREE.Mesh(new THREE.CylinderGeometry(0.06, 0.06, 0.7, 8), dark);
        stack.position.set(1.45, 1.35, s * 0.45); group.add(stack);
      }
      addWheels(group, [[2.2, 0.6], [2.2, -0.6], [0.7, 0.6], [0.7, -0.6],
                        [-1.7, 0.6], [-1.7, -0.6], [-2.3, 0.6], [-2.3, -0.6]], 0.3, 0.2);
      addLights(group, ctx, { front: 2.6, rear: -2.75, width: 0.95, y: 0.5, glowColor: C, glowLen: 5.4 });
      return { group, mats, behavior: "semi", trailerEdge: tEdge, bodyLen: 5.6, sway: 0.006 };
    }

    case "convoy": {
      const group = new THREE.Group(); const mats = []; const vans = [];
      for (const [i, [ox, oz]] of [[0, 0], [-2.3, 0.7], [-4.5, -0.55]].entries()) {
        const van = new THREE.Group();
        const bm = mat(C, { ei: 0.26 }); mats.push(bm);
        const body = box(1.75, 0.72, 0.95, bm); body.position.y = 0.62; van.add(body);
        const wind = box(0.08, 0.34, 0.85, GLASS()); wind.position.set(0.92, 0.74, 0); van.add(wind);
        sideStripes(van, C, 1.6, 0.5, 0.5);
        addWheels(van, [[0.6, 0.5], [0.6, -0.5], [-0.6, 0.5], [-0.6, -0.5]], 0.22, 0.16);
        const head = glowSprite(ctx, 0xffffff, 0.42, 0.9);
        head.position.set(1.0, 0.5, 0); van.add(head);
        const tail = glowSprite(ctx, 0x8c8c8c, 0.36, 0.9);
        tail.position.set(-0.95, 0.5, 0); van.add(tail);
        van.position.set(ox, 0, oz);
        van.userData.baseX = ox; van.userData.phase = i * 2.1;
        group.add(van); vans.push(van);
      }
      const under = glowSprite(ctx, C, [6.0, 0.9], 0.35);
      under.position.set(-2.2, 0.05, 0); group.add(under);
      return { group, mats, behavior: "convoy", vans, bodyLen: 6.2, sway: 0 };
    }

    case "pickup": {
      const group = new THREE.Group(); const mats = [];
      const bm = mat(C, { ei: 0.24, rough: 0.6 }); mats.push(bm);
      const hood = box(0.75, 0.3, 1.0, bm); hood.position.set(1.25, 0.46, 0); group.add(hood);
      const cab = box(0.95, 0.6, 1.0, bm); cab.position.set(0.45, 0.62, 0); group.add(cab);
      const wind = box(0.07, 0.3, 0.9, GLASS()); wind.position.set(0.95, 0.74, 0); group.add(wind);
      const bedFloor = box(1.5, 0.1, 1.0, bm); bedFloor.position.set(-0.85, 0.4, 0); group.add(bedFloor);
      for (const s of [-1, 1]) {
        const wall = box(1.5, 0.3, 0.07, bm);
        wall.position.set(-0.85, 0.56, s * 0.48); group.add(wall);
      }
      const gate = box(0.07, 0.3, 1.0, bm); gate.position.set(-1.58, 0.56, 0); group.add(gate);
      const cargo = [];
      for (const [i, [cx, cs]] of [[-0.5, 0.34], [-1.15, 0.28], [-0.8, 0.22]].entries()) {
        const cm = mat(0xcfd4d8, { ei: 0.4 }); mats.push(cm);
        const c2 = box(cs, cs, cs, cm);
        c2.position.set(cx, 0.45 + cs / 2 + 0.05, (i - 1) * 0.26);
        c2.userData.y = c2.position.y; c2.userData.ph = i * 2.3;
        group.add(c2); cargo.push(c2);
      }
      addWheels(group, [[1.0, 0.56], [1.0, -0.56], [-0.95, 0.56], [-0.95, -0.56]], 0.26, 0.2);
      addLights(group, ctx, { front: 1.65, rear: -1.6, width: 0.85, glowColor: C, glowLen: 3.4 });
      return { group, mats, behavior: "pickup", cargo, bodyLen: 3.3, sway: 0.02 };
    }

    case "towtruck": {
      const group = new THREE.Group(); const mats = [];
      const bm = mat(C, { ei: 0.26 }); mats.push(bm);
      const hood = box(0.7, 0.34, 1.0, bm); hood.position.set(1.3, 0.48, 0); group.add(hood);
      const cab = box(0.9, 0.62, 1.0, bm); cab.position.set(0.55, 0.66, 0); group.add(cab);
      const wind = box(0.07, 0.3, 0.9, GLASS()); wind.position.set(1.02, 0.8, 0); group.add(wind);
      const dark = new THREE.MeshStandardMaterial({ color: 0x141618, roughness: 0.7 });
      const bed = box(1.7, 0.16, 1.0, dark); bed.position.set(-0.85, 0.42, 0); group.add(bed);
      const boom = box(0.1, 1.3, 0.1, bm);
      boom.position.set(-1.1, 0.95, 0); boom.rotation.z = 0.7; group.add(boom);
      const hook = box(0.12, 0.18, 0.08, neon(0xe8e8e8, 0.95));
      hook.position.set(-1.72, 0.62, 0); group.add(hook);
      const strobe = glowSprite(ctx, 0xffffff, 1.3, 0.0);
      strobe.position.set(0.55, 1.15, 0); group.add(strobe);
      const beacon = box(0.16, 0.1, 0.16, neon(0xffffff, 1));
      beacon.position.set(0.55, 1.02, 0); group.add(beacon);
      addWheels(group, [[1.05, 0.56], [1.05, -0.56], [-0.9, 0.56], [-0.9, -0.56]], 0.26, 0.2);
      addLights(group, ctx, { front: 1.68, rear: -1.7, width: 0.85, glowColor: C, glowLen: 3.4 });
      return { group, mats, behavior: "towtruck", strobe, beacon, boom, hook, bodyLen: 3.5, sway: 0.014 };
    }

    default: { // unknown protocol -> generic hatchback
      const s = sedan(C);
      addLights(s.group, ctx, { front: 1.65, rear: -1.25, width: 0.85, glowColor: C, glowLen: 3.0 });
      return { group: s.group, mats: s.mats, behavior: "cruise", bodyLen: 3.0, sway: 0.012 };
    }
  }
}

let _uid = 0;

// World layout shared with main.js's road: lanes run along Z; left of the median
// flows toward the camera, right flows away — a divided night highway.
const LANES = [-18, -12, -6, 6, 12, 18];
const Z_FAR = -150;
const Z_NEAR = 56;

// Car-following: one queue per (lane, direction) so vehicles never overlap.
const GAP = 2.4;                  // min bumper-to-bumper gap, world units
const laneOccupants = new Map();  // laneKey -> Set<vehicle>

export function makeVehicle(packet, ctx) {
  const cfg = VEHICLES[packet.vehicle] || VEHICLES.coupe;
  const parts = build(packet.vehicle, cfg, ctx);
  const { group, mats } = parts;

  // size from packet bytes (gently log-scaled) modulated by the vehicle's base
  const sizeF = clamp(Math.log10((packet.size || 64) + 10) / 4, 0.6, 1.6);
  const scale = clamp(cfg.size * sizeF, 0.45, 2.4);
  group.scale.setScalar(scale);

  // latency dulls the paint job bright -> faded
  const shifted = new THREE.Color(cfg.color).lerp(FADE,
    clamp((packet.latency_ms || 8) / 120, 0, 1) * 0.5);
  for (const m of mats) { m.color.copy(shifted); if (m.emissive) m.emissive.copy(shifted); }

  // lane + direction along Z
  const lane = (Math.random() * LANES.length) | 0;
  let laneX = LANES[lane];            // single file per lane — keeps cars from overlapping
  let travel = LANES[lane] < 0 ? 1 : -1;     // +Z = toward the camera
  if (cfg.dir < 0) travel = -travel;          // tow truck hauls it back the other way

  // SYN-scan "interceptors" patrol the median, not the regular lanes
  const onMedian = packet.vehicle === "police";
  if (onMedian) {
    travel = Math.random() < 0.5 ? 1 : -1;
    laneX = travel > 0 ? -1.9 : 1.9;          // ride just off the centre line
  }

  const zStart = travel > 0 ? Z_FAR : Z_NEAR;
  const zEnd = travel > 0 ? Z_NEAR : Z_FAR;

  const speedF = clamp((packet.ttl || 64) / 64, 0.4, 2.2) * cfg.speed;
  const crossSec = clamp(36 / speedF, 6, 60);
  const vz = (zEnd - zStart) / crossSec;
  const sgn = Math.sign(vz);

  group.position.set(laneX, 0, zStart);
  group.rotation.y = travel > 0 ? -Math.PI / 2 : Math.PI / 2;

  // light trail — long-exposure streak behind the vehicle
  const tLen = clamp(Math.abs(vz) * (parts.trailBoost || 1.0) * 1.4, 4, 18);
  const trailColor = travel > 0 ? 0xe8e8e8 : 0x8c8c8c;
  const trail = new THREE.Mesh(
    new THREE.PlaneGeometry(tLen, 0.55),
    new THREE.MeshBasicMaterial({
      map: trailTex(), color: trailColor, transparent: true, opacity: 0.5,
      blending: THREE.AdditiveBlending, depthWrite: false, side: THREE.DoubleSide,
    }));
  trail.rotation.x = -Math.PI / 2;
  trail.position.set(-(parts.bodyLen / 2 + tLen / 2 - 0.6), 0.12, 0);
  group.add(trail);

  const hit = new THREE.Mesh(new THREE.SphereGeometry(1.6, 8, 6),
    new THREE.MeshBasicMaterial({ visible: false }));
  hit.position.y = 0.5;
  group.add(hit);
  ctx.scene.add(group);

  // suspicious-traffic marker — pulsing MAGENTA wireframe box + ground ring;
  // the only saturated color anywhere in the scene, so a flag reads instantly
  let threatMark = null;
  if (packet.threat) {
    const col = THREAT_ACCENT;
    const bw = parts.bodyLen * 1.06, bh = 1.6, bd = 1.5;
    const outline = new THREE.LineSegments(
      new THREE.EdgesGeometry(new THREE.BoxGeometry(bw, bh, bd)),
      new THREE.LineBasicMaterial({ color: col, transparent: true, opacity: 0.95,
        blending: THREE.AdditiveBlending, depthWrite: false }));
    outline.position.y = bh / 2 - 0.12; group.add(outline);
    const ring = new THREE.Mesh(new THREE.TorusGeometry(Math.max(bw, 1.8) * 0.6, 0.06, 8, 32),
      new THREE.MeshBasicMaterial({ color: col, transparent: true, opacity: 0.7,
        blending: THREE.AdditiveBlending, depthWrite: false }));
    ring.rotation.x = -Math.PI / 2; ring.position.y = 0.16; group.add(ring);
    threatMark = { outline, ring };
  }

  const phase = Math.random() * 6.28;
  const lossAt = 0.35 + Math.random() * 0.35;

  const cr = {
    packet, group, parts, cfg, hit,
    laneX, zStart, zEnd, vz, travel, scale, color: shifted.getHex(),
    progress: 0, fading: false, fadeT: 0, dissolved: false, id: ++_uid,
  };
  hit.userData.vehicle = cr;

  // register in this lane's queue for car-following
  cr.laneKey = (onMedian ? "median" : lane) + ":" + (travel > 0 ? 1 : -1);
  cr.halfLen = (parts.bodyLen * scale) / 2;
  {
    let set = laneOccupants.get(cr.laneKey);
    if (!set) laneOccupants.set(cr.laneKey, set = new Set());
    set.add(cr);
  }

  cr.update = function (dt, time) {
    if (this.fading) {
      this.fadeT += dt;
      const k = clamp(1 - this.fadeT / 0.5, 0, 1);
      this.group.scale.setScalar(this.scale * k);
      for (const m of mats) { m.transparent = true; m.opacity = k; }
      return this.fadeT < 0.5;
    }

    // free-flow advance along the travel axis, then clamp behind the car ahead
    const cur = this.group.position.z;
    let s = cur * sgn + Math.abs(this.vz) * dt;       // distance along direction of travel
    const set = laneOccupants.get(this.laneKey);
    if (set) {
      let leaderS = Infinity;
      for (const o of set) {
        if (o === this || o.fading) continue;
        const os = o.group.position.z * sgn;
        if (os > cur * sgn) {                          // o is ahead of us
          const lim = os - (this.halfLen + o.halfLen + GAP);
          if (lim < leaderS) leaderS = lim;
        }
      }
      if (s > leaderS) s = leaderS;                    // don't drive through the leader
    }
    this.group.position.z = s * sgn;
    this.progress = (this.group.position.z - this.zStart) / (this.zEnd - this.zStart);

    if (this.packet.lost && !this.dissolved && this.progress > lossAt) {
      this.dissolved = true; this.fading = true;
      ctx.spawnBurst(this.group.position, this.color);
      return true;
    }
    if (this.progress > 1.05) return false;

    const p = parts;
    if (p.sway) this.group.rotation.z = Math.sin(time * 2.1 + phase) * p.sway;

    if (threatMark) {
      const b = 0.55 + 0.45 * Math.sin(time * 6 + phase);
      threatMark.outline.material.opacity = 0.45 + b * 0.5;
      threatMark.ring.material.opacity = 0.25 + b * 0.5;
      threatMark.ring.rotation.z += dt * 1.4;
    }

    switch (p.behavior) {
      case "bike": {
        const w = Math.sin(time * 0.9 + phase);
        this.group.position.x = this.laneX + w * 1.3;   // gentle weave, stays in lane
        p.lean.rotation.x = Math.cos(time * 0.9 + phase) * 0.34 * sgn;
        break;
      }
      case "police": {
        const on = (time * 7) % 2 < 1;
        p.red.visible = on; p.blue.visible = !on;
        p.redGlow.material.opacity = on ? 0.85 : 0;
        p.blueGlow.material.opacity = on ? 0 : 0.85;
        break;
      }
      case "taxi":
        p.sign.material.opacity = 0.65 + Math.sin(time * 4 + phase) * 0.35;
        p.signGlow.material.opacity = 0.3 + Math.sin(time * 4 + phase) * 0.25;
        break;
      case "pickup":
        for (const c of p.cargo) {
          c.position.y = c.userData.y + Math.abs(Math.sin(time * 7 + c.userData.ph)) * 0.06;
          c.rotation.y = Math.sin(time * 5 + c.userData.ph) * 0.2;
        }
        this.group.position.x = this.laneX + Math.sin(time * 11 + phase) * 0.06;
        break;
      case "towtruck": {
        const on = (time * 4) % 2 < 1;
        p.strobe.material.opacity = on ? 0.8 : 0.1;
        p.beacon.material.opacity = on ? 1 : 0.35;
        p.boom.rotation.z = 0.7 + Math.sin(time * 1.6 + phase) * 0.04;
        p.hook.position.y = 0.62 + Math.sin(time * 1.6 + phase) * 0.05;
        break;
      }
      case "convoy":
        for (const van of p.vans) {
          van.position.x = van.userData.baseX + Math.sin(time * 1.5 + van.userData.phase) * 0.12;
          van.position.y = Math.abs(Math.sin(time * 5 + van.userData.phase)) * 0.02;
        }
        break;
      case "semi":
        p.trailerEdge.material.opacity = 0.78 + Math.sin(time * 9 + phase) * 0.12;
        break;
      case "wedge":
        for (const o of p.outlines)
          o.material.opacity = 0.65 + Math.sin(time * 3 + phase) * 0.3;
        break;
      case "scooter":
        this.group.position.y = Math.abs(Math.sin(time * 9 + phase)) * 0.02;
        break;
    }
    return true;
  };

  cr.dispose = function () {
    const set = laneOccupants.get(this.laneKey);
    if (set) set.delete(this);
    ctx.scene.remove(this.group);
    this.group.traverse((o) => {
      if (o.geometry) o.geometry.dispose();
      if (o.material) {
        const ms = Array.isArray(o.material) ? o.material : [o.material];
        ms.forEach((m) => m.dispose()); // shared glow/trail textures left intact
      }
    });
  };

  return cr;
}
