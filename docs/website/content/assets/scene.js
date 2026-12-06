const MAX_BLUR = 5;
const BASE_DIM = 0.2;
const MAX_DIM = 0.45;
const ZOOM = 0.5;
const SETTLED = 1.14;
const GAP = 0.04;
const MAX_YAW = 0.42;
const MAX_PITCH = 0.28;
const REST_YAW = -0.24;
const REST_PITCH = -0.08;
const FOLLOW = 3.5;
const INTRO_MS = 1800;
const SCROLL_SETTLE_MS = 150;
const INTRO_YAW = -0.9;
const INTRO_PITCH = 0.2;
const INTRO_SCALE = 0.84;
const WIDE = '(min-width: 60em)';

const clamp = (v, lo, hi) => Math.min(Math.max(v, lo), hi);
const smooth = t => t * t * (3 - 2 * t);
const easeOut = t => 1 - Math.pow(1 - t, 3);
const mix = (a, b, t) => a + (b - a) * t;

class HeroScene {
  constructor(host, overlay) {
    this.host = host;
    this.overlay = overlay;
    this.wide = matchMedia(WIDE);
    this.still = matchMedia('(prefers-reduced-motion: reduce)').matches;
    this.hover = matchMedia('(hover: hover)').matches;
    this.mode = 'loading';
    this.stopped = false;
    this.logo = null;
    this.model = null;
    this.heroPose = null;
    this.pointer = null;
    this.yaw = REST_YAW;
    this.pitch = REST_PITCH;
    this.idle = null;
    this.idleClock = 0;
    this.turning = false;
    this.start = performance.now();
    this.last = 0;
    this.dirty = true;
    this.styles = {};
    this.listeners = [];
    this.observer = new MutationObserver(() => this.measure());
    this.tick = this.tick.bind(this);

    this.scrolledAt = -Infinity;
    this.listen(window, 'scroll', () => {
      this.dirty = true;
      this.scrolledAt = performance.now();
    }, { passive: true });
    this.listen(window, 'resize', () => this.measure(), { passive: true });
    if (this.hover && !this.still) {
      this.listen(window, 'mousemove', e => { this.pointer = { x: e.clientX, y: e.clientY }; }, { passive: true });
      this.listen(document.documentElement, 'mouseleave', () => { this.pointer = null; });
    }
    document.fonts.ready.then(() => { if (!this.stopped) this.measure(); });
    this.measure();
    this.frame = requestAnimationFrame(this.tick);
    this.load();
  }

  listen(target, type, handler, options) {
    target.addEventListener(type, handler, options);
    this.listeners.push(() => target.removeEventListener(type, handler, options));
  }

  async load() {
    try {
      const { Logo3d } = await import('./logo3d.js?v=3');
      if (this.stopped) return;
      this.logo = new Logo3d(this.host, !this.hover);
      this.model = await this.logo.load(this.host.dataset.parts);
    } catch (error) {
      if (this.stopped) return;
      console.warn('3D logo unavailable, showing the flat logo:', error);
      if (this.logo) this.logo.dispose();
      this.logo = null;
      this.mode = 'flat';
      this.host.classList.add('cerf-scene--flat');
      this.dirty = true;
      return;
    }
    if (this.stopped) return;
    this.observer.observe(document.body, { attributes: true, attributeFilter: ['data-md-color-scheme'] });
    this.mode = '3d';
    this.host.classList.add('cerf-scene--3d');
    this.start = performance.now();
    this.measure();
  }

  measure() {
    this.dirty = true;
    const style = getComputedStyle(this.host);
    this.rest = parseFloat(style.getPropertyValue('--cerf-scene-opacity'));
    if (this.logo) {
      this.logo.setGlow(style.getPropertyValue('--cerf-primary').trim(),
                        parseFloat(style.getPropertyValue('--cerf-scene-glow')));
    }
    const main = document.querySelector('.cerf-hero-main');
    if (!this.model || !main) {
      this.heroPose = null;
      return;
    }
    const w = window.innerWidth;
    const h = window.innerHeight;
    const text = main.getBoundingClientRect();
    const header = document.querySelector('.md-header');
    const tabs = document.querySelector('.md-tabs');
    const bar = Math.max(header ? header.offsetHeight : 0,
                         tabs ? tabs.getBoundingClientRect().bottom + window.scrollY : 0);
    const left = text.right + window.scrollX + GAP * w;
    const right = w * (1 - GAP);
    const top = bar + GAP * h;
    const bottom = h * (1 - GAP);
    const ext = this.model.extent;
    const size = Math.min((right - left) / (ext.left + ext.right),
                          (bottom - top) / (ext.top + ext.bottom));
    const spare = right - left - (ext.left + ext.right) * size;
    const middle = (text.top + text.bottom) / 2 + window.scrollY;
    this.heroPose = {
      x: left + spare / 2 + ext.left * size,
      y: clamp(middle, top + ext.top * size, bottom - ext.bottom * size),
      size,
    };
  }

  setStyle(target, property, value) {
    const key = (target === this.host ? 'h.' : 'o.') + property;
    if (this.styles[key] === value) return;
    this.styles[key] = value;
    target.style[property] = value;
  }

  tick(now) {
    this.frame = requestAnimationFrame(this.tick);
    const dt = Math.min((now - (this.last || now)) / 1000, 0.1);
    this.last = now;

    const w = window.innerWidth;
    const h = window.innerHeight;
    const max = document.documentElement.scrollHeight - h;
    const progress = max > 0 ? clamp(window.scrollY / max, 0, 1) : 0;
    const wide = this.wide.matches && this.mode !== 'flat';
    const settle = wide ? smooth(clamp(window.scrollY / h, 0, 1)) : 1;

    this.setStyle(this.overlay, 'opacity', (settle * BASE_DIM + progress * (MAX_DIM - BASE_DIM)).toFixed(3));
    this.setStyle(this.host, 'filter', progress > 0 ? 'blur(' + (progress * MAX_BLUR).toFixed(2) + 'px)' : 'none');
    if (this.mode !== '3d') return;

    const intro = this.still ? 1 : easeOut(clamp((now - this.start) / INTRO_MS, 0, 1));
    this.setStyle(this.host, 'opacity', ((1 - settle * (1 - this.rest)) * intro).toFixed(3));

    const centre = { x: w / 2, y: h / 2, size: SETTLED * Math.min(w, h) };
    const from = wide && this.heroPose ? this.heroPose : centre;
    const pose = {
      x: mix(from.x, centre.x, settle),
      y: mix(from.y, centre.y, settle),
      size: mix(from.size, centre.size, settle) * (1 + progress * ZOOM) * mix(INTRO_SCALE, 1, intro),
    };

    const scrolling = !this.hover && intro >= 1 && now - this.scrolledAt < SCROLL_SETTLE_MS;
    if (!scrolling) {
      const attention = 1 - settle * 0.6;
      const yawGoal = this.pointer
        ? clamp((this.pointer.x - pose.x) / (w * 0.5), -1, 1) * MAX_YAW * attention
        : REST_YAW * (1 - settle);
      const pitchGoal = this.pointer
        ? clamp((this.pointer.y - pose.y) / (h * 0.5), -1, 1) * MAX_PITCH * attention
        : REST_PITCH * (1 - settle);
      const idleGoal = this.still ? 0 : 1 - settle;
      if (this.idle === null) this.idle = idleGoal;
      const k = 1 - Math.exp(-dt * FOLLOW);
      this.yaw += (yawGoal - this.yaw) * k;
      this.pitch += (pitchGoal - this.pitch) * k;
      this.idle += (idleGoal - this.idle) * k;
      this.idleClock += dt;
      this.turning = Math.abs(yawGoal - this.yaw) > 1e-4 || Math.abs(pitchGoal - this.pitch) > 1e-4 ||
        Math.abs(idleGoal - this.idle) > 1e-4;
    }

    const t = this.idleClock;
    pose.yaw = this.yaw + this.idle * Math.sin(t * 0.45) * 0.08 + (1 - intro) * INTRO_YAW;
    pose.pitch = this.pitch + this.idle * Math.sin(t * 0.33 + 1) * 0.05 + (1 - intro) * INTRO_PITCH;
    pose.y += this.idle * Math.sin(t * 0.6) * 0.012 * pose.size;

    if (scrolling && this.logo.follows(pose)) {
      this.logo.follow(pose);
      this.dirty = true;
      return;
    }
    if (!(this.dirty || this.turning || this.idle > 1e-4 || intro < 1)) return;
    this.dirty = false;
    this.logo.render(pose);
  }

  stop() {
    this.stopped = true;
    cancelAnimationFrame(this.frame);
    for (const off of this.listeners) off();
    this.observer.disconnect();
    if (this.logo) this.logo.dispose();
  }
}

let active = null;

function arm() {
  if (active) active.stop();
  active = null;
  const host = document.querySelector('.cerf-scene');
  const overlay = document.querySelector('.cerf-scene-overlay');
  if (host && overlay) active = new HeroScene(host, overlay);
}

if (typeof document$ !== 'undefined') {
  document$.subscribe(arm);
} else {
  arm();
}
