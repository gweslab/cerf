import * as THREE from 'three';
import { SVGLoader } from 'three/addons/loaders/SVGLoader.js';
import { EffectComposer } from 'three/addons/postprocessing/EffectComposer.js';
import { ShaderPass } from 'three/addons/postprocessing/ShaderPass.js';
import { UnrealBloomPass } from 'three/addons/postprocessing/UnrealBloomPass.js';
import { FXAAShader } from 'three/addons/shaders/FXAAShader.js';
import polygonClipping from 'polygon-clipping';
import { release, studioEnvironment } from './environment.js';
import { MultisampledRenderPass } from './multisampled_render_pass.js';

const BODY = 0.8;
const RISE = 0.3;
const BEVEL = 0.03;
const HEIGHT = 1.275;
const KEY = 1.0909;
const AMBIENT = 0.8197;
const FOV = 24;
const DISTANCE = 60;
const GLOW_SPAN = 2.1;
const BLOOM_LEVELS = [1.0, 0.8, 0.6, 0, 0];
const BLOOM = 0.05;
const BLOOM_RADIUS = 0;
const BLOOM_THRESHOLD = 0.9;
const ABERRATION = 0.0035;
const OVERSCAN = 0.08;
const MAX_PIXEL_RATIO = 2;
const SCENE_SAMPLES = 4;
const MAX_PIXELS = 8e6;
const FOLLOW_SCALE_LIMIT = Math.log(1.15);

const FULL_SCREEN_VERTEX = `
  varying vec2 vUv;
  void main() {
    vUv = uv;
    gl_Position = projectionMatrix * modelViewMatrix * vec4(position, 1.0);
  }
`;

const StraightAlphaOutputShader = {
  uniforms: {
    tDiffuse: { value: null },
  },
  vertexShader: FULL_SCREEN_VERTEX,
  fragmentShader: `
    uniform sampler2D tDiffuse;
    varying vec2 vUv;
    void main() {
      vec4 color = texture2D(tDiffuse, vUv);
      float alpha = clamp(color.a, 0.0, 1.0);
      gl_FragColor = vec4(alpha > 0.0 ? color.rgb / alpha : vec3(0.0), alpha);
      #include <colorspace_fragment>
    }
  `,
};

const ChromaticAberrationShader = {
  uniforms: {
    tDiffuse: { value: null },
    uOffset: { value: ABERRATION },
  },
  vertexShader: FULL_SCREEN_VERTEX,
  fragmentShader: `
    uniform sampler2D tDiffuse;
    uniform float uOffset;
    varying vec2 vUv;
    void main() {
      vec2 dir = vUv - 0.5;
      float strength = length(dir) * uOffset;
      vec4 base = texture2D(tDiffuse, vUv);
      float r = texture2D(tDiffuse, vUv + dir * strength).r;
      float b = texture2D(tDiffuse, vUv - dir * strength).b;
      gl_FragColor = vec4(r, base.g, b, base.a);
    }
  `,
};

function glowTexture() {
  const size = 256;
  const canvas = document.createElement('canvas');
  canvas.width = canvas.height = size;
  const ctx = canvas.getContext('2d');
  const fill = ctx.createRadialGradient(size / 2, size / 2, 0, size / 2, size / 2, size / 2);
  fill.addColorStop(0, 'rgba(255, 255, 255, 1)');
  fill.addColorStop(0.45, 'rgba(255, 255, 255, 1)');
  fill.addColorStop(0.7, 'rgba(255, 255, 255, 0.35)');
  fill.addColorStop(1, 'rgba(255, 255, 255, 0)');
  ctx.fillStyle = fill;
  ctx.fillRect(0, 0, size, size);
  const texture = new THREE.CanvasTexture(canvas);
  texture.colorSpace = THREE.SRGBColorSpace;
  return texture;
}

function gradientOf(doc, id) {
  const node = doc.querySelector(`[id="${id}"]`);
  return {
    x1: +node.getAttribute('x1'), y1: +node.getAttribute('y1'),
    x2: +node.getAttribute('x2'), y2: +node.getAttribute('y2'),
    stops: [...node.querySelectorAll('stop')].map(s => ({
      offset: +(s.getAttribute('offset') ?? 0),
      color: s.getAttribute('stop-color'),
    })),
  };
}

function readPart(text) {
  const doc = new DOMParser().parseFromString(text, 'image/svg+xml');
  for (const node of doc.querySelectorAll('[fill^="url("]')) {
    const id = node.getAttribute('fill').slice(5, -1);
    node.setAttribute('data-gradient', id);
    node.setAttribute('fill', gradientOf(doc, id).stops[0].color);
  }
  return { doc, paths: new SVGLoader().parse(new XMLSerializer().serializeToString(doc)).paths };
}

const fillOf = path => path.userData.style.fill;
const gradientIdOf = path => path.userData.node.getAttribute('data-gradient');
const srgb = css => new THREE.Color().setStyle(css, THREE.SRGBColorSpace);
const lacquer = { roughness: 1, specularIntensity: 0, clearcoat: 1, clearcoatRoughness: 0.06 };

function paintTexture(viewBox, renderer, draw) {
  const size = 2048;
  const canvas = document.createElement('canvas');
  canvas.width = canvas.height = size;
  const ctx = canvas.getContext('2d');
  ctx.setTransform(size / viewBox[2], 0, 0, size / viewBox[3], 0, 0);
  draw(ctx);
  const texture = new THREE.CanvasTexture(canvas);
  texture.colorSpace = THREE.SRGBColorSpace;
  texture.flipY = false;
  texture.repeat.set(1 / viewBox[2], 1 / viewBox[3]);
  texture.anisotropy = renderer.capabilities.getMaxAnisotropy();
  return texture;
}

function paintPath(ctx, doc, path) {
  const id = gradientIdOf(path);
  if (id) {
    const g = gradientOf(doc, id);
    const fill = ctx.createLinearGradient(g.x1, g.y1, g.x2, g.y2);
    for (const s of g.stops) fill.addColorStop(s.offset, s.color);
    ctx.fillStyle = fill;
  } else {
    ctx.fillStyle = fillOf(path);
  }
  ctx.fill(new Path2D(path.userData.node.getAttribute('d')),
    path.userData.style.fillRule === 'evenodd' ? 'evenodd' : 'nonzero');
}

function polygonsOf(path) {
  return SVGLoader.createShapes(path).map(s => {
    const { shape, holes } = s.extractPoints(64);
    return [shape, ...holes].map(ring => ring.map(p => [p.x, p.y]));
  });
}

function outerDiscOf(path) {
  return polygonClipping.union(SVGLoader.createShapes(path).map(s => [s.extractPoints(64).shape.map(p => [p.x, p.y])]));
}

function shapesOf(multiPolygon) {
  return multiPolygon.map(polygon => {
    const [outer, ...holes] = polygon.map(ring => ring.slice(0, -1).map(([x, y]) => new THREE.Vector2(x, y)));
    const shape = new THREE.Shape(outer);
    shape.holes = holes.map(h => new THREE.Path(h));
    return shape;
  });
}

function prismOf(shapes, height, bevel, S) {
  const geometry = new THREE.ExtrudeGeometry(shapes, {
    depth: Math.max(height - 2 * bevel, 0.001 * S),
    curveSegments: 96,
    bevelEnabled: bevel > 0,
    bevelThickness: bevel,
    bevelSize: bevel,
    bevelOffset: -bevel,
    bevelSegments: 3,
  });
  geometry.translate(0, 0, bevel);
  return geometry;
}

function boxOf(path) {
  return new THREE.Box2().setFromPoints(SVGLoader.createShapes(path).flatMap(s => s.getPoints()));
}

const widthOf = path => { const box = boxOf(path); return box.max.x - box.min.x; };
const isWhole = path => path.subPaths.every(sub => sub.curves.every(c => c.isLineCurve));

function tileHeights(boxes) {
  const heights = new Map();
  for (const row of new Set(boxes.map(b => b.row))) {
    const line = boxes.filter(b => b.row === row).sort((a, b) => a.column - b.column);
    const first = line[0];
    const last = line.filter(b => isWhole(b.path)).at(-1);
    const ratio = Math.pow(widthOf(last.path) / widthOf(first.path), 1 / (last.column - first.column));
    for (const b of line) heights.set(b, RISE * widthOf(first.path) * Math.pow(ratio, b.column - first.column));
  }
  return heights;
}

function slabOf(ringPath, platePaths, S) {
  const outline = polygonClipping.union(outerDiscOf(ringPath), ...platePaths.map(polygonsOf));
  const geometry = prismOf(shapesOf(outline), BODY * S, 0, S);
  geometry.translate(0, 0, -BODY * S);
  return geometry;
}

function paintSides(geometry, center, radius, rimEdge, S) {
  const position = geometry.attributes.position;
  const colors = new Float32Array(position.count * 3);
  const wingEdge = srgb('white');
  for (const group of geometry.groups.filter(g => g.materialIndex === 1)) {
    for (let i = group.start; i < group.start + group.count; i += 3) {
      let x = 0, y = 0;
      for (let k = 0; k < 3; k++) { x += position.getX(i + k) / 3; y += position.getY(i + k) / 3; }
      const c = Math.abs(Math.hypot(x - center.x, y - center.y) - radius) < 0.05 * S ? rimEdge : wingEdge;
      for (let k = 0; k < 3; k++) colors.set([c.r, c.g, c.b], (i + k) * 3);
    }
  }
  geometry.setAttribute('color', new THREE.BufferAttribute(colors, 3));
}

function buildModel(sources, renderer) {
  const parts = Object.fromEntries(Object.entries(sources).map(([name, text]) => [name, readPart(text)]));
  const named = prefix => Object.keys(parts).filter(n => n.startsWith(prefix)).sort();
  const frame = parts.frame;
  const viewBox = frame.doc.documentElement.getAttribute('viewBox').split(/\s+/).map(Number);
  const S = viewBox[2] / 16;
  const ringPath = frame.paths.find(p => p.userData.style.fillRule === 'evenodd');
  const platePaths = named('plate_').map(n => parts[n].paths[0]);
  const boxes = named('box_').map(n => {
    const [, row, column] = n.match(/^box_(\d+)_(\d+)$/).map(Number);
    return { row, column, path: parts[n].paths[0] };
  });
  const ringGradient = gradientOf(frame.doc, gradientIdOf(ringPath));

  const art = new THREE.Group();
  const ringBox = boxOf(ringPath);
  const center = ringBox.getCenter(new THREE.Vector2());
  const radius = (ringBox.max.x - ringBox.min.x) / 2;
  art.scale.set(1 / S, -1 / S, 1 / S);
  art.position.set(-center.x / S, center.y / S, 0);

  const top = paintTexture(viewBox, renderer, ctx => {
    for (const path of frame.paths) paintPath(ctx, frame.doc, path);
    for (const path of platePaths) paintPath(ctx, frame.doc, path);
  });
  const slab = slabOf(ringPath, platePaths, S);
  paintSides(slab, center, radius, srgb(ringGradient.stops.at(-1).color), S);
  art.add(new THREE.Mesh(slab, [
    new THREE.MeshPhysicalMaterial({ map: top, ...lacquer, clearcoatRoughness: 0.12 }),
    new THREE.MeshPhysicalMaterial({ vertexColors: true, ...lacquer }),
  ]));

  const heights = tileHeights(boxes);
  for (const b of boxes) {
    const mesh = new THREE.Mesh(prismOf(SVGLoader.createShapes(b.path), heights.get(b), BEVEL * S, S),
      new THREE.MeshPhysicalMaterial({ color: srgb(fillOf(b.path)), ...lacquer }));
    mesh.scale.z = HEIGHT;
    art.add(mesh);
  }

  art.traverse(o => { if (o.isMesh) { o.castShadow = true; o.receiveShadow = true; } });

  const diameter = 2 * radius / S;
  const bounds = new THREE.Box3().setFromObject(art);
  return {
    object: art,
    diameter,
    extent: {
      left: -bounds.min.x / diameter,
      right: bounds.max.x / diameter,
      top: bounds.max.y / diameter,
      bottom: -bounds.min.y / diameter,
    },
  };
}

export class Logo3d {
  constructor(host, followsScroll) {
    const renderer = new THREE.WebGLRenderer({ antialias: false, alpha: true });
    renderer.setClearColor(0x000000, 0);
    renderer.autoClear = false;
    renderer.outputColorSpace = THREE.SRGBColorSpace;
    renderer.toneMapping = THREE.NoToneMapping;
    renderer.shadowMap.enabled = true;
    renderer.shadowMap.type = THREE.PCFShadowMap;
    this.host = host;
    this.renderer = renderer;
    this.width = 0;
    this.height = 0;
    this.ratio = 0;
    this.margin = { x: 0, y: 0 };
    this.overscan = followsScroll ? OVERSCAN : 0;
    this.disposed = false;
    this.compiling = null;

    const scene = new THREE.Scene();
    scene.add(new THREE.AmbientLight(0xffffff, AMBIENT));
    const key = new THREE.DirectionalLight(0xffffff, KEY);
    key.position.set(-12, 15, 40);
    key.castShadow = true;
    key.shadow.mapSize.set(2048, 2048);
    Object.assign(key.shadow.camera, { left: -10, right: 10, top: 10, bottom: -10, near: 1, far: 100 });
    key.shadow.bias = -0.0004;
    key.shadow.normalBias = 0.02;
    scene.add(key);
    this.scene = scene;

    this.camera = new THREE.PerspectiveCamera(FOV, 1, 1, 200);
    this.camera.position.z = DISTANCE;

    this.pivot = new THREE.Group();
    scene.add(this.pivot);
    this.model = null;
    this.drawn = null;

    this.backdrop = new THREE.Scene();
    this.backdropPivot = new THREE.Group();
    this.backdrop.add(this.backdropPivot);
    this.glow = new THREE.Mesh(new THREE.PlaneGeometry(1, 1),
      new THREE.MeshBasicMaterial({ map: glowTexture(), transparent: true, depthWrite: false }));
    this.glow.position.z = -BODY - 1.5;
    this.backdropPivot.add(this.glow);

    const target = new THREE.WebGLRenderTarget(1, 1, { type: THREE.HalfFloatType });
    this.composer = new EffectComposer(renderer, target);
    this.scenePass = new MultisampledRenderPass(scene, this.camera, SCENE_SAMPLES);
    this.composer.addPass(this.scenePass);
    this.bloom = new UnrealBloomPass(new THREE.Vector2(1, 1), BLOOM, BLOOM_RADIUS, BLOOM_THRESHOLD);
    this.bloom.compositeMaterial.uniforms.bloomFactors.value = BLOOM_LEVELS;
    this.composer.addPass(this.bloom);
    this.composer.addPass(new ShaderPass(ChromaticAberrationShader));
    this.fxaa = new ShaderPass(FXAAShader);
    this.composer.addPass(this.fxaa);
    const output = new ShaderPass(StraightAlphaOutputShader);
    Object.assign(output.material, { transparent: true, blending: THREE.NormalBlending });
    this.composer.addPass(output);

    renderer.domElement.className = 'cerf-scene-canvas';
    host.appendChild(renderer.domElement);
  }

  async load(url) {
    const [response, environment] = await Promise.all([fetch(url), studioEnvironment(this.renderer)]);
    if (this.disposed) {
      environment.dispose();
      return null;
    }
    this.scene.environment = environment;
    if (!response.ok) throw new Error(url + ': HTTP ' + response.status);
    const parts = await response.json();
    if (this.disposed) return null;
    const model = buildModel(parts, this.renderer);
    this.model = model;
    this.pivot.add(model.object);
    this.glow.scale.setScalar(model.diameter * GLOW_SPAN);
    await this.compile();
    return model;
  }

  async compile() {
    const renderer = this.renderer;
    const quad = new THREE.PlaneGeometry(2, 2);
    const sceneOf = passes => {
      const scene = new THREE.Scene();
      for (const pass of passes) {
        for (const material of Object.values(pass).flat().filter(value => value?.isMaterial)) {
          scene.add(new THREE.Mesh(quad, material));
        }
      }
      return scene;
    };
    const passes = this.composer.passes;
    renderer.setRenderTarget(this.composer.readBuffer);
    const offscreen = [
      renderer.compileAsync(this.scene, this.camera),
      renderer.compileAsync(sceneOf(passes.slice(0, -1)), this.camera),
    ];
    renderer.setRenderTarget(null);
    this.compiling = Promise.all([
      ...offscreen,
      renderer.compileAsync(this.backdrop, this.camera),
      renderer.compileAsync(sceneOf(passes.slice(-1)), this.camera),
    ]);
    await this.compiling;
    quad.dispose();
  }

  setGlow(color, opacity) {
    this.glow.material.color.setStyle(color, THREE.SRGBColorSpace);
    this.glow.material.opacity = opacity;
  }

  render(pose) {
    const width = this.host.clientWidth;
    const height = this.host.clientHeight;
    const margin = { x: Math.round(width * this.overscan), y: Math.round(height * this.overscan) };
    const fullWidth = width + 2 * margin.x;
    const fullHeight = height + 2 * margin.y;
    const ratio = Math.min(window.devicePixelRatio, MAX_PIXEL_RATIO, Math.sqrt(MAX_PIXELS / (fullWidth * fullHeight)));
    if (width !== this.width || height !== this.height || ratio !== this.ratio) {
      this.width = width;
      this.height = height;
      this.ratio = ratio;
      this.margin = margin;
      this.renderer.setPixelRatio(ratio);
      this.composer.setPixelRatio(ratio);
      this.renderer.setSize(fullWidth, fullHeight, false);
      this.composer.setSize(fullWidth, fullHeight);
      this.fxaa.material.uniforms.resolution.value.set(1 / (fullWidth * ratio), 1 / (fullHeight * ratio));
      Object.assign(this.renderer.domElement.style, {
        left: -margin.x + 'px', top: -margin.y + 'px', width: fullWidth + 'px', height: fullHeight + 'px',
      });
    }
    const camera = this.camera;
    const unit = fullHeight / (2 * DISTANCE * Math.tan(THREE.MathUtils.degToRad(FOV / 2)));
    camera.aspect = fullWidth / fullHeight;
    camera.zoom = pose.size / this.model.diameter / unit;
    camera.setViewOffset(fullWidth, fullHeight, fullWidth / 2 - (pose.x + margin.x),
      fullHeight / 2 - (pose.y + margin.y), fullWidth, fullHeight);
    camera.updateProjectionMatrix();
    this.pivot.rotation.set(pose.pitch, pose.yaw, 0);
    this.backdropPivot.rotation.copy(this.pivot.rotation);
    this.renderer.setRenderTarget(null);
    this.renderer.clear();
    this.renderer.render(this.backdrop, camera);
    this.composer.render();
    this.renderer.domElement.style.transform = '';
    this.drawn = { x: pose.x, y: pose.y, size: pose.size };
  }

  follows(pose) {
    const drawn = this.drawn;
    if (!drawn || this.host.clientWidth !== this.width || this.host.clientHeight !== this.height) return false;
    const scale = pose.size / drawn.size;
    if (Math.abs(Math.log(scale)) >= FOLLOW_SCALE_LIMIT) return false;
    const covers = (at, shift, extent, margin) =>
      at + scale * (-margin - at) + shift <= 0 && at + scale * (extent + margin - at) + shift >= extent;
    return covers(drawn.x, pose.x - drawn.x, this.width, this.margin.x) &&
      covers(drawn.y, pose.y - drawn.y, this.height, this.margin.y);
  }

  follow(pose) {
    const drawn = this.drawn;
    const canvas = this.renderer.domElement;
    canvas.style.transformOrigin = `${drawn.x + this.margin.x}px ${drawn.y + this.margin.y}px`;
    canvas.style.transform = `translate(${(pose.x - drawn.x).toFixed(1)}px, ${(pose.y - drawn.y).toFixed(1)}px) ` +
      `scale(${(pose.size / drawn.size).toFixed(4)})`;
  }

  dispose() {
    this.disposed = true;
    this.renderer.domElement.remove();
    Promise.resolve(this.compiling).then(() => {
      this.scenePass.dispose();
      this.bloom.dispose();
      this.composer.dispose();
      release(this.pivot);
      release(this.backdrop);
      this.scene.environment?.dispose();
      this.renderer.dispose();
      this.renderer.forceContextLoss();
    });
  }
}
