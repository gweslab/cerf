import * as THREE from './vendor/three/three.module.min.js';

export function release(root) {
  root.traverse(o => {
    if (!o.isMesh) return;
    o.geometry.dispose();
    for (const m of [].concat(o.material)) {
      if (m.map) m.map.dispose();
      m.dispose();
    }
  });
}

export function studioTarget(renderer) {
  const room = new THREE.Scene();
  room.background = new THREE.Color(0x000000);
  const softbox = (x, y, z, w, h, power) => {
    const panel = new THREE.Mesh(new THREE.PlaneGeometry(w, h),
      new THREE.MeshBasicMaterial({ color: new THREE.Color().setScalar(power), side: THREE.DoubleSide }));
    panel.position.set(x, y, z);
    panel.lookAt(0, 0, 0);
    room.add(panel);
  };
  softbox(-4.5, 5.5, 8, 6, 1.4, 14);
  softbox(8, -2, 7.5, 1.6, 8, 9);
  softbox(1, 9, 6, 8, 1.2, 7);
  softbox(-7, -6, 5, 3, 3, 4);
  softbox(0, 0, -10, 14, 14, 0.6);
  const generator = new THREE.PMREMGenerator(renderer);
  const target = generator.fromScene(room, 0);
  generator.dispose();
  release(room);
  return target;
}

function textureOf({ pixels, width, height }) {
  const texture = new THREE.DataTexture(pixels, width, height, THREE.RGBAFormat, THREE.HalfFloatType);
  texture.mapping = THREE.CubeUVReflectionMapping;
  texture.colorSpace = THREE.LinearSRGBColorSpace;
  texture.magFilter = THREE.LinearFilter;
  texture.minFilter = THREE.LinearFilter;
  texture.generateMipmaps = false;
  texture.needsUpdate = true;
  return texture;
}

export function studioEnvironment(renderer) {
  return new Promise(resolve => {
    const onMainThread = () => resolve(studioTarget(renderer).texture);
    if (typeof Worker === 'undefined' || typeof OffscreenCanvas === 'undefined') {
      onMainThread();
      return;
    }
    const worker = new Worker(new URL('./environment_worker.js', import.meta.url), { type: 'module' });
    worker.onmessage = ({ data }) => {
      worker.terminate();
      if (data) resolve(textureOf(data));
      else onMainThread();
    };
    worker.onerror = () => {
      worker.terminate();
      onMainThread();
    };
  });
}
