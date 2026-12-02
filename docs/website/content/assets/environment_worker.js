import * as THREE from './vendor/three/three.module.min.js';
import { studioTarget } from './environment.js';

function render() {
  const renderer = new THREE.WebGLRenderer({ canvas: new OffscreenCanvas(1, 1) });
  const readable = renderer.extensions.has('EXT_color_buffer_half_float') ||
    renderer.extensions.has('EXT_color_buffer_float');
  let result = null;
  if (readable) {
    const target = studioTarget(renderer);
    const { width, height } = target;
    const pixels = new Uint16Array(width * height * 4);
    renderer.readRenderTargetPixels(target, 0, 0, width, height, pixels);
    target.dispose();
    result = { pixels, width, height };
  }
  renderer.dispose();
  renderer.forceContextLoss();
  return result;
}

const result = render();
postMessage(result, result ? [result.pixels.buffer] : []);
