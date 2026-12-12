import { memo, useEffect, useRef } from 'react';
import * as THREE from 'three';

export interface PortalFieldSceneProps {
  mode?: 'dark' | 'light';
  speed?: number;
  size?: number;
  length?: number;
  density?: number;
  opacity?: number;
  hue?: number;
  saturation?: number;
  brightness?: number;
}

const PORTAL_FIELD_DEFAULTS = {
  mode: 'dark' as const,
  speed: 1.0,
  size: 1.0,
  length: 1.0,
  density: 1.0,
  opacity: 1.0,
  hue: 0,
  saturation: 1.0,
  brightness: 1.0,
};

// Verbatim theme palette from @designcodeio/threeui portal-field.html.js
const PORTAL_FIELD_THEMES = {
  dark: {
    shaderCore: '#FFFFFF',
    shaderFringe: '#1e3a8a',
  },
  light: {
    shaderCore: '#020202',
    shaderFringe: '#94a3b8',
  },
} as const;

// Verbatim vertexShader from @designcodeio/threeui portal-field.html.js
const PORTAL_FIELD_VERTEX_SHADER = `
            varying vec2 vUv;
            void main() {
                vUv = uv;
                gl_Position = vec4(position, 1.0);
            }
        `;

// Verbatim fragmentShader from @designcodeio/threeui portal-field.html.js
const PORTAL_FIELD_FRAGMENT_SHADER = `
            uniform float u_time;
            uniform vec2 u_resolution;
            uniform vec2 u_mouse;
            uniform vec3 u_colorCore;
            uniform vec3 u_colorFringe;
            uniform float u_isLightMode;
            varying vec2 vUv;

            vec2 hash( vec2 p ) {
                p = vec2( dot(p,vec2(127.1,311.7)), dot(p,vec2(269.5,183.3)) );
                return -1.0 + 2.0*fract(sin(p)*43758.5453123);
            }
            float noise( in vec2 p ) {
                const float K1 = 0.366025404;
                const float K2 = 0.211324865;
                vec2 i = floor( p + (p.x+p.y)*K1 );
                vec2 a = p - i + (i.x+i.y)*K2;
                vec2 o = (a.x>a.y) ? vec2(1.0,0.0) : vec2(0.0,1.0);
                vec2 b = a - o + K2;
                vec2 c = a - 1.0 + 2.0*K2;
                vec3 h = max( 0.5-vec3(dot(a,a), dot(b,b), dot(c,c) ), 0.0 );
                vec3 n = h*h*h*h*vec3( dot(a,hash(i+0.0)), dot(b,hash(i+o)), dot(c,hash(i+1.0)));
                return dot( n, vec3(70.0) );
            }

            float sdArc(vec2 p, vec2 center, float radius, float width, float warp) {
                p.y += sin(p.x * 2.0 + u_time * 0.3) * warp;
                p.x += noise(p * 1.5 + u_time * 0.1) * (warp * 0.8);
                float d = length(p - center) - radius;
                return abs(d) - width;
            }

            void main() {
                vec2 uv = gl_FragCoord.xy / u_resolution.xy;
                vec2 st = uv;
                st.x *= u_resolution.x / u_resolution.y;
                
                vec2 mouseOffset = (u_mouse - 0.5) * 0.05;
                st += mouseOffset;

                // Center organic form behind the content area
                vec2 center = vec2(0.5, 0.5);
                
                float d1 = sdArc(st, center, 0.6, 0.02, 0.15);
                float d2 = sdArc(st, center, 0.65, 0.06, 0.2);
                
                float coreGlow = exp(-d1 * 30.0);
                float fringeGlow = exp(-d2 * 10.0);
                float wash = smoothstep(1.5, -0.5, length(st - center)) * 0.15;

                vec3 finalColor = vec3(0.0);
                finalColor += u_colorCore * coreGlow;
                finalColor += u_colorFringe * fringeGlow;
                finalColor += u_colorFringe * wash * (sin(u_time * 0.5) * 0.2 + 0.8);

                float alpha = clamp(coreGlow + fringeGlow + wash, 0.0, 1.0);
                finalColor = vec3(1.0) - exp(-finalColor * 1.5);
                
                if(u_isLightMode > 0.5) {
                    alpha = clamp((coreGlow * 1.2 + fringeGlow + wash * 0.4), 0.0, 0.4);
                }

                gl_FragColor = vec4(finalColor, alpha * 0.6);
            }
        `;

// Exact parameter helpers from @designcodeio/threeui NeuformBatchEffects.js
function clamp(value: number, min: number, max: number): number {
  return Math.min(max, Math.max(min, value));
}

function formatGlslFloat(value: number, precision = 3): string {
  const formatted = Number(value).toFixed(precision);
  return formatted.includes('.') ? formatted : `${formatted}.0`;
}

function patchPortalFieldFragmentShader(source: string, size: number, length: number): string {
  return source
    .replace(
      'float d1 = sdArc(st, center, 0.6, 0.02, 0.15);',
      `float d1 = sdArc(st, center, ${formatGlslFloat(0.6 * length, 3)}, ${formatGlslFloat(0.02 * size, 4)}, 0.15);`
    )
    .replace(
      'float d2 = sdArc(st, center, 0.65, 0.06, 0.2);',
      `float d2 = sdArc(st, center, ${formatGlslFloat(0.65 * length, 3)}, ${formatGlslFloat(0.06 * size, 4)}, 0.2);`
    );
}

// Preserve Three.js r134 raw sRGB uniform values under Three.js r152+ ColorManagement
function createLegacyShaderColor(hex: string): THREE.Color {
  return new THREE.Color().setStyle(hex, THREE.NoColorSpace);
}

function detectSoftwareWebGL(): boolean {
  try {
    const probeCanvas = document.createElement('canvas');
    const gl =
      probeCanvas.getContext('webgl2') ??
      probeCanvas.getContext('webgl') ??
      probeCanvas.getContext('experimental-webgl');
    if (!gl) {
      return true;
    }
    const webgl = gl as WebGLRenderingContext | WebGL2RenderingContext;
    const ext = webgl.getExtension('WEBGL_debug_renderer_info');
    const param = ext ? ext.UNMASKED_RENDERER_WEBGL : webgl.RENDERER;
    const rendererInfo = String(webgl.getParameter(param) ?? '');
    webgl.getExtension('WEBGL_lose_context')?.loseContext();
    return /SwiftShader|llvmpipe|softpipe|Software|Basic Render/i.test(rendererInfo);
  } catch {
    return true;
  }
}

export const PortalFieldScene = memo(function PortalFieldScene({
  mode = PORTAL_FIELD_DEFAULTS.mode,
  speed = PORTAL_FIELD_DEFAULTS.speed,
  size = PORTAL_FIELD_DEFAULTS.size,
  length = PORTAL_FIELD_DEFAULTS.length,
  opacity = PORTAL_FIELD_DEFAULTS.opacity,
  hue = PORTAL_FIELD_DEFAULTS.hue,
  saturation = PORTAL_FIELD_DEFAULTS.saturation,
  brightness = PORTAL_FIELD_DEFAULTS.brightness,
}: PortalFieldSceneProps) {
  const wrapperRef = useRef<HTMLDivElement | null>(null);
  const containerRef = useRef<HTMLDivElement | null>(null);

  const clampedSpeed = clamp(speed, 0, 3);
  const clampedSize = clamp(size, 0.05, 200);
  const clampedLength = clamp(length, 0.35, 2.5);
  const clampedOpacity = clamp(opacity, 0.05, 1);
  const clampedHue = clamp(hue, -180, 180);
  const clampedSaturation = clamp(saturation, 0, 2);
  const clampedBrightness = clamp(brightness, 0.35, 1.65);

  const speedRef = useRef(clampedSpeed);
  speedRef.current = clampedSpeed;

  useEffect(() => {
    const wrapper = wrapperRef.current;
    const container = containerRef.current;
    if (!wrapper || !container) {
      return;
    }

    const filter =
      clampedHue === 0 && clampedSaturation === 1 && clampedBrightness === 1
        ? ''
        : `hue-rotate(${clampedHue}deg) saturate(${clampedSaturation}) brightness(${clampedBrightness})`;
    wrapper.style.filter = filter;
    container.style.opacity = String(clampedOpacity);
  }, [clampedOpacity, clampedHue, clampedSaturation, clampedBrightness]);

  useEffect(() => {
    const container = containerRef.current;
    if (!container) {
      return;
    }

    let disposed = false;
    let frameId = 0;
    let timeoutId = 0;
    let renderer: THREE.WebGLRenderer | null = null;
    let geometry: THREE.PlaneGeometry | null = null;
    let material: THREE.ShaderMaterial | null = null;
    let resizeObserver: ResizeObserver | null = null;
    let scene: THREE.Scene | null = null;
    let mesh: THREE.Mesh | null = null;

    const isSoftwareGl = detectSoftwareWebGL();
    const theme = mode === 'light' ? PORTAL_FIELD_THEMES.light : PORTAL_FIELD_THEMES.dark;
    const fragmentShader = patchPortalFieldFragmentShader(
      PORTAL_FIELD_FRAGMENT_SHADER,
      clampedSize,
      clampedLength
    );

    const getViewportSize = () => ({
      width: Math.max(1, container.clientWidth || window.innerWidth),
      height: Math.max(1, container.clientHeight || window.innerHeight),
    });

    const getPixelRatio = () =>
      isSoftwareGl ? 1 : Math.min(window.devicePixelRatio || 1, 2);

    try {
      scene = new THREE.Scene();
      const camera = new THREE.OrthographicCamera(-1, 1, 1, -1, 0.1, 10);
      camera.position.z = 1;

      renderer = new THREE.WebGLRenderer({
        antialias: !isSoftwareGl,
        alpha: true,
      });

      const initialSize = getViewportSize();
      renderer.setSize(initialSize.width, initialSize.height);
      renderer.setPixelRatio(getPixelRatio());

      const canvas = renderer.domElement;
      canvas.className = 'block h-full w-full';
      container.replaceChildren(canvas);

      geometry = new THREE.PlaneGeometry(2, 2);
      material = new THREE.ShaderMaterial({
        vertexShader: PORTAL_FIELD_VERTEX_SHADER,
        fragmentShader,
        uniforms: {
          u_time: { value: 0.0 },
          u_resolution: {
            value: new THREE.Vector2(initialSize.width, initialSize.height),
          },
          u_mouse: { value: new THREE.Vector2(0.5, 0.5) },
          u_colorCore: { value: createLegacyShaderColor(theme.shaderCore) },
          u_colorFringe: { value: createLegacyShaderColor(theme.shaderFringe) },
          u_isLightMode: { value: mode === 'light' ? 1.0 : 0.0 },
        },
        transparent: true,
        blending: THREE.AdditiveBlending,
      });

      mesh = new THREE.Mesh(geometry, material);
      scene.add(mesh);

      const targetMouse = new THREE.Vector2(0.5, 0.5);
      const motionQuery =
        typeof window.matchMedia === 'function'
          ? window.matchMedia('(prefers-reduced-motion: reduce)')
          : null;
      let prefersReducedMotion = motionQuery?.matches ?? false;
      let isPageHidden = document.visibilityState === 'hidden';

      const renderFrame = () => {
        if (disposed || !renderer || !scene || !material) {
          return;
        }
        renderer.render(scene, camera);
      };

      const handleMouseMove = (event: MouseEvent) => {
        if (prefersReducedMotion || isPageHidden) {
          return;
        }
        const width = window.innerWidth || 1;
        const height = window.innerHeight || 1;
        targetMouse.x = event.clientX / width;
        targetMouse.y = 1.0 - event.clientY / height;
      };

      const handleResize = () => {
        if (disposed || !renderer || !material) {
          return;
        }
        const { width, height } = getViewportSize();
        renderer.setPixelRatio(getPixelRatio());
        renderer.setSize(width, height);
        material.uniforms.u_resolution.value.set(width, height);
        if (prefersReducedMotion) {
          renderFrame();
        }
      };

      const handleContextLost = (event: Event) => {
        event.preventDefault();
        window.cancelAnimationFrame(frameId);
        window.clearTimeout(timeoutId);
      };

      let lastTime = performance.now();
      let virtualElapsed = 0;

      const scheduleNextFrame = (cb: () => void) => {
        if (disposed || prefersReducedMotion || isPageHidden) {
          return;
        }
        if (isSoftwareGl && renderer) {
          const gl = renderer.getContext();
          if (
            typeof WebGL2RenderingContext !== 'undefined' &&
            gl instanceof WebGL2RenderingContext &&
            typeof gl.fenceSync === 'function'
          ) {
            const sync = gl.fenceSync(gl.SYNC_GPU_COMMANDS_COMPLETE, 0);
            gl.flush();
            const poll = () => {
              if (disposed || prefersReducedMotion || isPageHidden) {
                if (sync) {
                  gl.deleteSync(sync);
                }
                return;
              }
              const status = sync
                ? gl.getSyncParameter(sync, gl.SYNC_STATUS)
                : gl.SIGNALED;
              if (status === gl.UNSIGNALED) {
                timeoutId = window.setTimeout(poll, 5);
              } else {
                if (sync) {
                  gl.deleteSync(sync);
                }
                timeoutId = window.setTimeout(cb, 80);
              }
            };
            timeoutId = window.setTimeout(poll, 5);
            return;
          }
        }
        frameId = window.requestAnimationFrame(cb);
      };

      const animate = () => {
        if (disposed || !renderer || !scene || !material) {
          return;
        }
        if (prefersReducedMotion || isPageHidden) {
          return;
        }
        const now = performance.now();
        const delta = Math.max(0, (now - lastTime) / 1000);
        lastTime = now;
        virtualElapsed += delta * (speedRef.current || 1);
        material.uniforms.u_time.value = virtualElapsed;
        material.uniforms.u_mouse.value.lerp(targetMouse, 0.03);
        renderFrame();
        scheduleNextFrame(animate);
      };

      const stopLoop = () => {
        window.cancelAnimationFrame(frameId);
        window.clearTimeout(timeoutId);
      };

      const handleMotionChange = (event: MediaQueryListEvent) => {
        prefersReducedMotion = event.matches;
        stopLoop();
        if (prefersReducedMotion) {
          renderFrame();
        } else if (!isPageHidden) {
          lastTime = performance.now();
          animate();
        }
      };

      const handleVisibilityChange = () => {
        isPageHidden = document.visibilityState === 'hidden';
        if (isPageHidden) {
          stopLoop();
        } else if (!prefersReducedMotion) {
          lastTime = performance.now();
          animate();
        }
      };

      document.addEventListener('mousemove', handleMouseMove, { passive: true });
      document.addEventListener('visibilitychange', handleVisibilityChange);
      window.addEventListener('resize', handleResize);
      canvas.addEventListener('webglcontextlost', handleContextLost);
      motionQuery?.addEventListener('change', handleMotionChange);

      if (typeof ResizeObserver !== 'undefined') {
        resizeObserver = new ResizeObserver(handleResize);
        resizeObserver.observe(container);
      }

      if (prefersReducedMotion) {
        renderFrame();
      } else if (!isPageHidden) {
        animate();
      }

      return () => {
        disposed = true;
        stopLoop();
        document.removeEventListener('mousemove', handleMouseMove);
        document.removeEventListener('visibilitychange', handleVisibilityChange);
        window.removeEventListener('resize', handleResize);
        canvas.removeEventListener('webglcontextlost', handleContextLost);
        motionQuery?.removeEventListener('change', handleMotionChange);
        resizeObserver?.disconnect();
        if (scene && mesh) {
          scene.remove(mesh);
        }
        geometry?.dispose();
        material?.dispose();
        renderer?.dispose();
        if (canvas.parentNode === container) {
          container.removeChild(canvas);
        }
      };
    } catch {
      geometry?.dispose();
      material?.dispose();
      renderer?.dispose();
      return () => {
        disposed = true;
        window.cancelAnimationFrame(frameId);
        window.clearTimeout(timeoutId);
        resizeObserver?.disconnect();
      };
    }
  }, [mode, clampedSize, clampedLength]);

  return (
    <div className="shader-frame" aria-label="Interactive TrustVault portal visual">
      <div
        ref={wrapperRef}
        className="threeui-background portal-field relative isolate h-full w-full overflow-hidden bg-[#05060a] pointer-events-none"
      >
        <div
          ref={containerRef}
          className="absolute inset-0 z-0 h-full w-full pointer-events-none mix-blend-screen"
        />
      </div>
    </div>
  );
});
