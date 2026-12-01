import { useEffect, useState } from 'react';

/**
 * Full-screen startup splash. Shown until the app is ready, then fades out.
 * The image carries its own title, so no text is overlaid.
 */
export function Splash({ fading }: { fading: boolean }) {
  return (
    <div className="fp-splash" data-fading={fading} role="status" aria-label="Loading Firmware Playground">
      <img
        className="fp-splash-image"
        src="/brand/splash-1080p.png"
        srcSet="/brand/splash-1080p.png 1920w, /brand/splash-4k.png 3840w"
        sizes="100vw"
        alt=""
      />
    </div>
  );
}

/** Keeps the splash on screen for at least `minMs`, and until `ready` resolves. */
export function useSplash(ready: Promise<unknown>, minMs = 1200): { visible: boolean; fading: boolean } {
  const [state, setState] = useState({ visible: true, fading: false });
  useEffect(() => {
    let cancelled = false;
    const minimum = new Promise((resolve) => window.setTimeout(resolve, minMs));
    Promise.all([ready.catch(() => undefined), minimum]).then(() => {
      if (cancelled) return;
      setState({ visible: true, fading: true });
      window.setTimeout(() => {
        if (!cancelled) setState({ visible: false, fading: true });
      }, 400);
    });
    return () => {
      cancelled = true;
    };
  }, []);
  return state;
}
