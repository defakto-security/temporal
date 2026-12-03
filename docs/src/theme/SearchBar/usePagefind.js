import { useEffect, useRef, useState } from 'react';
import useBaseUrl from '@docusaurus/useBaseUrl';

let pagefindAssetsPromise = null;

export const INDEX_MISSING = 'index-missing';

// The dev server answers unknown paths with its HTML 404 page, which throws
// "Unexpected token '<'" if loaded as a script. Detect that before injecting.
async function assertPagefindBuilt(PAGEFIND_UI_JS) {
  if (process.env.NODE_ENV !== 'development') return;
  const res = await fetch(PAGEFIND_UI_JS, { method: 'HEAD' });
  if (!res.ok || !res.headers.get('content-type')?.includes('javascript')) {
    throw new Error(INDEX_MISSING);
  }
}

function loadPagefindAssets(PAGEFIND_UI_JS, PAGEFIND_UI_CSS) {
  if (typeof window === 'undefined') {
    return Promise.resolve();
  }

  if (window.PagefindUI) {
    return Promise.resolve();
  }

  if (!pagefindAssetsPromise) {
    pagefindAssetsPromise = assertPagefindBuilt(PAGEFIND_UI_JS).then(() => new Promise((resolve, reject) => {
      if (!document.querySelector(`link[href="${PAGEFIND_UI_CSS}"]`)) {
        const link = document.createElement('link');
        link.rel = 'stylesheet';
        link.href = PAGEFIND_UI_CSS;
        document.head.appendChild(link);
      }

      const script = document.createElement('script');
      script.src = PAGEFIND_UI_JS;
      script.onload = () => resolve();
      script.onerror = () => {
        pagefindAssetsPromise = null;
        reject(new Error('Failed to load Pagefind UI'));
      };
      document.head.appendChild(script);
    })).catch((error) => {
      pagefindAssetsPromise = null;
      throw error;
    });
  }

  return pagefindAssetsPromise;
}

/**
 * Lazily loads Pagefind UI into a container ref.
 * Pagefind's built /pagefind/ artifacts are loaded via script tags because they
 * only exist after `pagefind --site build` and cannot be bundled by Webpack.
 */
export function usePagefind({ enabled }) {
  const containerRef = useRef(null);
  const pagefindRef = useRef(null);
  const uiJs = useBaseUrl('/pagefind/pagefind-ui.js');
  const uiCss = useBaseUrl('/pagefind/pagefind-ui.css');
  const [error, setError] = useState(null);

  useEffect(() => {
    if (!enabled) return undefined;

    let cancelled = false;

    async function initPagefind() {
      await loadPagefindAssets(uiJs, uiCss);
      if (cancelled || !containerRef.current) return;

      const pagefind = new window.PagefindUI({
        element: containerRef.current,
        showSubResults: true,
        showImages: false,
        autofocus: true,
      });

      pagefindRef.current = pagefind;
    }

    setError(null);
    initPagefind().catch((err) => {
      if (!cancelled) setError(err.message);
      if (err.message !== INDEX_MISSING) console.error(err);
    });

    return () => {
      cancelled = true;
      pagefindRef.current?.destroy();
      pagefindRef.current = null;
    };
  }, [enabled, uiJs, uiCss]);

  return { containerRef, error };
}
