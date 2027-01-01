import { useEffect, useRef, useState } from 'react';

interface TurnstileApi {
  render(
    container: HTMLElement,
    options: {
      sitekey: string;
      theme?: 'light' | 'dark' | 'auto';
      callback?: (token: string) => void;
      'expired-callback'?: () => void;
      'error-callback'?: () => void;
    },
  ): string;
  reset(widgetId?: string): void;
  remove(widgetId?: string): void;
}

declare global {
  interface Window {
    turnstile?: TurnstileApi;
  }
}

const TURNSTILE_SCRIPT_SRC =
  'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit';

let turnstileLoadPromise: Promise<TurnstileApi> | null = null;

function loadTurnstileScript(): Promise<TurnstileApi> {
  if (window.turnstile) {
    return Promise.resolve(window.turnstile);
  }
  if (turnstileLoadPromise) {
    return turnstileLoadPromise;
  }

  turnstileLoadPromise = new Promise<TurnstileApi>((resolve, reject) => {
    const existing = document.querySelector<HTMLScriptElement>(
      `script[src="${TURNSTILE_SCRIPT_SRC}"]`,
    );
    if (existing) {
      const checkReady = () => {
        if (window.turnstile) {
          resolve(window.turnstile);
        } else {
          setTimeout(checkReady, 50);
        }
      };
      checkReady();
      return;
    }

    const script = document.createElement('script');
    script.src = TURNSTILE_SCRIPT_SRC;
    script.async = true;
    script.defer = true;
    script.onload = () => {
      if (window.turnstile) {
        resolve(window.turnstile);
      } else {
        turnstileLoadPromise = null;
        reject(new Error('Cloudflare Turnstile script loaded without window.turnstile'));
      }
    };
    script.onerror = () => {
      turnstileLoadPromise = null;
      reject(new Error('Failed to load Cloudflare Turnstile verification script'));
    };
    document.head.appendChild(script);
  });

  return turnstileLoadPromise;
}

interface TurnstileWidgetProps {
  enabled: boolean;
  siteKey: string;
  resetCounter: number;
  onTokenChange: (token: string) => void;
}

export function TurnstileWidget({
  enabled,
  siteKey,
  resetCounter,
  onTokenChange,
}: TurnstileWidgetProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const widgetIdRef = useRef<string | null>(null);
  const onTokenChangeRef = useRef(onTokenChange);
  onTokenChangeRef.current = onTokenChange;

  const [loadError, setLoadError] = useState<string>('');

  useEffect(() => {
    if (!enabled || !siteKey) {
      return;
    }

    let cancelled = false;
    setLoadError('');

    loadTurnstileScript()
      .then((api) => {
        if (cancelled || !containerRef.current) return;
        if (widgetIdRef.current !== null) {
          try {
            api.remove(widgetIdRef.current);
          } catch {
            // ignore cleanup errors
          }
          widgetIdRef.current = null;
        }
        widgetIdRef.current = api.render(containerRef.current, {
          sitekey: siteKey,
          theme: 'dark',
          callback: (token: string) => {
            onTokenChangeRef.current(token);
          },
          'expired-callback': () => {
            onTokenChangeRef.current('');
          },
          'error-callback': () => {
            onTokenChangeRef.current('');
          },
        });
      })
      .catch((err) => {
        if (!cancelled) {
          setLoadError(
            err instanceof Error ? err.message : 'Verification widget failed to load',
          );
        }
      });

    return () => {
      cancelled = true;
      if (widgetIdRef.current !== null && window.turnstile) {
        try {
          window.turnstile.remove(widgetIdRef.current);
        } catch {
          // ignore
        }
        widgetIdRef.current = null;
      }
    };
  }, [enabled, siteKey]);

  useEffect(() => {
    if (!enabled || widgetIdRef.current === null || !window.turnstile) {
      return;
    }
    if (resetCounter > 0) {
      try {
        window.turnstile.reset(widgetIdRef.current);
      } catch {
        // ignore
      }
      onTokenChangeRef.current('');
    }
  }, [enabled, resetCounter]);

  if (!enabled) {
    return null;
  }

  return (
    <div className="turnstile-wrap">
      <div ref={containerRef} />
      {loadError && <p className="field-error">{loadError}</p>}
    </div>
  );
}
