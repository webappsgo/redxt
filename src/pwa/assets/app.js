(() => {
  'use strict';

  const strings = Object.fromEntries(
    ['offline-title', 'offline-heading', 'offline-message', 'offline-indicator', 'reconnecting', 'install', 'install-ios', 'reload']
      .map(name => [name, document.querySelector(`meta[name="pwa-${name}"]`)?.content || ''])
  );
  const buildStamp = document.querySelector('meta[name="build-stamp"]')?.content || '';
  const appName = document.querySelector('meta[name="application-name"]')?.content || 'redxt';
  const recoveredKey = 'redxt_recovered';
  const banners = new Map();
  let formDirty = false;
  let updateAccepted = false;
  let reloadStarted = false;
  let deferredInstallPrompt = null;
  const toastQueue = [];
  const activeToasts = new Map();
  let nextToastId = 0;
  let toastDismissListenerInstalled = false;

  const toastTypes = {
    success: { icon: '✓', duration: 'data-toast-duration' },
    error: { icon: '✗', duration: null },
    warning: { icon: '⚠', duration: 'data-toast-warning-duration' },
    info: { icon: 'ℹ', duration: 'data-toast-duration' },
    security: { icon: '◆', duration: null },
  };

  function configuredToastDuration(container, attribute) {
    if (!attribute) return 0;
    const seconds = Number(container.getAttribute(attribute));
    return Number.isFinite(seconds) && seconds > 0 ? seconds * 1000 : 0;
  }

  function promoteToast() {
    const container = document.getElementById('toast-container');
    if (!container || activeToasts.size >= 5 || toastQueue.length === 0) return;
    const toast = toastQueue.shift();
    activeToasts.set(toast.id, toast);
    container.prepend(toast.element);
    window.requestAnimationFrame(() => toast.element.classList.add('toast-visible'));
    startToastTimer(toast);
  }

  function startToastTimer(toast) {
    if (toast.remaining <= 0 || toast.paused || toast.dismissed) return;
    toast.startedAt = Date.now();
    toast.timer = window.setTimeout(() => dismissToast(toast.id), toast.remaining);
    if (toast.progress) toast.progress.style.animationPlayState = 'running';
  }

  function pauseToastTimer(toast) {
    if (!toast.timer) return;
    window.clearTimeout(toast.timer);
    toast.timer = null;
    toast.remaining = Math.max(0, toast.remaining - (Date.now() - toast.startedAt));
    if (toast.progress) toast.progress.style.animationPlayState = 'paused';
  }

  function dismissToast(id) {
    const toast = activeToasts.get(id);
    if (!toast) {
      const queuedIndex = toastQueue.findIndex(item => item.id === id);
      if (queuedIndex !== -1) toastQueue.splice(queuedIndex, 1);
      return;
    }
    toast.dismissed = true;
    if (toast.timer) window.clearTimeout(toast.timer);
    toast.element.classList.add('toast-removing');
    toast.element.classList.remove('toast-visible');
    const finish = () => {
      if (toast.element.isConnected) toast.element.remove();
      activeToasts.delete(id);
      promoteToast();
    };
    toast.element.addEventListener('transitionend', finish, { once: true });
    window.setTimeout(finish, 300);
  }

  function dismissAllToasts() {
    toastQueue.length = 0;
    for (const id of activeToasts.keys()) dismissToast(id);
  }

  function showToast(message, type = 'info') {
    const container = document.getElementById('toast-container');
    if (!container) return null;
    const toastType = toastTypes[type] ? type : 'info';
    const definition = toastTypes[toastType];
    const id = `toast-${++nextToastId}`;
    const element = document.createElement('div');
    element.id = id;
    element.className = `toast toast-${toastType}`;
    element.setAttribute('role', 'alert');
    element.setAttribute('aria-live', 'polite');

    const icon = document.createElement('span');
    icon.className = 'toast-icon';
    icon.setAttribute('aria-hidden', 'true');
    icon.textContent = definition.icon;
    const text = document.createElement('span');
    text.className = 'toast-message';
    text.textContent = String(message);
    const close = document.createElement('button');
    close.type = 'button';
    close.className = 'toast-close';
    close.setAttribute('aria-label', container.dataset.toastDismissLabel || 'Dismiss');
    close.textContent = '×';
    const duration = configuredToastDuration(container, definition.duration);
    const progress = definition.duration && duration > 0 ? document.createElement('div') : null;
    if (progress) {
      progress.className = 'toast-progress';
      progress.setAttribute('aria-hidden', 'true');
      progress.style.animationDuration = `${duration}ms`;
    }
    element.append(icon, text, close);
    if (progress) element.append(progress);

    const toast = {
      id,
      element,
      progress,
      remaining: duration,
      timer: null,
      startedAt: 0,
      hovered: false,
      focused: false,
      paused: false,
      dismissed: false,
    };
    close.addEventListener('click', event => {
      event.stopPropagation();
      dismissToast(id);
    });
    element.addEventListener('click', () => dismissToast(id));
    element.addEventListener('mouseenter', () => {
      toast.hovered = true;
      toast.paused = true;
      pauseToastTimer(toast);
    });
    element.addEventListener('mouseleave', () => {
      toast.hovered = false;
      toast.paused = toast.focused;
      if (!toast.paused) startToastTimer(toast);
    });
    element.addEventListener('focusin', () => {
      toast.focused = true;
      toast.paused = true;
      pauseToastTimer(toast);
    });
    element.addEventListener('focusout', event => {
      if (element.contains(event.relatedTarget)) return;
      toast.focused = false;
      toast.paused = toast.hovered;
      if (!toast.paused) startToastTimer(toast);
    });

    toastQueue.push(toast);
    promoteToast();
    if (!toastDismissListenerInstalled) {
      document.addEventListener('keydown', event => {
        if (event.key !== 'Escape') return;
        const visible = Array.from(activeToasts.keys());
        const newest = visible[visible.length - 1];
        if (newest) {
          event.preventDefault();
          dismissToast(newest);
        }
      });
      toastDismissListenerInstalled = true;
    }
    return id;
  }

  window.showToast = showToast;
  window.dismissToast = dismissToast;
  window.dismissAllToasts = dismissAllToasts;

  function banner(name, message, actions = []) {
    let element = banners.get(name);
    if (!element) {
      const dock = document.getElementById('banner-dock');
      if (!dock) return null;
      element = document.createElement('section');
      element.className = 'site-banner site-banner-info';
      element.dataset.kind = name;
      if (name === 'update') element.setAttribute('data-update-banner', '');
      element.setAttribute('role', 'status');
      element.setAttribute('aria-live', 'polite');
      dock.append(element);
      banners.set(name, element);
    }
    element.replaceChildren();
    const text = document.createElement('span');
    text.className = 'site-banner-text';
    text.textContent = message;
    element.append(text);
    for (const [index, action] of actions.entries()) {
      const button = document.createElement('button');
      button.type = 'button';
      button.className = action.className || (index === 0 ? 'btn btn-primary btn-sm' : 'btn btn-secondary btn-sm');
      button.textContent = action.label;
      button.addEventListener('click', action.run);
      element.append(button);
    }
    return element;
  }

  function hideBanner(name) {
    banners.get(name)?.remove();
    banners.delete(name);
  }

  function reloadOnce() {
    if (reloadStarted) return;
    reloadStarted = true;
    window.location.reload();
  }

  function hasRecovered(stamp) {
    try {
      if (sessionStorage.getItem(recoveredKey) === stamp) return true;
      sessionStorage.setItem(recoveredKey, stamp);
      return false;
    } catch (_) {
      return true;
    }
  }

  function isInstalledApp() {
    return window.matchMedia('(display-mode: standalone)').matches || window.navigator.standalone === true;
  }

  function workerRequired() {
    return document.querySelector('meta[name="service-worker"][content="required"]') !== null;
  }

  function offerUpdate(registration) {
    if (!isInstalledApp()) {
      if (registration.waiting) registration.waiting.postMessage({ type: 'SKIP_WAITING' });
      return;
    }
    const dock = document.getElementById('banner-dock');
    if (!dock || dock.querySelector('[data-update-banner]')) return;
    const labels = dock.dataset;
    banner('update', labels.updateAvailable, [
      { label: labels.updateNow, run: () => applyUpdate(registration) },
      { label: labels.updateLater, run: () => hideBanner('update') },
    ]);
  }

  function applyUpdate(registration) {
    updateAccepted = true;
    if (!registration.waiting) {
      reloadOnce();
      return;
    }
    registration.waiting.postMessage({ type: 'SKIP_WAITING' });
    window.setTimeout(reloadOnce, 5000);
  }

  navigator.serviceWorker?.addEventListener('controllerchange', () => {
    if (updateAccepted) reloadOnce();
  });

  async function registerWorker() {
    if (!('serviceWorker' in navigator) || !window.isSecureContext) return;
    if (!isInstalledApp() && !workerRequired()) {
      await removeServiceWorkers();
      return;
    }
    try {
      const registration = await navigator.serviceWorker.register('/sw.js', { scope: '/', updateViaCache: 'none' });
      const variant = document.querySelector('meta[name="offline-variant"]')?.content || '';
      if (variant) {
        const ready = await navigator.serviceWorker.ready;
        const worker = navigator.serviceWorker.controller || ready.active || registration.active;
        worker?.postMessage({ type: 'OFFLINE_VARIANT', variant });
      }
      if (registration.waiting && navigator.serviceWorker.controller) applyUpdate(registration);
      const checkForUpdate = () => registration.update().catch(() => {});
      checkForUpdate();
      document.addEventListener('visibilitychange', () => {
        if (document.visibilityState === 'visible') checkForUpdate();
      });
      window.addEventListener('online', checkForUpdate);
      window.setInterval(checkForUpdate, 60 * 60 * 1000);
      registration.addEventListener('updatefound', () => {
        const worker = registration.installing;
        if (!worker) return;
        worker.addEventListener('statechange', () => {
          if (worker.state === 'installed' && navigator.serviceWorker.controller) offerUpdate(registration);
        });
      });
    } catch (_) {
      // The site remains usable when service workers are unavailable.
    }
  }

  async function removeServiceWorkers() {
    const appScope = new URL('/', window.location.href).href;
    try {
      const registrations = await navigator.serviceWorker.getRegistrations();
      const appRegistrations = registrations.filter(registration => registration.scope === appScope);
      const workers = new Set([
        navigator.serviceWorker.controller,
        ...appRegistrations.flatMap(registration => [registration.active, registration.waiting, registration.installing]),
      ].filter(Boolean));
      await Promise.allSettled(Array.from(workers, worker => disableWorker(worker)));
      await Promise.allSettled(appRegistrations.map(registration => registration.unregister()));
    } catch (_) {
      // Registration storage may be unavailable; cache cleanup still proceeds.
    }
    try {
      const names = await caches.keys();
      const prefix = `${appName}-`;
      await Promise.allSettled(names.filter(name => name.startsWith(prefix)).map(name => caches.delete(name)));
    } catch (_) {
      // Cache storage may be unavailable; the page remains usable without a service worker.
    }
  }

  function disableWorker(worker) {
    return new Promise(resolve => {
      const channel = new MessageChannel();
      const finish = () => {
        window.clearTimeout(timeout);
        channel.port1.close();
        resolve();
      };
      const timeout = window.setTimeout(finish, 2000);
      channel.port1.onmessage = event => {
        if (event.data?.type !== 'OFFLINE_DISABLED') return;
        finish();
      };
      try {
        worker.postMessage({ type: 'DISABLE_OFFLINE' }, [channel.port2]);
      } catch (_) {
        finish();
      }
    });
  }

  function offlineStrings() {
    const root = document.documentElement;
    return {
      lang: root.lang || 'en',
      dir: root.dir || 'ltr',
      title: strings['offline-title'],
      heading: strings['offline-heading'],
      message: strings['offline-message'],
    };
  }

  function rememberOfflineStrings() {
    if (!('caches' in window) || (!isInstalledApp() && !workerRequired())) return;
    const content = JSON.stringify(offlineStrings());
    caches.open(`${appName}-offline-strings`)
      .then(cache => cache.put('/offline-strings.json', new Response(content, {
        headers: { 'Content-Type': 'application/json' },
      })))
      .catch(() => {});
  }

  function installed() {
    return window.matchMedia('(display-mode: standalone)').matches || window.navigator.standalone === true;
  }

  function showInstallAction() {
    if (installed()) return;
    const isIOS = /iphone|ipad|ipod/i.test(navigator.userAgent) && !window.MSStream;
    if (isIOS) {
      banner('install', strings['install-ios']);
      return;
    }
    if (!deferredInstallPrompt) return;
    banner('install', strings.install, [{
      label: strings.install,
      run: async () => {
        const prompt = deferredInstallPrompt;
        if (!prompt) return;
        deferredInstallPrompt = null;
        await prompt.prompt();
        await prompt.userChoice.catch(() => null);
        hideBanner('install');
      },
    }]);
  }

  if (/iphone|ipad|ipod/i.test(navigator.userAgent) && !window.MSStream) showInstallAction();

  window.addEventListener('beforeinstallprompt', event => {
    event.preventDefault();
    deferredInstallPrompt = event;
    showInstallAction();
  });
  window.addEventListener('appinstalled', () => {
    deferredInstallPrompt = null;
    hideBanner('install');
  });

  function observeNetwork() {
    const showOffline = () => banner('network', strings['offline-indicator']);
    const hideOffline = () => hideBanner('network');
    window.addEventListener('offline', showOffline);
    window.addEventListener('online', hideOffline);
    if (!navigator.onLine) showOffline();
  }

  function showBootFailure() {
    if (!hasRecovered(buildStamp)) {
      Promise.all([
        navigator.serviceWorker?.getRegistrations().then(items => Promise.all(items.map(item => item.unregister()))),
        window.caches?.keys().then(keys => Promise.all(keys.map(key => window.caches.delete(key)))),
      ]).catch(() => {}).finally(reloadOnce);
      return;
    }
    document.body.replaceChildren();
    const main = document.createElement('main');
    const heading = document.createElement('h1');
    heading.textContent = strings['offline-heading'];
    const message = document.createElement('p');
    message.textContent = strings['offline-message'];
    const reload = document.createElement('a');
    reload.href = window.location.href;
    reload.textContent = strings.reload;
    main.append(heading, message, reload);
    document.body.append(main);
  }

  function startWatchdog() {
    const timer = window.setTimeout(showBootFailure, 10_000);
    window.addEventListener('load', () => window.clearTimeout(timer), { once: true });
  }

  function setDirtyState() {
    document.addEventListener('input', event => {
      if (event.target.closest('form')) formDirty = true;
    });
    document.addEventListener('change', event => {
      if (event.target.closest('form')) formDirty = true;
    });
    document.addEventListener('submit', () => { formDirty = false; }, true);
    window.addEventListener('beforeunload', event => {
      if (!formDirty) return;
      event.preventDefault();
      event.returnValue = '';
    });
  }

  function sleep(milliseconds) {
    return new Promise(resolve => window.setTimeout(resolve, milliseconds));
  }

  function retryDelay(response, attempt) {
    const retryAfter = Number(response?.headers.get('Retry-After'));
    const base = Number.isFinite(retryAfter) && retryAfter > 0
      ? retryAfter * 1000
      : Math.min(30_000, 1000 * (2 ** Math.min(attempt, 5)));
    return Math.min(30_000, base + Math.random() * Math.min(1000, base * 0.2));
  }

  function watchBuild(response) {
    const current = response.headers.get('X-Build');
    if (!current || !buildStamp || current === buildStamp) return;
    const action = () => reloadOnce();
    if (formDirty) {
      const labels = document.getElementById('banner-dock')?.dataset || {};
      banner('update', labels.updateAvailable || '', [
        { label: labels.updateNow || '', run: action },
        { label: labels.updateLater || '', run: () => hideBanner('update') },
      ]);
      return;
    }
    if (!hasRecovered(current)) action();
    else {
      const labels = document.getElementById('banner-dock')?.dataset || {};
      banner('update', labels.updateAvailable || '', [{ label: strings.reload, run: action }]);
    }
  }

  function installFetchGuard() {
    const originalFetch = window.fetch.bind(window);
    window.fetch = async (input, init = {}) => {
      const request = input instanceof Request ? input : new Request(input, init);
      const method = (init.method || request.method).toUpperCase();
      const retryable = method === 'GET' || method === 'HEAD';
      let attempt = 0;
      for (;;) {
        const controller = new AbortController();
        const timeout = window.setTimeout(() => controller.abort(), 30_000);
        const abortExisting = () => controller.abort();
        request.signal.addEventListener('abort', abortExisting, { once: true });
        try {
          const response = await originalFetch(request, { ...init, signal: controller.signal });
          window.clearTimeout(timeout);
          request.signal.removeEventListener('abort', abortExisting);
          watchBuild(response);
          if (response.status !== 503 || !retryable) return response;
          await sleep(retryDelay(response, attempt++));
          banner('network', strings.reconnecting);
        } catch (error) {
          window.clearTimeout(timeout);
          request.signal.removeEventListener('abort', abortExisting);
          if (!retryable || init.signal?.aborted) throw error;
          banner('network', strings.reconnecting);
          await sleep(retryDelay(null, attempt++));
        }
      }
    };
  }

  function installCopyControls() {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      document.querySelectorAll('.copy-btn[data-js-copy]').forEach(button => {
        button.hidden = false;
      });
    }
    document.addEventListener('click', async event => {
      const copyButton = event.target.closest('.copy-btn[data-js-copy]');
      if (copyButton) {
        const value = copyButton.dataset.copy || copyButton.closest('.admin-code-block')?.querySelector('.copy-value')?.textContent.trim();
        if (!value) return;
        const label = copyButton.querySelector('.copy-text');
        try {
          await navigator.clipboard.writeText(value);
          if (label) label.textContent = copyButton.dataset.copiedLabel || '';
        } catch (_) {
          if (label) label.textContent = copyButton.dataset.copyErrorLabel || '';
        }
        return;
      }
      const button = event.target.closest('[data-copy-target]');
      if (!button) return;
      const value = document.getElementById(button.dataset.copyTarget);
      const status = document.getElementById('preference-sync-copy-status');
      if (!value || !status) return;
      try {
        await navigator.clipboard.writeText(value.textContent.trim());
        status.textContent = button.dataset.copySuccess || '';
      } catch (_) {
        const selection = window.getSelection();
        const range = document.createRange();
        range.selectNodeContents(value);
        selection.removeAllRanges();
        selection.addRange(range);
        status.textContent = button.dataset.copyFallback || '';
      }
    });
  }

  function installNavigationDrawer() {
    const checkbox = document.getElementById('nav-toggle');
    const panel = document.getElementById('nav-panel');
    const nav = document.getElementById('navigation');
    if (!checkbox || !panel) return;

    const updateWideNavigation = () => {
      const wide = window.matchMedia('(min-width: 768px)').matches;
      const collapsed = Boolean(wide && nav && nav.scrollWidth > nav.clientWidth);
      document.documentElement.classList.toggle('nav-collapsed', collapsed);
      if (wide && !collapsed && checkbox.checked) {
        checkbox.checked = false;
        checkbox.dispatchEvent(new Event('change'));
      }
    };
    const focusable = () => Array.from(panel.querySelectorAll('a[href], button:not([disabled]), [tabindex]:not([tabindex="-1"])'));

    checkbox.addEventListener('change', () => {
      document.querySelectorAll('body > :not(#nav-toggle):not(#nav-panel):not(.nav-overlay)').forEach(element => {
        element.inert = checkbox.checked;
      });
      if (checkbox.checked) {
        const first = focusable()[0];
        if (first) first.focus();
      } else {
        checkbox.focus();
      }
    });
    panel.addEventListener('keydown', event => {
      if (event.key === 'Escape') {
        checkbox.checked = false;
        checkbox.dispatchEvent(new Event('change'));
        return;
      }
      if (event.key !== 'Tab') return;
      const items = focusable();
      if (!items.length) return;
      if (event.shiftKey && document.activeElement === items[0]) {
        event.preventDefault();
        items[items.length - 1].focus();
      } else if (!event.shiftKey && document.activeElement === items[items.length - 1]) {
        event.preventDefault();
        items[0].focus();
      }
    });
    window.addEventListener('resize', updateWideNavigation, { passive: true });
    updateWideNavigation();
  }

  function installProfileMenu() {
    document.querySelectorAll('.profile-menu').forEach(menu => {
      const trigger = menu.querySelector('summary');
      menu.addEventListener('keydown', event => {
        if (event.key !== 'Escape' || !menu.open) return;
        menu.open = false;
        if (trigger) trigger.focus();
      });
    });
  }

  function installNativeDialogs() {
    const confirmDialog = document.getElementById('confirm-dialog');
    const confirmTitle = confirmDialog?.querySelector('#confirm-dialog-title');
    const confirmMessage = confirmDialog?.querySelector('#confirm-dialog-message');
    const confirmButton = confirmDialog?.querySelector('[data-confirm-dialog-accept]');
    let pendingForm = null;

    document.addEventListener('submit', event => {
      const form = event.target;
      if (!(form instanceof HTMLFormElement) || !form.dataset.confirmMessage || form.dataset.confirmApproved === 'true') return;
      if (!(confirmDialog instanceof HTMLDialogElement) || !confirmDialog.showModal || !confirmTitle || !confirmMessage || !confirmButton) return;
      event.preventDefault();
      pendingForm = form;
      confirmTitle.textContent = form.dataset.confirmTitle || form.dataset.confirmMessage;
      confirmMessage.textContent = form.dataset.confirmMessage;
      confirmButton.textContent = form.dataset.confirmLabel || confirmButton.dataset.defaultLabel || confirmButton.textContent;
      confirmDialog.returnFocus = form.querySelector('[type="submit"]');
      confirmDialog.addEventListener('close', () => confirmDialog.returnFocus?.focus(), { once: true });
      confirmDialog.showModal();
    });

    confirmButton?.addEventListener('click', () => {
      if (!pendingForm) return;
      const form = pendingForm;
      pendingForm = null;
      form.dataset.confirmApproved = 'true';
      confirmDialog.close();
      form.requestSubmit();
      delete form.dataset.confirmApproved;
    });

    confirmDialog?.addEventListener('close', () => {
      pendingForm = null;
    });

    document.addEventListener('click', event => {
      const trigger = event.target.closest('[data-dialog-open]');
      if (!trigger) return;
      const dialog = document.getElementById(trigger.dataset.dialogOpen);
      if (!(dialog instanceof HTMLDialogElement) || dialog.open) return;
      event.preventDefault();
      dialog.returnFocus = trigger;
      dialog.addEventListener('close', () => dialog.returnFocus?.focus(), { once: true });
      dialog.showModal();
    });
    document.addEventListener('keydown', event => {
      if (event.key !== 'Escape') return;
      document.querySelectorAll('dialog[open]').forEach(dialog => dialog.close());
    });
  }

  function installConsentEnhancement() {
    document.addEventListener('click', event => {
      if (!(event.target instanceof Element)) return;
      const trigger = event.target.closest('[data-js-cookie-preferences]');
      const dialog = document.getElementById('cookie-preferences-modal');
      if (!trigger || !(dialog instanceof HTMLDialogElement) || typeof dialog.showModal !== 'function' || dialog.open) return;
      event.preventDefault();
      dialog.returnFocus = trigger;
      dialog.addEventListener('close', () => dialog.returnFocus?.focus(), { once: true });
      dialog.showModal();
    });

    document.addEventListener('submit', event => {
      const form = event.target;
      if (!(form instanceof HTMLFormElement) || !form.hasAttribute('data-consent-enhance') || form.dataset.consentNativeFallback === 'true') return;
      const action = new URL(form.action, window.location.href);
      if (action.origin !== window.location.origin) return;
      event.preventDefault();
      const submitter = event.submitter;
      const body = new FormData(form);
      if (submitter instanceof HTMLButtonElement || submitter instanceof HTMLInputElement) {
        if (submitter.name) body.set(submitter.name, submitter.value);
      }

      fetch(action, {
        method: form.method.toUpperCase(),
        body,
        credentials: 'same-origin',
        cache: 'no-store',
        headers: { Accept: 'text/html' },
      }).then(response => {
        if (!response.ok) throw new Error('Consent request failed');
        form.dispatchEvent(new Event('submitcomplete', { bubbles: true }));
        form.closest('#cookie-consent')?.remove();
        const dialog = form.closest('dialog');
        if (dialog instanceof HTMLDialogElement && dialog.open) dialog.close();
      }).catch(() => {
        form.dispatchEvent(new Event('submiterror', { bubbles: true }));
        form.dataset.consentNativeFallback = 'true';
        if (submitter instanceof HTMLButtonElement || submitter instanceof HTMLInputElement) form.requestSubmit(submitter);
        else form.requestSubmit();
        delete form.dataset.consentNativeFallback;
      });
    });
  }

  function installSingleSubmitState() {
    const inputStates = new WeakMap();
    const loadingDefault = document.getElementById('toast-container')?.dataset.loadingDefault || '';

    function setBusy(form, busy) {
      Array.from(form.elements).filter(button => button.type === 'submit').forEach(button => {
        if (busy) {
          button.style.setProperty('--btn-hold-width', `${button.offsetWidth}px`);
          button.setAttribute('aria-busy', 'true');
          button.setAttribute('aria-disabled', 'true');
          const loading = button.dataset.loadingText || loadingDefault;
          button.dataset.loadingText = loading;
          if (button instanceof HTMLInputElement) {
            inputStates.set(button, button.value);
            button.value = loading;
          } else {
            button.dataset.idleText = button.textContent;
            button.textContent = loading;
          }
        } else {
          button.removeAttribute('aria-busy');
          button.removeAttribute('aria-disabled');
          if (button instanceof HTMLInputElement) {
            const value = inputStates.get(button);
            if (value !== undefined) {
              button.value = value;
              inputStates.delete(button);
            }
          } else if (button.dataset.idleText) {
            button.textContent = button.dataset.idleText;
          }
          button.style.removeProperty('--btn-hold-width');
        }
      });
      if (busy) form.dataset.submitting = 'true';
      else delete form.dataset.submitting;
    }

    document.addEventListener('submit', event => {
      const form = event.target;
      if (!(form instanceof HTMLFormElement)) return;
      if (form.method === 'dialog') return;
      if (form.dataset.confirmMessage && form.dataset.confirmApproved !== 'true') return;
      if (form.dataset.submitting) {
        event.preventDefault();
        return;
      }
      setBusy(form, true);
    }, true);

    for (const eventName of ['submiterror', 'submitcomplete']) {
      document.addEventListener(eventName, event => {
        if (event.target instanceof HTMLFormElement) setBusy(event.target, false);
      });
    }

    window.addEventListener('pageshow', event => {
      if (event.persisted) {
        document.querySelectorAll('form[data-submitting]').forEach(form => setBusy(form, false));
      }
    });
  }

  function initializeComponentGallery() {
    if (window.location.pathname !== '/debug/components') return;
    document.querySelectorAll('input[data-indeterminate]').forEach(input => {
      input.indeterminate = true;
    });
  }

  function installHealthRefresh() {
    const link = document.querySelector('[data-health-refresh]');
    if (!link) return;

    const line = document.createElement('p');
    line.className = 'auto-refresh';
    const label = document.createElement('span');
    label.textContent = link.dataset.autoRefreshLabel || 'Auto-refreshing in';
    const countdown = document.createElement('span');
    countdown.id = 'countdown';
    countdown.textContent = '30';
    const seconds = document.createElement('span');
    seconds.textContent = link.dataset.secondsLabel || 's';
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'button button-secondary';
    const pauseLabel = link.dataset.pauseLabel || 'Pause';
    const resumeLabel = link.dataset.resumeLabel || 'Resume';
    let paused = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    let remaining = 30;
    let lastTick = Date.now();

    const render = () => {
      button.textContent = paused ? resumeLabel : pauseLabel;
      button.setAttribute('aria-pressed', String(paused));
      label.textContent = paused ? resumeLabel : (link.dataset.autoRefreshLabel || 'Auto-refreshing in');
      countdown.textContent = String(remaining);
      line.replaceChildren(label, document.createTextNode(' '), countdown, seconds, document.createTextNode(' '), button);
    };
    button.addEventListener('click', () => {
      paused = !paused;
      lastTick = Date.now();
      render();
    });
    render();
    link.insertAdjacentElement('afterend', line);
    window.setInterval(() => {
      if (paused) return;
      const now = Date.now();
      if (now - lastTick < 1000) return;
      remaining -= Math.floor((now - lastTick) / 1000);
      lastTick = now;
      if (remaining <= 0) {
        window.location.reload();
        return;
      }
      countdown.textContent = String(remaining);
    }, 250);
  }

  function installNotificationChannel() {
    const bell = document.querySelector('.notification-bell[data-notification-ws][data-notification-history]');
    if (!bell || !window.WebSocket) return;

    const summary = bell.querySelector('summary');
    if (!summary) return;
    let socket = null;
    let reconnectDelay = 1000;
    let reconnectTimer = null;
    let pollTimer = null;
    let manuallyClosed = false;

    function isSafeNotificationPath(value) {
      if (typeof value !== 'string' || !value.startsWith('/') || value.startsWith('//') || /[\\\u0000-\u001f\u007f-\u009f]/.test(value)) return false;
      try {
        return new URL(value, window.location.origin).origin === window.location.origin;
      } catch {
        return false;
      }
    }

    function removeUnsafeNotificationLinks(root) {
      root.querySelectorAll('.notification-title[href]').forEach(link => {
        if (!isSafeNotificationPath(link.getAttribute('href'))) link.removeAttribute('href');
      });
    }

    removeUnsafeNotificationLinks(bell);
    bell.addEventListener('click', event => {
      const link = event.target.closest?.('.notification-title[href]');
      if (link && !isSafeNotificationPath(link.getAttribute('href'))) {
        event.preventDefault();
        link.removeAttribute('href');
      }
    });

    function setUnreadCount(count) {
      const safeCount = Number.isFinite(count) ? Math.max(0, Math.trunc(count)) : 0;
      let badge = summary.querySelector('[data-notification-count]');
      if (safeCount === 0) {
        badge?.remove();
        return;
      }
      if (!badge) {
        badge = document.createElement('span');
        badge.className = 'badge';
        summary.append(badge);
      }
      badge.dataset.notificationCount = String(safeCount);
      badge.textContent = safeCount > 9 ? '9+' : String(safeCount);
      const label = bell.dataset.unreadTemplate || String(safeCount);
      badge.setAttribute('aria-label', label.replace('{count}', String(safeCount)));
    }

    async function pollHistory() {
      const controller = new AbortController();
      const timeout = window.setTimeout(() => controller.abort(), 10000);
      try {
        const response = await fetch(bell.dataset.notificationHistory, {
          credentials: 'same-origin', cache: 'no-store', signal: controller.signal,
          headers: { Accept: 'text/html' },
        });
        if (!response.ok) return;
        const html = await response.text();
        const page = new DOMParser().parseFromString(html, 'text/html');
        const incomingBell = page.querySelector('.notification-bell');
        const incomingBadge = incomingBell?.querySelector('[data-notification-count]');
        setUnreadCount(Number(incomingBadge?.dataset.notificationCount || 0));
        const incomingDropdown = incomingBell?.querySelector('.notification-dropdown');
        const currentDropdown = bell.querySelector('.notification-dropdown');
        if (incomingDropdown && currentDropdown) {
          removeUnsafeNotificationLinks(incomingDropdown);
          currentDropdown.replaceWith(incomingDropdown.cloneNode(true));
        }
      } catch {
        // A later poll or reconnect retries transient network failures.
      } finally {
        window.clearTimeout(timeout);
      }
    }

    function startPolling() {
      if (pollTimer !== null) return;
      pollHistory();
      pollTimer = window.setInterval(pollHistory, 15000);
    }

    function stopPolling() {
      if (pollTimer === null) return;
      window.clearInterval(pollTimer);
      pollTimer = null;
    }

    function reconnect() {
      if (manuallyClosed || reconnectTimer !== null) return;
      startPolling();
      const jitter = 0.8 + Math.random() * 0.4;
      reconnectTimer = window.setTimeout(() => {
        reconnectTimer = null;
        connect();
      }, Math.round(reconnectDelay * jitter));
      reconnectDelay = Math.min(30000, reconnectDelay * 2);
    }

    function connect() {
      if (manuallyClosed) return;
      const address = new URL(bell.dataset.notificationWs, window.location.href);
      address.protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      try {
        socket = new WebSocket(address);
      } catch {
        reconnect();
        return;
      }
      socket.addEventListener('open', () => {
        reconnectDelay = 1000;
        stopPolling();
        pollHistory();
      });
      socket.addEventListener('message', event => {
        let message;
        try {
          message = JSON.parse(event.data);
        } catch {
          socket.close(1008, 'invalid message');
          return;
        }
        if (message.type === 'unread_count' && Number.isInteger(message.count)) {
          setUnreadCount(message.count);
        } else if (message.type === 'notification') {
          const type = ['success', 'info', 'warning', 'error', 'security'].includes(message.level) ? message.level : 'info';
          showToast([message.title, message.body].filter(Boolean).join(': '), type);
          pollHistory();
        } else if (message.type === 'ping') {
          socket.send(JSON.stringify({ type: 'pong' }));
        } else {
          socket.close(1008, 'invalid message');
        }
      });
      socket.addEventListener('close', reconnect, { once: true });
      socket.addEventListener('error', () => socket.close());
    }

    window.addEventListener('pagehide', () => {
      manuallyClosed = true;
      stopPolling();
      if (reconnectTimer !== null) window.clearTimeout(reconnectTimer);
      socket?.close(1000, 'page hidden');
    }, { once: true });
    connect();
  }

  document.addEventListener('DOMContentLoaded', () => {
    setDirtyState();
    observeNetwork();
    rememberOfflineStrings();
    startWatchdog();
    installFetchGuard();
    installCopyControls();
    installNavigationDrawer();
    installProfileMenu();
    installSingleSubmitState();
    installNativeDialogs();
    installConsentEnhancement();
    installNotificationChannel();
    initializeComponentGallery();
    installHealthRefresh();
  }, { once: true });
  if (document.readyState === 'complete') registerWorker();
  else window.addEventListener('load', registerWorker, { once: true });
})();
