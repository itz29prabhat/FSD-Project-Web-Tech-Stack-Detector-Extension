/**
 * content.js — Web Tech Stack Detector v2
 * =========================================
 * Comprehensive detection engine:
 *   • Frontend frameworks & libraries
 *   • Programming languages (JS, PHP, Python, Ruby, Go, Rust...)
 *   • CSS frameworks & preprocessors
 *   • CMS & e-commerce platforms
 *   • Backend / server hints
 *   • Build tools & bundlers
 *   • Analytics & tracking
 *   • CDN, hosting, cloud services
 *   • Databases (where detectable client-side)
 *   • Security tools
 *   • UI component libraries
 *   • Payment processors
 *   • Maps & geo services
 */

// ─── Utility Helpers ─────────────────────────────────────────────────────────

const hasGlobal = (name) => { try { return typeof window[name] !== 'undefined'; } catch { return false; } };
const scriptMatches = (pat) => Array.from(document.querySelectorAll('script[src]')).some(s => pat.test(s.src));
const inlineMatches = (pat) => Array.from(document.querySelectorAll('script:not([src])')).some(s => pat.test(s.textContent));
const linkMatches   = (pat) => Array.from(document.querySelectorAll('link[href]')).some(l => pat.test(l.href));
const metaContent   = (name) => { const el = document.querySelector(`meta[name="${name}"],meta[property="${name}"]`); return el ? el.getAttribute('content') : null; };
const metaMatches   = (attr, pat) => Array.from(document.querySelectorAll('meta')).some(m => pat.test(m.getAttribute(attr) || ''));
const htmlContains  = (pat) => pat.test(document.documentElement.innerHTML);
const getCookie     = (name) => { const m = document.cookie.match(new RegExp('(^| )' + name + '=([^;]+)')); return m ? m[2] : null; };
const hasClass      = (pat) => Array.from(document.querySelectorAll('[class]')).slice(0, 100).some(el => pat.test(el.className));
const allClasses    = () => Array.from(document.querySelectorAll('[class]')).slice(0, 200).map(e => e.className).join(' ');

function getVer(...paths) {
  for (const p of paths) {
    try {
      const parts = p.split('.');
      let o = window;
      for (const k of parts) { o = o[k]; if (o == null) break; }
      if (typeof o === 'string' && /\d/.test(o)) return o;
      if (typeof o === 'number') return String(o);
    } catch {}
  }
  return null;
}

// ─── Detectors ───────────────────────────────────────────────────────────────

const DETECTORS = [

  // ════════════════════════════════════════
  // PROGRAMMING LANGUAGES
  // ════════════════════════════════════════

  {
    name: 'JavaScript', category: 'Language', icon: '𝗝𝗦',
    color: '#f7df1e',
    detect() {
      // JS is almost always present — check for any JS usage
      const hasScripts = document.querySelectorAll('script').length > 0;
      const hasJsFiles = scriptMatches(/\.m?js(\?|$)/);
      if (!hasScripts && !hasJsFiles) return null;
      return { confidence: 'high', version: null, evidence: 'JavaScript present on page' };
    }
  },

  {
    name: 'TypeScript', category: 'Language', icon: '𝗧𝗦',
    color: '#3178c6',
    detect() {
      // TS compiles to JS; detectable via source maps or bundler artifacts
      const hasTsMap = Array.from(document.querySelectorAll('script[src]'))
        .some(s => /\.ts(\?|$)/.test(s.src));
      const hasSourceMap = inlineMatches(/\/\/# sourceMappingURL=.*\.ts/);
      const fromBundler = scriptMatches(/\.[a-f0-9]{8}\.js/) && (hasGlobal('__NEXT_DATA__') || hasGlobal('__nuxt__') || hasGlobal('angular'));
      const tsHint = inlineMatches(/tslib|__awaiter|__generator|__decorate|__metadata/);
      if (!hasTsMap && !hasSourceMap && !tsHint && !fromBundler) return null;
      let evidence = [];
      if (hasTsMap) evidence.push('.ts file reference found');
      if (hasSourceMap) evidence.push('TypeScript source map reference');
      if (tsHint) evidence.push('TypeScript runtime helpers detected (tslib)');
      return { confidence: tsHint || hasTsMap ? 'high' : 'medium', version: null, evidence: evidence.join('; ') };
    }
  },

  {
    name: 'PHP', category: 'Language', icon: '🐘',
    color: '#777bb4',
    detect() {
      const phpUrl   = /\.php(?:\?|$|#)/.test(location.href);
      const phpCookie = !!getCookie('PHPSESSID');
      const phpScript = scriptMatches(/\.php(?:\?|$)/);
      const phpMeta   = metaMatches('content', /php/i);
      const phpHtml   = htmlContains(/X-Powered-By:\s*PHP/i);
      if (!phpUrl && !phpCookie && !phpScript && !phpMeta && !phpHtml) return null;
      let evidence = [];
      if (phpUrl) evidence.push('.php extension in URL');
      if (phpCookie) evidence.push('PHPSESSID cookie');
      if (phpScript) evidence.push('PHP script src');
      return { confidence: phpCookie ? 'high' : phpUrl ? 'high' : 'medium', version: null, evidence: evidence.join('; ') };
    }
  },

  {
    name: 'Python', category: 'Language', icon: '🐍',
    color: '#3572A5',
    detect() {
      // Django/Flask hints
      const hasDjango = hasGlobal('django') || htmlContains(/csrfmiddlewaretoken/i) || !!document.querySelector('[name="csrfmiddlewaretoken"]');
      const hasFlask  = getCookie('session') && inlineMatches(/flask|werkzeug/i);
      const hasFastAPI = htmlContains(/fastapi|uvicorn/i);
      const hasDjangoAdmin = !!document.querySelector('#django-admin-form, .grp-module') || htmlContains(/\/static\/admin\/css\/base/);
      if (!hasDjango && !hasFlask && !hasFastAPI && !hasDjangoAdmin) return null;
      let evidence = [];
      if (hasDjango || hasDjangoAdmin) evidence.push('Django CSRF token / admin detected');
      if (hasFlask) evidence.push('Flask session / Werkzeug hint');
      if (hasFastAPI) evidence.push('FastAPI/Uvicorn reference');
      return { confidence: hasDjango || hasDjangoAdmin ? 'high' : 'medium', version: null, evidence: evidence.join('; ') };
    }
  },

  {
    name: 'Ruby', category: 'Language', icon: '💎',
    color: '#CC342D',
    detect() {
      const railsCsrf   = !!document.querySelector('meta[name="csrf-token"], meta[name="csrf-param"]');
      const railsRoutes = htmlContains(/data-turbo|data-turbolinks|Turbolinks/);
      const railsCookie = !!getCookie('_session_id') || !!getCookie('_rails_session');
      const railsScript = scriptMatches(/turbo(?:links)?(?:\.min)?\.js/i);
      if (!railsCsrf && !railsRoutes && !railsCookie && !railsScript) return null;
      let evidence = [];
      if (railsCsrf) evidence.push('Rails CSRF meta tags found');
      if (railsRoutes) evidence.push('Turbo/Turbolinks (Rails) detected');
      if (railsCookie) evidence.push('Rails session cookie found');
      return { confidence: railsCsrf ? 'high' : 'medium', version: null, evidence: evidence.join('; ') };
    }
  },

  {
    name: 'Go (Golang)', category: 'Language', icon: '🔵',
    color: '#00ADD8',
    detect() {
      // Go web apps often use Hugo, Gin, Echo — look for Hugo static site markers
      const isHugo = !!document.querySelector('meta[name="generator"][content*="Hugo"]') || htmlContains(/\/hugo(?:-\w+)?\.css|hugo-/i);
      const goHint = htmlContains(/Gin Gonic|echo\.labstack|go-chi/i);
      if (!isHugo && !goHint) return null;
      return {
        confidence: isHugo ? 'high' : 'low',
        version: (() => { const el = document.querySelector('meta[name="generator"]'); return el && /Hugo\s+([\d.]+)/i.test(el.content) ? el.content.match(/Hugo\s+([\d.]+)/i)[1] : null; })(),
        evidence: isHugo ? 'Hugo (Go) static site generator detected' : 'Go web framework reference'
      };
    }
  },

  {
    name: 'Rust', category: 'Language', icon: '🦀',
    color: '#ce412b',
    detect() {
      // Rust/WASM or Yew/Actix hints
      const hasWasm = !!document.querySelector('script[type="module"]') && scriptMatches(/\.wasm/);
      const rustHint = inlineMatches(/wasm_bindgen|__wbg_|rustc/i);
      if (!hasWasm && !rustHint) return null;
      return { confidence: rustHint ? 'high' : 'medium', version: null, evidence: rustHint ? 'Rust/WASM bindings detected' : 'WebAssembly module loaded' };
    }
  },

  {
    name: 'Java', category: 'Language', icon: '☕',
    color: '#B07219',
    detect() {
      const jsfViewState = !!document.querySelector('[id$=":j_idt"], [id*="javax.faces"]') || htmlContains(/javax\.faces|jakarta\.faces/);
      const springHint   = htmlContains(/Whitelabel Error Page|Spring Boot/i) || !!getCookie('JSESSIONID');
      const jspHint      = /\.jsp(?:\?|$)/.test(location.href) || scriptMatches(/\.jsp(?:\?|$)/);
      if (!jsfViewState && !springHint && !jspHint) return null;
      let evidence = [];
      if (getCookie('JSESSIONID')) evidence.push('JSESSIONID cookie (Java Servlet)');
      if (jspHint) evidence.push('.jsp in URL (JSP pages)');
      if (jsfViewState) evidence.push('JSF component IDs found');
      return { confidence: getCookie('JSESSIONID') ? 'high' : 'medium', version: null, evidence: evidence.join('; ') };
    }
  },

  {
    name: 'C# / .NET', category: 'Language', icon: '🔷',
    color: '#178600',
    detect() {
      const aspNet    = !!getCookie('ASP.NET_SessionId') || !!getCookie('.ASPXAUTH');
      const viewState = !!document.querySelector('#__VIEWSTATE, input[name="__VIEWSTATE"]');
      const blazor    = hasGlobal('Blazor') || scriptMatches(/_framework\/blazor/);
      const dotnetHint = htmlContains(/\.axd|__doPostBack|WebResource\.axd/);
      if (!aspNet && !viewState && !blazor && !dotnetHint) return null;
      let evidence = [];
      if (aspNet) evidence.push('ASP.NET session cookie');
      if (viewState) evidence.push('__VIEWSTATE hidden field');
      if (blazor) evidence.push('Blazor WebAssembly detected');
      return { confidence: aspNet || viewState ? 'high' : 'medium', version: null, evidence: evidence.join('; ') };
    }
  },

  // ════════════════════════════════════════
  // FRONTEND FRAMEWORKS
  // ════════════════════════════════════════

  {
    name: 'React', category: 'Frontend Framework', icon: '⚛️',
    color: '#61dafb',
    detect() {
      const devtools  = hasGlobal('__REACT_DEVTOOLS_GLOBAL_HOOK__');
      const root      = !!document.querySelector('[data-reactroot]');
      const fromScript = scriptMatches(/react(?:[-.]dom)?(?:\.min)?\.js|react@\d/i);
      if (!devtools && !root && !fromScript && !hasGlobal('__NEXT_DATA__')) return null;
      const version = getVer('React.version');
      let e = [];
      if (devtools) e.push('React DevTools hook');
      if (root) e.push('data-reactroot attribute');
      if (fromScript) e.push('React script tag');
      return { confidence: devtools || root ? 'high' : 'medium', version, evidence: e.join('; ') };
    }
  },

  {
    name: 'Next.js', category: 'Frontend Framework', icon: '▲',
    color: '#000000',
    detect() {
      const nextData   = hasGlobal('__NEXT_DATA__');
      const nextScript = scriptMatches(/\/_next\/static\//);
      const nextLink   = linkMatches(/\/_next\/static\//);
      const nextMeta   = !!document.querySelector('meta[name="next-head-count"]');
      if (!nextData && !nextScript && !nextLink && !nextMeta) return null;
      return { confidence: nextData ? 'high' : 'medium', version: null, evidence: nextData ? '__NEXT_DATA__ global' : '/_next/ resources' };
    }
  },

  {
    name: 'Vue.js', category: 'Frontend Framework', icon: '💚',
    color: '#42b883',
    detect() {
      const vue3 = hasGlobal('__VUE__') || hasGlobal('__vue_app__');
      const vue2 = hasGlobal('Vue');
      const fromScript = scriptMatches(/vue(?:\.runtime|\.min)?\.js|vue@\d/i);
      const vueAttr = !!document.querySelector('[data-v-app]');
      if (!vue3 && !vue2 && !fromScript && !vueAttr) return null;
      return { confidence: vue3 || vue2 ? 'high' : 'medium', version: getVer('Vue.version'), evidence: vue3 ? 'Vue 3 global detected' : vue2 ? 'Vue 2 global detected' : 'Vue script tag' };
    }
  },

  {
    name: 'Angular', category: 'Frontend Framework', icon: '🔺',
    color: '#dd0031',
    detect() {
      const ngAttr = document.querySelector('[ng-version]');
      const ngGlobal = hasGlobal('ng') || hasGlobal('getAllAngularRootElements');
      const fromScript = scriptMatches(/@angular\/core|angular(?:\.min)?\.js/i);
      if (!ngAttr && !ngGlobal && !fromScript) return null;
      return { confidence: ngAttr || ngGlobal ? 'high' : 'medium', version: ngAttr ? ngAttr.getAttribute('ng-version') : getVer('ng.VERSION.full'), evidence: ngAttr ? `ng-version="${ngAttr.getAttribute('ng-version')}"` : 'Angular global detected' };
    }
  },

  {
    name: 'Svelte', category: 'Frontend Framework', icon: '🧡',
    color: '#ff3e00',
    detect() {
      const svelteClass = hasClass(/svelte-[a-z0-9]{7}/);
      const fromScript  = scriptMatches(/svelte/i);
      if (!svelteClass && !fromScript) return null;
      return { confidence: svelteClass ? 'high' : 'medium', version: null, evidence: svelteClass ? 'Svelte-hashed class names in DOM' : 'Svelte script tag' };
    }
  },

  {
    name: 'Nuxt.js', category: 'Frontend Framework', icon: '💚',
    color: '#00dc82',
    detect() {
      const nuxtGlobal = hasGlobal('__nuxt__') || hasGlobal('__NUXT__');
      const nuxtScript = scriptMatches(/\/_nuxt\//);
      if (!nuxtGlobal && !nuxtScript) return null;
      return { confidence: nuxtGlobal ? 'high' : 'medium', version: null, evidence: nuxtGlobal ? '__NUXT__ global' : '/_nuxt/ resources' };
    }
  },

  {
    name: 'Gatsby', category: 'Frontend Framework', icon: '💜',
    color: '#663399',
    detect() {
      const gatsby = hasGlobal('___gatsby') || hasGlobal('__gatsby');
      const fromScript = scriptMatches(/gatsby-/i);
      if (!gatsby && !fromScript) return null;
      return { confidence: gatsby ? 'high' : 'medium', version: null, evidence: gatsby ? '___gatsby global' : 'Gatsby static assets' };
    }
  },

  {
    name: 'Remix', category: 'Frontend Framework', icon: '💿',
    color: '#121212',
    detect() {
      const remix = hasGlobal('__remixContext') || hasGlobal('__remixRouteModules');
      const fromScript = scriptMatches(/\/build\/entry\.client/);
      if (!remix && !fromScript) return null;
      return { confidence: remix ? 'high' : 'medium', version: null, evidence: remix ? '__remixContext global found' : 'Remix build assets' };
    }
  },

  {
    name: 'Astro', category: 'Frontend Framework', icon: '🚀',
    color: '#ff5d01',
    detect() {
      const astroMeta = !!document.querySelector('meta[name="generator"][content*="Astro"]');
      const astroAttr = !!document.querySelector('[data-astro-cid], [astro-island]');
      const astroScript = scriptMatches(/\/_astro\//);
      if (!astroMeta && !astroAttr && !astroScript) return null;
      return { confidence: astroMeta || astroAttr ? 'high' : 'medium', version: null, evidence: astroMeta ? 'Astro generator meta tag' : astroAttr ? 'Astro island component found' : '/_astro/ resources' };
    }
  },

  // ════════════════════════════════════════
  // JS LIBRARIES
  // ════════════════════════════════════════

  {
    name: 'jQuery', category: 'JS Library', icon: 'jQ',
    color: '#0769ad',
    detect() {
      const jq = hasGlobal('jQuery') || (hasGlobal('$') && window.$ && window.$?.fn?.jquery);
      const fromScript = scriptMatches(/jquery(?:\.min)?\.js|jquery-\d/i);
      if (!jq && !fromScript) return null;
      return { confidence: jq ? 'high' : 'medium', version: (() => { try { return window.jQuery?.fn?.jquery; } catch { return null; } })(), evidence: jq ? 'jQuery global detected' : 'jQuery script tag' };
    }
  },

  {
    name: 'Lodash', category: 'JS Library', icon: '🔧',
    color: '#3492ff',
    detect() {
      const lod = hasGlobal('_') && window._?.VERSION && window._?.chunk;
      const fromScript = scriptMatches(/lodash(?:\.min)?\.js/i);
      if (!lod && !fromScript) return null;
      return { confidence: lod ? 'high' : 'medium', version: getVer('_.VERSION'), evidence: lod ? 'Lodash _ global' : 'Lodash script tag' };
    }
  },

  {
    name: 'D3.js', category: 'JS Library', icon: '📊',
    color: '#f9a03c',
    detect() {
      const d3 = hasGlobal('d3') && window.d3?.version;
      const fromScript = scriptMatches(/d3(?:\.min)?\.js|d3@\d/i);
      if (!d3 && !fromScript) return null;
      return { confidence: d3 ? 'high' : 'medium', version: getVer('d3.version'), evidence: d3 ? 'D3.js global found' : 'D3 script tag' };
    }
  },

  {
    name: 'Three.js', category: 'JS Library', icon: '🎲',
    color: '#049ef4',
    detect() {
      const three = hasGlobal('THREE') && window.THREE?.REVISION;
      const fromScript = scriptMatches(/three(?:\.min)?\.js/i);
      if (!three && !fromScript) return null;
      return { confidence: three ? 'high' : 'medium', version: getVer('THREE.REVISION'), evidence: three ? 'THREE.js global' : 'Three.js script tag' };
    }
  },

  {
    name: 'Alpine.js', category: 'JS Library', icon: '🏔️',
    color: '#77c1d2',
    detect() {
      const alpine = hasGlobal('Alpine');
      const xAttr  = !!document.querySelector('[x-data], [x-bind], [x-on]');
      const fromScript = scriptMatches(/alpinejs|alpine\.js/i);
      if (!alpine && !xAttr && !fromScript) return null;
      return { confidence: alpine || xAttr ? 'high' : 'medium', version: getVer('Alpine.version'), evidence: alpine ? 'Alpine.js global' : xAttr ? 'x-data/x-bind attributes in DOM' : 'Alpine.js script tag' };
    }
  },

  {
    name: 'HTMX', category: 'JS Library', icon: '⚡',
    color: '#3d72d7',
    detect() {
      const htmx = hasGlobal('htmx');
      const htmxAttr = !!document.querySelector('[hx-get],[hx-post],[hx-target]');
      const fromScript = scriptMatches(/htmx(?:\.min)?\.js/i);
      if (!htmx && !htmxAttr && !fromScript) return null;
      return { confidence: htmx || htmxAttr ? 'high' : 'medium', version: getVer('htmx.version'), evidence: htmx ? 'htmx global found' : htmxAttr ? 'hx-* attributes in DOM' : 'HTMX script tag' };
    }
  },

  {
    name: 'RxJS', category: 'JS Library', icon: '🔄',
    color: '#e8002d',
    detect() {
      const rxjs = hasGlobal('rxjs') || inlineMatches(/from rxjs|import.*rxjs/);
      const fromScript = scriptMatches(/rxjs(?:\.min)?\.js/i);
      if (!rxjs && !fromScript) return null;
      return { confidence: rxjs ? 'high' : 'medium', version: null, evidence: rxjs ? 'RxJS global detected' : 'RxJS script tag' };
    }
  },

  // ════════════════════════════════════════
  // CSS FRAMEWORKS & PREPROCESSORS
  // ════════════════════════════════════════

  {
    name: 'Tailwind CSS', category: 'CSS Framework', icon: '🌊',
    color: '#06b6d4',
    detect() {
      const cdnLoad   = scriptMatches(/cdn\.tailwindcss\.com|tailwind\.min\.js/i);
      const config    = inlineMatches(/tailwind\.config/);
      const twClasses = /\b(?:flex|grid|p-\d|m-\d|text-(?:xs|sm|lg|xl|2xl)|bg-(?:blue|red|green|gray|white|black)-\d{2,3}|rounded(?:-\w+)?|shadow(?:-\w+)?|w-full|h-screen|max-w-|gap-\d|items-center|justify-between)\b/.test(allClasses());
      if (!cdnLoad && !config && !twClasses) return null;
      return { confidence: cdnLoad || config ? 'high' : 'medium', version: null, evidence: cdnLoad ? 'Tailwind CDN loaded' : config ? 'tailwind.config found' : 'Tailwind utility classes in DOM' };
    }
  },

  {
    name: 'Bootstrap', category: 'CSS Framework', icon: '🟣',
    color: '#7952b3',
    detect() {
      const bsGlobal = hasGlobal('bootstrap') || (hasGlobal('$') && window.$?.fn?.modal);
      const fromScript = scriptMatches(/bootstrap(?:\.min)?\.js/i);
      const fromLink   = linkMatches(/bootstrap(?:\.min)?\.css/i);
      if (!bsGlobal && !fromScript && !fromLink) return null;
      return { confidence: bsGlobal ? 'high' : 'medium', version: getVer('bootstrap.Tooltip.VERSION'), evidence: bsGlobal ? 'Bootstrap global detected' : fromLink ? 'Bootstrap CSS loaded' : 'Bootstrap script tag' };
    }
  },

  {
    name: 'Bulma', category: 'CSS Framework', icon: '💪',
    color: '#00d1b2',
    detect() {
      const bulmaClass = hasClass(/\b(?:column|columns|hero|navbar|button is-|card|tile)\b/) && linkMatches(/bulma(?:\.min)?\.css/i);
      const fromLink   = linkMatches(/bulma(?:\.min)?\.css/i);
      if (!bulmaClass && !fromLink) return null;
      return { confidence: bulmaClass ? 'high' : 'medium', version: null, evidence: fromLink ? 'Bulma CSS loaded' : 'Bulma class names found' };
    }
  },

  {
    name: 'Sass / SCSS', category: 'CSS Preprocessor', icon: '💅',
    color: '#c69',
    detect() {
      // Sass compiled CSS often has specific comment blocks or sourcemap refs
      const sassMap = Array.from(document.querySelectorAll('link[rel="stylesheet"]'))
        .some(l => /\.scss\.map|sass\.map/.test(l.href));
      const sassComment = inlineMatches(/Generated by Sass|scss\.map/);
      if (!sassMap && !sassComment) return null;
      return { confidence: 'medium', version: null, evidence: sassMap ? 'Sass source map reference found' : 'Sass comment in styles' };
    }
  },

  // ════════════════════════════════════════
  // BUILD TOOLS & BUNDLERS
  // ════════════════════════════════════════

  {
    name: 'Webpack', category: 'Build Tool', icon: '📦',
    color: '#8dd6f9',
    detect() {
      const webpackChunk = hasGlobal('webpackChunk') || hasGlobal('webpackJsonp') || hasGlobal('__webpack_require__');
      const fromScript   = scriptMatches(/webpack(?:\.min)?\.js|chunk\.[a-f0-9]{8}\.js/i);
      if (!webpackChunk && !fromScript) return null;
      return { confidence: webpackChunk ? 'high' : 'medium', version: null, evidence: webpackChunk ? 'Webpack runtime global found' : 'Webpack chunked bundles detected' };
    }
  },

  {
    name: 'Vite', category: 'Build Tool', icon: '⚡',
    color: '#646cff',
    detect() {
      const viteScript = scriptMatches(/\/@vite\/|\/vite\.svg|@vite\/client/);
      const viteMeta   = !!document.querySelector('script[type="module"][src*="/@vite"]');
      const viteHMR    = inlineMatches(/__vite_hmr|import\.meta\.hot|\/\/@vite/);
      if (!viteScript && !viteMeta && !viteHMR) return null;
      return { confidence: viteScript || viteMeta ? 'high' : 'medium', version: null, evidence: viteScript ? 'Vite dev client detected' : 'Vite HMR reference found' };
    }
  },

  {
    name: 'Parcel', category: 'Build Tool', icon: '📦',
    color: '#f7b93e',
    detect() {
      const parcel = scriptMatches(/parcel-runtime|\.parcel-cache/i) || hasGlobal('parcelRequire');
      if (!parcel) return null;
      return { confidence: 'medium', version: null, evidence: 'Parcel runtime detected' };
    }
  },

  // ════════════════════════════════════════
  // CMS & PLATFORMS
  // ════════════════════════════════════════

  {
    name: 'WordPress', category: 'CMS', icon: '📝',
    color: '#21759b',
    detect() {
      const wpPaths   = htmlContains(/wp-content|wp-includes/);
      const wpGlobal  = hasGlobal('wpApiSettings') || hasGlobal('wp');
      const wpMeta    = !!document.querySelector('meta[name="generator"][content*="WordPress"]');
      const wpCookie  = !!getCookie('wordpress_logged_in') || !!getCookie('wp-settings-time');
      if (!wpPaths && !wpGlobal && !wpMeta && !wpCookie) return null;
      const version = (() => { const el = document.querySelector('meta[name="generator"]'); const m = el?.content?.match(/WordPress ([\d.]+)/i); return m?.[1]; })();
      let e = [];
      if (wpMeta) e.push(`WordPress generator tag${version ? ` v${version}` : ''}`);
      if (wpPaths) e.push('wp-content/wp-includes paths');
      if (wpCookie) e.push('WordPress cookie found');
      return { confidence: wpMeta || wpPaths ? 'high' : 'medium', version, evidence: e.join('; ') };
    }
  },

  {
    name: 'Shopify', category: 'E-Commerce', icon: '🛍️',
    color: '#96bf48',
    detect() {
      const shopifyGlobal = hasGlobal('Shopify');
      const fromScript    = scriptMatches(/cdn\.shopify\.com/);
      if (!shopifyGlobal && !fromScript) return null;
      return { confidence: shopifyGlobal ? 'high' : 'high', version: null, evidence: shopifyGlobal ? 'Shopify global object' : 'Shopify CDN scripts' };
    }
  },

  {
    name: 'WooCommerce', category: 'E-Commerce', icon: '🛒',
    color: '#7f54b3',
    detect() {
      const woo = hasGlobal('woocommerce_params') || hasGlobal('wc_cart_params') || htmlContains(/woocommerce/i);
      if (!woo) return null;
      return { confidence: 'high', version: null, evidence: 'WooCommerce globals/classes found' };
    }
  },

  {
    name: 'Wix', category: 'CMS', icon: '🌐',
    color: '#faad4d',
    detect() {
      const wixGlobal = hasGlobal('wixBiSession');
      const wixScript = scriptMatches(/parastorage\.com|wixstatic\.com/);
      if (!wixGlobal && !wixScript) return null;
      return { confidence: wixGlobal ? 'high' : 'high', version: null, evidence: wixGlobal ? 'Wix session global' : 'Wix CDN resources' };
    }
  },

  {
    name: 'Squarespace', category: 'CMS', icon: '⬛',
    color: '#111111',
    detect() {
      const ss = hasGlobal('Squarespace') || !!document.querySelector('meta[name="generator"][content*="Squarespace"]');
      if (!ss) return null;
      return { confidence: 'high', version: null, evidence: 'Squarespace global/meta detected' };
    }
  },

  {
    name: 'Webflow', category: 'CMS', icon: '🌊',
    color: '#4353ff',
    detect() {
      const wf = hasGlobal('Webflow') || !!document.querySelector('meta[name="generator"][content*="Webflow"]');
      if (!wf) return null;
      return { confidence: 'high', version: null, evidence: 'Webflow global/meta detected' };
    }
  },

  {
    name: 'Drupal', category: 'CMS', icon: '💧',
    color: '#0678be',
    detect() {
      const drupal = hasGlobal('Drupal') || hasGlobal('drupalSettings') || !!document.querySelector('meta[name="generator"][content*="Drupal"]');
      if (!drupal) return null;
      return { confidence: 'high', version: null, evidence: 'Drupal global object or meta tag' };
    }
  },

  {
    name: 'Ghost', category: 'CMS', icon: '👻',
    color: '#738a94',
    detect() {
      const ghost = hasGlobal('ghost') || !!document.querySelector('meta[name="generator"][content*="Ghost"]') || htmlContains(/content\.ghost\.io/);
      if (!ghost) return null;
      return { confidence: 'high', version: null, evidence: 'Ghost CMS detected via meta or globals' };
    }
  },

  {
    name: 'Contentful', category: 'Headless CMS', icon: '📄',
    color: '#2478cc',
    detect() {
      const cf = hasGlobal('contentful') || scriptMatches(/cdn\.contentful\.com|contentful\.com\/spaces/i);
      if (!cf) return null;
      return { confidence: 'high', version: null, evidence: 'Contentful SDK/API detected' };
    }
  },

  // ════════════════════════════════════════
  // ANALYTICS
  // ════════════════════════════════════════

  {
    name: 'Google Analytics', category: 'Analytics', icon: '📈',
    color: '#e8710a',
    detect() {
      const ga4 = hasGlobal('gtag') || hasGlobal('dataLayer');
      const ua  = hasGlobal('ga') && typeof window.ga === 'function';
      if (!ga4 && !ua) return null;
      return { confidence: 'high', version: ga4 ? 'GA4' : 'Universal', evidence: ga4 ? 'gtag/dataLayer found' : 'ga() function detected' };
    }
  },

  {
    name: 'Hotjar', category: 'Analytics', icon: '🔥',
    color: '#fd3a5c',
    detect() {
      const hj = hasGlobal('hj') || hasGlobal('_hjSettings');
      if (!hj && !scriptMatches(/static\.hotjar\.com/)) return null;
      return { confidence: hj ? 'high' : 'medium', version: null, evidence: hj ? 'Hotjar hj() global' : 'Hotjar script tag' };
    }
  },

  {
    name: 'Segment', category: 'Analytics', icon: '📊',
    color: '#52bd95',
    detect() {
      const seg = hasGlobal('analytics') && window.analytics?.identify && window.analytics?.track;
      if (!seg && !scriptMatches(/cdn\.segment\.com/)) return null;
      return { confidence: seg ? 'high' : 'medium', version: null, evidence: seg ? 'Segment analytics global found' : 'Segment CDN script' };
    }
  },

  {
    name: 'Mixpanel', category: 'Analytics', icon: '🎯',
    color: '#7856ff',
    detect() {
      const mp = hasGlobal('mixpanel');
      if (!mp && !scriptMatches(/cdn\.mxpnl\.com|cdn\.mixpanel\.com/)) return null;
      return { confidence: mp ? 'high' : 'medium', version: null, evidence: mp ? 'Mixpanel global' : 'Mixpanel CDN script' };
    }
  },

  // ════════════════════════════════════════
  // CDN / HOSTING / CLOUD
  // ════════════════════════════════════════

  {
    name: 'Cloudflare', category: 'CDN / Security', icon: '🟠',
    color: '#f6821f',
    detect() {
      const cf = hasGlobal('__CF$cv$params') || scriptMatches(/cdnjs\.cloudflare\.com|\/cdn-cgi\//);
      if (!cf) return null;
      return { confidence: cf ? 'high' : 'medium', version: null, evidence: 'Cloudflare CDN/challenge detected' };
    }
  },

  {
    name: 'Firebase', category: 'Cloud / Backend', icon: '🔥',
    color: '#ffca28',
    detect() {
      const fb = hasGlobal('firebase') || hasGlobal('__FIREBASE_DEFAULTS__') || scriptMatches(/gstatic\.com\/firebasejs/);
      if (!fb) return null;
      return { confidence: 'high', version: getVer('firebase.SDK_VERSION'), evidence: 'Firebase SDK loaded' };
    }
  },

  {
    name: 'Vercel', category: 'Hosting', icon: '▲',
    color: '#000000',
    detect() {
      const vercel = hasGlobal('__VERCEL_INSIGHTS_INITIALIZED__') || hasGlobal('va') || !!document.querySelector('meta[name="vercel-deployment-url"]');
      if (!vercel && !scriptMatches(/vercel\.live|\.vercel\.app/)) return null;
      return { confidence: vercel ? 'high' : 'medium', version: null, evidence: vercel ? 'Vercel Analytics detected' : 'Vercel domain/script' };
    }
  },

  {
    name: 'Netlify', category: 'Hosting', icon: '🟢',
    color: '#00c7b7',
    detect() {
      const netlify = hasGlobal('netlifyIdentity') || scriptMatches(/netlify\.com|netlifyidentity/i) || htmlContains(/netlify-identity-widget/i);
      if (!netlify) return null;
      return { confidence: 'high', version: null, evidence: 'Netlify Identity / script detected' };
    }
  },

  {
    name: 'AWS (Amazon)', category: 'Cloud / Hosting', icon: '☁️',
    color: '#ff9900',
    detect() {
      const aws = scriptMatches(/amazonaws\.com|cloudfront\.net/i) || linkMatches(/amazonaws\.com|cloudfront\.net/i) || htmlContains(/s3\.amazonaws\.com|cloudfront\.net/);
      if (!aws) return null;
      return { confidence: 'medium', version: null, evidence: 'AWS S3/CloudFront resources detected' };
    }
  },

  // ════════════════════════════════════════
  // UI LIBRARIES
  // ════════════════════════════════════════

  {
    name: 'Material UI', category: 'UI Library', icon: '🎨',
    color: '#007fff',
    detect() {
      const mui = hasClass(/\bMui(?:Button|Box|Typography|Container|Grid)\b/);
      if (!mui && !scriptMatches(/@mui\/material|@material-ui\/core/i)) return null;
      return { confidence: mui ? 'high' : 'medium', version: null, evidence: mui ? 'MUI CSS class names in DOM' : 'MUI script tag' };
    }
  },

  {
    name: 'Ant Design', category: 'UI Library', icon: '🐜',
    color: '#1677ff',
    detect() {
      const antd = hasClass(/\bant-(?:btn|modal|table|form|input|menu)\b/);
      if (!antd && !scriptMatches(/antd(?:\.min)?\.js/i)) return null;
      return { confidence: antd ? 'high' : 'medium', version: null, evidence: antd ? 'Ant Design class names in DOM' : 'Ant Design script tag' };
    }
  },

  {
    name: 'Chakra UI', category: 'UI Library', icon: '⚡',
    color: '#319795',
    detect() {
      const chakra = hasGlobal('__chakra_env') || hasClass(/chakra-(?:button|text|box|stack|input)/);
      if (!chakra) return null;
      return { confidence: 'high', version: null, evidence: 'Chakra UI class names or global detected' };
    }
  },

  {
    name: 'shadcn/ui', category: 'UI Library', icon: '🖤',
    color: '#09090b',
    detect() {
      // shadcn uses Radix UI + Tailwind, look for Radix data attributes
      const radix = !!document.querySelector('[data-radix-popper-content-wrapper],[data-radix-collection-item],[data-radix-scroll-area-viewport]');
      if (!radix) return null;
      return { confidence: 'medium', version: null, evidence: 'Radix UI primitives (used by shadcn/ui) detected' };
    }
  },

  // ════════════════════════════════════════
  // PAYMENTS & SERVICES
  // ════════════════════════════════════════

  {
    name: 'Stripe', category: 'Payment', icon: '💳',
    color: '#635bff',
    detect() {
      const stripe = hasGlobal('Stripe') || scriptMatches(/js\.stripe\.com/);
      if (!stripe) return null;
      return { confidence: 'high', version: null, evidence: hasGlobal('Stripe') ? 'Stripe.js global' : 'Stripe script tag' };
    }
  },

  {
    name: 'PayPal', category: 'Payment', icon: '💰',
    color: '#003087',
    detect() {
      const pp = hasGlobal('paypal') || scriptMatches(/paypal\.com\/sdk|paypalobjects\.com/i);
      if (!pp) return null;
      return { confidence: 'high', version: null, evidence: 'PayPal SDK detected' };
    }
  },

  {
    name: 'Google Maps', category: 'Maps', icon: '🗺️',
    color: '#4285f4',
    detect() {
      const maps = (hasGlobal('google') && window.google?.maps) || scriptMatches(/maps\.googleapis\.com/);
      if (!maps) return null;
      return { confidence: 'high', version: getVer('google.maps.version'), evidence: 'Google Maps API detected' };
    }
  },

  {
    name: 'Mapbox', category: 'Maps', icon: '🗺️',
    color: '#4264fb',
    detect() {
      const mb = hasGlobal('mapboxgl') || scriptMatches(/api\.mapbox\.com|mapbox-gl/i);
      if (!mb) return null;
      return { confidence: 'high', version: getVer('mapboxgl.version'), evidence: 'Mapbox GL detected' };
    }
  },

  // ════════════════════════════════════════
  // STATE MANAGEMENT
  // ════════════════════════════════════════

  {
    name: 'Redux', category: 'State Management', icon: '🔄',
    color: '#764abc',
    detect() {
      const redux = hasGlobal('__REDUX_DEVTOOLS_EXTENSION__') || hasGlobal('__REDUX_DEVTOOLS_EXTENSION_COMPOSE__');
      const fromScript = scriptMatches(/redux(?:\.min)?\.js|@reduxjs\/toolkit/i);
      if (!redux && !fromScript) return null;
      return { confidence: redux ? 'high' : 'medium', version: null, evidence: redux ? 'Redux DevTools hook detected' : 'Redux script tag' };
    }
  },

  {
    name: 'MobX', category: 'State Management', icon: '🔶',
    color: '#e03c00',
    detect() {
      const mobx = hasGlobal('mobx') || hasGlobal('__mobxInstanceCount');
      if (!mobx && !scriptMatches(/mobx(?:\.min)?\.js/i)) return null;
      return { confidence: mobx ? 'high' : 'medium', version: null, evidence: mobx ? 'MobX global detected' : 'MobX script tag' };
    }
  },

  // ════════════════════════════════════════
  // TESTING & MONITORING
  // ════════════════════════════════════════

  {
    name: 'Sentry', category: 'Monitoring', icon: '🚨',
    color: '#362d59',
    detect() {
      const sentry = hasGlobal('Sentry') || hasGlobal('__SENTRY__') || scriptMatches(/browser\.sentry-cdn\.com|sentry\.io\/api/i);
      if (!sentry) return null;
      return { confidence: 'high', version: getVer('Sentry.SDK_VERSION'), evidence: 'Sentry error monitoring detected' };
    }
  },

  {
    name: 'Datadog RUM', category: 'Monitoring', icon: '🐶',
    color: '#632ca6',
    detect() {
      const dd = hasGlobal('DD_RUM') || hasGlobal('__dd_rum_private') || scriptMatches(/datadoghq\.com\/browser-rum/i);
      if (!dd) return null;
      return { confidence: 'high', version: null, evidence: 'Datadog RUM agent detected' };
    }
  },

  // ════════════════════════════════════════
  // FONTS & ASSETS
  // ════════════════════════════════════════

  {
    name: 'Google Fonts', category: 'Fonts', icon: '🔤',
    color: '#4285f4',
    detect() {
      const gf = linkMatches(/fonts\.googleapis\.com|fonts\.gstatic\.com/);
      if (!gf) return null;
      return { confidence: 'high', version: null, evidence: 'Google Fonts stylesheet loaded' };
    }
  },

  {
    name: 'Font Awesome', category: 'Icons', icon: '🔣',
    color: '#528dd3',
    detect() {
      const fa = linkMatches(/font-awesome|fontawesome/i) || scriptMatches(/fontawesome/i) || hasClass(/\bfa(?:-solid|-regular|-brands|-duotone|-thin|-light)?\b/);
      if (!fa) return null;
      return { confidence: 'high', version: null, evidence: 'Font Awesome icons detected' };
    }
  },

];

// ─── Suggestion Engine ────────────────────────────────────────────────────────

/**
 * Generates improvement suggestions based on detected (and missing) technologies.
 * Each suggestion has: title, description, priority ('high'|'medium'|'low'), category
 */
function generateSuggestions(technologies) {
  const has = (name) => technologies.some(t => t.name === name);
  const hasCategory = (cat) => technologies.some(t => t.category === cat);
  const suggestions = [];

  // ── Performance ──────────────────────────────────────────────────────────

  if (!has('Vite') && !has('Webpack') && !has('Parcel') && hasCategory('Frontend Framework')) {
    suggestions.push({
      title: 'Add a Modern Build Tool',
      description: 'No bundler detected. Consider Vite for lightning-fast builds and HMR, or Webpack 5 for complex apps. Vite can cut build times by 10–100×.',
      priority: 'high', category: 'Performance', icon: '⚡'
    });
  }

  if (!has('TypeScript') && (has('React') || has('Vue.js') || has('Angular'))) {
    suggestions.push({
      title: 'Migrate to TypeScript',
      description: 'Your framework supports TypeScript natively. Adding TS catches bugs at compile time, improves IDE autocomplete, and makes refactoring safer — especially as the codebase grows.',
      priority: 'high', category: 'Code Quality', icon: '𝗧𝗦'
    });
  }

  if (!has('Tailwind CSS') && !has('Bootstrap') && !has('Bulma')) {
    suggestions.push({
      title: 'Adopt a CSS Framework',
      description: 'No CSS framework detected. Tailwind CSS enables rapid styling with utility classes and eliminates dead CSS. Bootstrap is great for component-rich apps out of the box.',
      priority: 'medium', category: 'Developer Experience', icon: '🎨'
    });
  }

  // ── Analytics & Observability ─────────────────────────────────────────────

  if (!hasCategory('Analytics')) {
    suggestions.push({
      title: 'Add Analytics Tracking',
      description: 'No analytics detected. Google Analytics 4 (free) or Plausible (privacy-first) will give you insight into user behavior, traffic sources, and conversions.',
      priority: 'high', category: 'Analytics', icon: '📈'
    });
  }

  if (!has('Sentry') && !has('Datadog RUM')) {
    suggestions.push({
      title: 'Implement Error Monitoring',
      description: 'No error tracking found. Sentry (free tier available) automatically captures JavaScript exceptions, stack traces, and user context — before users report bugs.',
      priority: 'medium', category: 'Monitoring', icon: '🚨'
    });
  }

  // ── Security ─────────────────────────────────────────────────────────────

  if (!has('Cloudflare')) {
    suggestions.push({
      title: 'Use a CDN / WAF',
      description: 'No CDN or Web Application Firewall detected. Cloudflare\'s free tier provides DDoS protection, global edge caching, and automatic HTTPS — significantly improving security and load times.',
      priority: 'medium', category: 'Security & CDN', icon: '🛡️'
    });
  }

  // ── State Management ─────────────────────────────────────────────────────

  if ((has('React') || has('Vue.js')) && !hasCategory('State Management')) {
    const fw = has('React') ? 'React' : 'Vue.js';
    const suggestion = has('React')
      ? 'Zustand (minimal) or Redux Toolkit (complex apps)'
      : 'Pinia (Vue 3 official) or Vuex';
    suggestions.push({
      title: `Add State Management for ${fw}`,
      description: `No state management library found. As your ${fw} app grows, managing shared state becomes complex. Consider ${suggestion} to keep data flow predictable and debuggable.`,
      priority: 'medium', category: 'Architecture', icon: '🔄'
    });
  }

  // ── Testing ───────────────────────────────────────────────────────────────

  suggestions.push({
    title: 'Add Automated Testing',
    description: 'Consider adding Vitest or Jest for unit tests, and Playwright or Cypress for end-to-end testing. Even 20% test coverage dramatically reduces regression bugs during deploys.',
    priority: 'low', category: 'Code Quality', icon: '🧪'
  });

  // ── Accessibility ──────────────────────────────────────────────────────

  suggestions.push({
    title: 'Audit Accessibility (a11y)',
    description: 'Run an axe-core or Lighthouse accessibility audit. Common fixes — ARIA labels, contrast ratios, keyboard navigation — can make your site usable by millions more users and improve SEO.',
    priority: 'medium', category: 'Accessibility', icon: '♿'
  });

  // ── Performance extras ────────────────────────────────────────────────

  if (!has('Google Fonts') && !has('Font Awesome')) {
    // Site uses system fonts or custom fonts not detected — likely fine, but check
  }

  if (has('jQuery') && (has('React') || has('Vue.js') || has('Angular'))) {
    suggestions.push({
      title: 'Remove jQuery — You Don\'t Need It',
      description: 'jQuery and a modern framework (React/Vue/Angular) are both present. jQuery adds ~90KB and duplicates DOM APIs already provided natively. Removing it improves load time and reduces bundle size.',
      priority: 'high', category: 'Performance', icon: '🗑️'
    });
  }

  if (has('WordPress') && !has('Next.js') && !has('Nuxt.js')) {
    suggestions.push({
      title: 'Consider a Headless WordPress Setup',
      description: 'Traditional WordPress can be slow. A headless architecture using WordPress as a CMS with Next.js or Nuxt.js as the frontend gives you full control over performance, SEO, and UX.',
      priority: 'low', category: 'Architecture', icon: '🏗️'
    });
  }

  if (has('React') && !has('Next.js') && !has('Gatsby') && !has('Remix')) {
    suggestions.push({
      title: 'Use a React Meta-Framework',
      description: 'Plain React has no built-in routing, SSR, or file-based code-splitting. Next.js (or Remix for data-heavy apps) adds server-side rendering, API routes, image optimization, and SEO improvements out of the box.',
      priority: 'medium', category: 'Performance & SEO', icon: '▲'
    });
  }

  if (!has('Stripe') && !has('PayPal') && hasCategory('E-Commerce')) {
    suggestions.push({
      title: 'Evaluate Payment Security',
      description: 'E-commerce detected but no payment SDK found on the client side. Ensure payments go through a PCI-DSS certified processor like Stripe or Braintree. Never handle raw card data yourself.',
      priority: 'high', category: 'Security', icon: '💳'
    });
  }

  // ── Modern language upgrade ────────────────────────────────────────────

  if (has('PHP') && !has('React') && !has('Vue.js')) {
    suggestions.push({
      title: 'Enhance PHP Backend with a Modern Frontend',
      description: 'PHP backend detected with no modern frontend framework. Consider adding Vue.js or React for interactive UIs, or use Laravel Livewire / Inertia.js for a hybrid approach without full SPA complexity.',
      priority: 'low', category: 'Architecture', icon: '🐘'
    });
  }

  if (has('Ruby') && !has('React') && !has('Vue.js')) {
    suggestions.push({
      title: 'Consider Rails with Hotwire or React',
      description: 'Ruby on Rails detected. For richer UIs, Hotwire (Turbo + Stimulus) is the Rails-native modern approach. Alternatively, Inertia.js bridges Rails with React/Vue without building a separate API.',
      priority: 'low', category: 'Architecture', icon: '💎'
    });
  }

  // ── Font loading ─────────────────────────────────────────────────────────

  if (has('Google Fonts')) {
    suggestions.push({
      title: 'Self-host Google Fonts',
      description: 'Google Fonts loads from an external server, adding a DNS lookup + round-trip. Use fontsource npm packages or download and self-host fonts to eliminate this latency and improve privacy.',
      priority: 'low', category: 'Performance', icon: '🔤'
    });
  }

  return suggestions;
}

// ─── Run Detection ────────────────────────────────────────────────────────────

function runDetection() {
  const technologies = [];
  for (const detector of DETECTORS) {
    try {
      const result = detector.detect();
      if (result) {
        technologies.push({
          name: detector.name,
          category: detector.category,
          icon: detector.icon,
          color: detector.color || '#64748b',
          confidence: result.confidence,
          version: result.version || null,
          evidence: result.evidence || ''
        });
      }
    } catch (err) {
      console.warn(`[TechDetector] ${detector.name}:`, err);
    }
  }

  // Sort: high > medium > low, then alphabetically within group
  const order = { high: 0, medium: 1, low: 2 };
  technologies.sort((a, b) => order[a.confidence] - order[b.confidence] || a.name.localeCompare(b.name));

  const suggestions = generateSuggestions(technologies);
  return { technologies, suggestions };
}

// ─── Message Listener ─────────────────────────────────────────────────────────

chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
  if (request.action === 'detect') {
    const { technologies, suggestions } = runDetection();
    sendResponse({ success: true, technologies, suggestions, url: location.href, title: document.title });
  }
  return true;
});
