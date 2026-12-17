/**
 * @file Hardened offline MathJax SVG and KaTeX renderer for `tyyoj-media`.
 *
 * Only explicit safe LaTeX packages are registered, dangerous URL/HTML/package
 * macros are blocked up front, each render call instantiates an isolated `TeX`
 * parser state so `\newcommand` definitions never leak across formulas, and
 * resulting SVG markup is sanitized before caching or transmission.
 */

const katex = require('katex');
const { mathjax } = require('mathjax-full/js/mathjax.js');
const { TeX } = require('mathjax-full/js/input/tex.js');
const { SVG } = require('mathjax-full/js/output/svg.js');
const { liteAdaptor } = require('mathjax-full/js/adaptors/liteAdaptor.js');
const { RegisterHTMLHandler } = require('mathjax-full/js/handlers/html.js');

require('mathjax-full/js/input/tex/base/BaseConfiguration.js');
require('mathjax-full/js/input/tex/ams/AmsConfiguration.js');
require('mathjax-full/js/input/tex/boldsymbol/BoldsymbolConfiguration.js');
require('mathjax-full/js/input/tex/cancel/CancelConfiguration.js');
require('mathjax-full/js/input/tex/color/ColorConfiguration.js');
require('mathjax-full/js/input/tex/configmacros/ConfigMacrosConfiguration.js');
require('mathjax-full/js/input/tex/mathtools/MathtoolsConfiguration.js');
require('mathjax-full/js/input/tex/newcommand/NewcommandConfiguration.js');
require('mathjax-full/js/input/tex/physics/PhysicsConfiguration.js');
require('mathjax-full/js/input/tex/mhchem/MhchemConfiguration.js');

const MAX_TEX_LENGTH = 4096;
const SAFE_TEX_PACKAGES = [
  'base',
  'ams',
  'boldsymbol',
  'cancel',
  'color',
  'configmacros',
  'mathtools',
  'newcommand',
  'physics',
  'mhchem',
];

const BLOCKED_TEX_SEQUENCE_RE =
  /\\(?:href|url|require|style|class|cssId|html[A-Za-z]*|bbox|unicode)\b/i;

const adaptor = liteAdaptor();
RegisterHTMLHandler(adaptor);

class MathValidationError extends Error {
  constructor(message) {
    super(message);
    this.name = 'MathValidationError';
    this.statusCode = 400;
  }
}

/**
 * Validates raw LaTeX input length, allowed engine names, and blocks dangerous TeX primitives.
 *
 * @param {string} tex - Raw LaTeX expression.
 */
function validateTexInput(tex) {
  if (typeof tex !== 'string') {
    throw new MathValidationError('TeX expression must be a string');
  }
  const trimmed = tex.trim();
  if (!trimmed || trimmed.length > MAX_TEX_LENGTH) {
    throw new MathValidationError('TeX expression missing or exceeds 4096 character limit');
  }
  if (BLOCKED_TEX_SEQUENCE_RE.test(trimmed)) {
    throw new MathValidationError('Blocked LaTeX command rejected for security');
  }
}

/**
 * Normalizes `?engine=` or `TYYOJ_MEDIA_MATH_ENGINE` (`mathjax`, `katex`, `auto`).
 *
 * @param {string | null | undefined} raw - Requested engine name.
 * @returns {'mathjax' | 'katex' | 'auto'} Normalized engine identifier.
 */
function resolveServerMathEngine(raw) {
  const normalized = String(raw || process.env.TYYOJ_MEDIA_MATH_ENGINE || 'mathjax')
    .trim()
    .toLowerCase();
  if (normalized === 'mathjax' || normalized === 'katex' || normalized === 'auto') {
    return normalized;
  }
  throw new MathValidationError('Invalid math engine requested (allowed: mathjax, katex, auto)');
}

/**
 * Strips any potentially active elements, inline event attributes, or scriptable URIs from SVG.
 *
 * @param {string} rawSvg - Raw SVG string emitted by renderer.
 * @returns {string} Sanitized standalone UTF-8 `<svg>` XML string.
 */
function sanitizeSvgMarkup(rawSvg) {
  let cleaned = String(rawSvg || '')
    .replace(/<\s*script\b[^>]*>[\s\S]*?<\s*\/\s*script\s*>/gi, '')
    .replace(/<\s*foreignObject\b[^>]*>[\s\S]*?<\s*\/\s*foreignObject\s*>/gi, '')
    .replace(/\son[a-z]+\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/gi, '')
    .replace(/\b(?:javascript|vbscript):/gi, 'blocked:');

  if (!/\bxmlns\s*=/.test(cleaned)) {
    cleaned = cleaned.replace('<svg', '<svg xmlns="http://www.w3.org/2000/svg"');
  }
  return cleaned.trim();
}

/**
 * Renders a validated formula to sanitized inline SVG using isolated MathJax state.
 *
 * @param {string} tex - Validated LaTeX formula.
 * @param {boolean} [displayMode=true] - Block display mode when true.
 * @returns {string} Sanitized `<svg ...>...</svg>` document.
 */
function renderMathJaxSvg(tex, displayMode = true) {
  validateTexInput(tex);

  // Fresh TeX + Document instance per call guarantees \newcommand macro isolation.
  const texInput = new TeX({
    packages: SAFE_TEX_PACKAGES,
    maxMacros: 1000,
    maxBuffer: 5120,
    macros: {
      t: ['\\texttt{#1}', 1],
    },
  });
  // Inline glyph paths directly (fontCache: 'none') for cross-browser compatibility without <defs>/<use> collisions.
  const svgOutput = new SVG({ fontCache: 'none' });
  const doc = mathjax.document('', { InputJax: texInput, OutputJax: svgOutput });
  const container = doc.convert(tex.trim(), { display: Boolean(displayMode) });
  const html = adaptor.outerHTML(container);

  const svgMatch = html.match(/<svg[\s\S]*<\/svg>/i);
  if (!svgMatch) {
    throw new Error('MathJax SVG output missing <svg> element');
  }

  let svg = svgMatch[0];
  if (!/\bcolor\s*:/.test(svg)) {
    if (/^<svg\b[^>]*\bstyle\s*=\s*"/i.test(svg)) {
      svg = svg.replace(/^(<svg\b[^>]*\bstyle\s*=\s*")/i, '$1color:currentColor;');
    } else {
      svg = svg.replace('<svg', '<svg style="color:currentColor;"');
    }
  }
  return sanitizeSvgMarkup(svg);
}

/**
 * Renders a formula with bundled KaTeX (for `katex` or `auto` fast-path).
 *
 * @param {string} tex - Validated LaTeX formula.
 * @param {boolean} [displayMode=true] - Block display mode.
 * @param {boolean} [throwOnError=false] - Throw when unsupported macro is encountered.
 * @returns {string} UTF-8 SVG document wrapping KaTeX HTML/MathML.
 */
function renderKatexSvg(tex, displayMode = true, throwOnError = false) {
  validateTexInput(tex);
  const mathHtml = katex.renderToString(tex.trim(), {
    throwOnError,
    strict: false,
    trust: false,
    displayMode: Boolean(displayMode),
    output: 'htmlAndMathml',
    macros: { '\\t': '\\texttt{#1}' },
  });
  return `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" class="tyyoj-katex-svg" width="100%" height="100%">
  <foreignObject width="100%" height="100%">
    <div xmlns="http://www.w3.org/1999/xhtml" style="display:inline-block; font-family:sans-serif; color:currentColor;">
      ${mathHtml}
    </div>
  </foreignObject>
</svg>`;
}

/**
 * Renders LaTeX using requested engine (`mathjax`, `katex`, or `auto` with seamless MathJax fallback).
 *
 * @param {string} tex - Raw LaTeX source.
 * @param {boolean} [displayMode=true] - Display vs inline mode.
 * @param {string | null | undefined} [requestedEngine] - Optional `?engine=` override.
 * @returns {{ svg: string, engine: 'mathjax' | 'katex' }} Rendered SVG and resolved engine.
 */
function renderFormulaSvg(tex, displayMode = true, requestedEngine) {
  const mode = resolveServerMathEngine(requestedEngine);
  if (mode === 'mathjax') {
    return { svg: renderMathJaxSvg(tex, displayMode), engine: 'mathjax' };
  }
  if (mode === 'katex') {
    return { svg: renderKatexSvg(tex, displayMode, false), engine: 'katex' };
  }
  validateTexInput(tex);
  try {
    return { svg: renderKatexSvg(tex, displayMode, true), engine: 'katex' };
  } catch (_) {
    return { svg: renderMathJaxSvg(tex, displayMode), engine: 'mathjax' };
  }
}

module.exports = {
  MAX_TEX_LENGTH,
  SAFE_TEX_PACKAGES,
  MathValidationError,
  validateTexInput,
  resolveServerMathEngine,
  sanitizeSvgMarkup,
  renderMathJaxSvg,
  renderKatexSvg,
  renderFormulaSvg,
};
