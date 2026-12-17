const test = require('node:test');
const assert = require('node:assert/strict');
const {
  MathValidationError,
  renderMathJaxSvg,
  renderFormulaSvg,
} = require('../src/mathRenderer');

test('renders standard, physics, mhchem, mathtools, cancel, and newcommand formulas to clean SVG', () => {
  const samples = [
    String.raw`\int_0^\infty e^{-x^2}\,dx = \frac{\sqrt{\pi}}{2}`,
    String.raw`\dv{f}{x} + \pdv[2]{u}{t}`,
    String.raw`\ce{CO2 + H2O <=> H2CO3}`,
    String.raw`\coloneqq \prescript{14}{6}{\mathrm{C}}`,
    String.raw`\cancel{x} + \bcancel{y}`,
    String.raw`\newcommand{\myvec}[1]{\boldsymbol{#1}} \myvec{v}`,
  ];

  for (const tex of samples) {
    const svg = renderMathJaxSvg(tex, true);
    assert.ok(svg.startsWith('<svg'), `Expected <svg> for: ${tex}`);
    assert.ok(svg.includes('xmlns="http://www.w3.org/2000/svg"'));
    const openTag = svg.match(/^<svg[^>]*>/i)?.[0] || '';
    assert.equal((openTag.match(/\bstyle\s*=/gi) || []).length, 1, 'Root <svg> must have exactly one style attribute for valid XML');
    assert.ok(svg.includes('currentColor'));
    assert.match(svg, /<path\b[^>]*\bd="[^"]+"/i, `Expected inline <path d="..."> geometry for: ${tex}`);
    assert.ok(!/<use\b/i.test(svg), `Must not emit <use> elements for: ${tex}`);
    assert.ok(!/<defs\b/i.test(svg), `Must not rely on <defs> ID cache for: ${tex}`);
    assert.ok(!/<script\b/i.test(svg));
    assert.ok(!/<foreignObject\b/i.test(svg));
    assert.ok(!/\son[a-z]+\s*=/i.test(svg));
  }
});

test('isolates newcommand macros strictly per render call', () => {
  const first = renderMathJaxSvg(String.raw`\newcommand{\leak}{98765} \leak`, false);
  assert.ok(first.includes('<svg'));

  const second = renderMathJaxSvg(String.raw`\leak`, false);
  // Undefined \leak produces an merror / red unknown command text rather than expanding "98765"
  assert.ok(second.includes('<svg'));
  assert.ok(second.includes('\\leak') || second.includes('data-mjx-error'));
});

test('auto engine falls back seamlessly from KaTeX to MathJax for mhchem and physics', () => {
  const chem = renderFormulaSvg(String.raw`\ce{H2O}`, true, 'auto');
  assert.equal(chem.engine, 'mathjax');
  assert.ok(chem.svg.startsWith('<svg'));

  const phys = renderFormulaSvg(String.raw`\dv{f}{x}`, true, 'auto');
  assert.equal(phys.engine, 'mathjax');
  assert.ok(phys.svg.startsWith('<svg'));
});

test('rejects dangerous control sequences and oversized inputs', () => {
  for (const bad of [
    String.raw`\href{javascript:alert(1)}{click}`,
    String.raw`\url{https://evil.example}`,
    String.raw`\require{action}`,
    String.raw`\style{color:red}{x}`,
    String.raw`\class{foo}{x}`,
    String.raw`\cssId{bar}{x}`,
    'x'.repeat(4097),
  ]) {
    assert.throws(
      () => renderMathJaxSvg(bad, true),
      (err) => err instanceof MathValidationError && err.statusCode === 400
    );
  }
});
