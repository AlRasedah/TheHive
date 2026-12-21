// TH4-012: renders Markdown XSS payloads through the marked decorator of app/scripts/app.js
// in Chromium, with the bundled Angular, ngSanitize and marked. Needs Playwright and
// bower_components. Run from frontend/: node test/security/markdown-sanitize.js "$PWD"
// Add "baseline" to see the output without the $sanitize layer.
const fs = require('fs'); const path = require('path');
const { chromium } = require('playwright');
const fe = process.argv[2];
const app = fs.readFileSync(path.join(fe, 'app/scripts/app.js'), 'utf8');
const start = app.indexOf("$provide.decorator('marked', [");
const end = app.indexOf(']);', start);
let decorator = app.slice(start + "$provide.decorator('marked', ".length, end + 1);
if (process.argv[3] === 'baseline') decorator = decorator.replace('return $sanitize($delegate.apply(this, arguments));', 'return $delegate.apply(this, arguments);');
const lib = f => fs.readFileSync(path.join(fe, 'bower_components', f), 'utf8');
const libs = ['jquery/dist/jquery.js', 'underscore/underscore.js', 'angular/angular.js', 'angular-sanitize/angular-sanitize.js', 'marked/lib/marked.js', 'angular-marked/dist/angular-marked.js'];
const setup = `
angular.module('t', ['ngSanitize', 'hc.marked']).config(function ($provide, markedProvider) {
  markedProvider.setOptions({gfm: true, tables: true, sanitize: true});
  $provide.decorator('marked', ${decorator});
});
window.render = function (md) { return angular.injector(['ng', 't']).get('marked')(md); };`;
(async () => {
  const b = await chromium.launch(); const p = await b.newPage();
  let alerted = false; p.on('dialog', d => { alerted = true; d.dismiss(); });
  await p.setContent('<html><body><div id="out"></div></body></html>');
  for (const l of libs) await p.addScriptTag({ path: path.join(fe, 'bower_components', l) });
  await p.addScriptTag({ content: setup });
  const payloads = [
    '<img src=x onerror=alert(1)>',
    '[x](javascript:alert(1))',
    '[x](javascript&#58;alert(1))',
    '<a href="javascript:alert(1)">x</a>',
    '![x](x" onerror="alert(1))',
    '<svg onload=alert(1)>',
    '<iframe src="javascript:alert(1)">',
    '[x](javascript&#58this;alert(1&#41;)',
    '[x](javas&#99;ript:alert(1))',
    '<a href="javas&#x09;cript:alert(1)">y</a>',
    '[x](data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==)',
    '[a](https://example.com)',
    '**bold** and `code`\n\n| a | b |\n|---|---|\n| 1 | 2 |',
  ];
  for (const md of payloads) {
    const out = await p.evaluate(m => window.render(m), md);
    await p.evaluate(h => { document.getElementById('out').innerHTML = h; }, out);
    const bad = /<[a-z][^>]*\s(on\w+)=|<[a-z][^>]*(href|src)\s*=\s*["']?\s*(javascript|data|vbscript):|<(script|iframe|svg|object|embed)\b/i.test(out);
    console.log(bad ? 'UNSAFE' : 'ok    ', JSON.stringify(md).slice(0, 40).padEnd(42), '=>', out.replace(/\n/g, ' ').slice(0, 110));
  }
  await p.waitForTimeout(300);
  console.log('dialog fired:', alerted);
  await b.close();
})();
