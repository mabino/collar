// Fails when the browser code references a name that is not defined in scope (TS2304/TS2552),
// e.g. a variable renamed in one place but not another. Such errors only surface at runtime,
// and the WebSocket handler swallows them, so they would otherwise fail silently.
import { execFileSync } from 'node:child_process';

let output = '';
try {
  execFileSync('npx', ['tsc', '--allowJs', '--checkJs', '--noEmit', '--target', 'es2022', '--module', 'esnext',
    '--moduleResolution', 'bundler', '--lib', 'es2022,dom,dom.iterable', 'web/app.js', 'web/crypto.js', 'web/room-name.js'], { encoding: 'utf8' });
} catch (err) {
  output = String(err.stdout || '');
}
const undefinedNames = output.split('\n').filter((line) => /error TS(2304|2552):/.test(line));
if (undefinedNames.length) {
  console.error('Undefined names in web code:\n' + undefinedNames.join('\n'));
  process.exit(1);
}
console.log('web code: no undefined names');
