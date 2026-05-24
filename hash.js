// Usage: node hash.js yourNewPassword
// Paste the output hash into server.js
const bcrypt = require('bcryptjs');
const pass = process.argv[2];
if (!pass) { console.log('Usage: node hash.js yourPassword'); process.exit(1); }
bcrypt.hash(pass, 10).then(h => {
  console.log('\nYour bcrypt hash:\n');
  console.log(h);
  console.log('\nPaste this into the hash: field in server.js\n');
});
