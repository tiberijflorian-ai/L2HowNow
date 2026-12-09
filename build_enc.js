// (data se před šifrováním komprimují gzipem)
// Použití: APP_PASSWORD='heslo' node build_enc.js app_plain.html  -> vytvoří app.enc (salt16 + iv12 + AES-GCM ciphertext+tag)
const c=require('crypto'),fs=require('fs'),z=require('zlib');
const pw=process.env.APP_PASSWORD,src=process.argv[2];if(!pw||!src){console.error('chybí heslo/soubor');process.exit(1)}
const salt=c.randomBytes(16),iv=c.randomBytes(12);
const key=c.pbkdf2Sync(pw,salt,600000,32,'sha256');
const ci=c.createCipheriv('aes-256-gcm',key,iv);
const enc=Buffer.concat([ci.update(z.gzipSync(fs.readFileSync(src),{level:9})),ci.final(),ci.getAuthTag()]);
fs.writeFileSync('app.enc',Buffer.concat([salt,iv,enc]));console.log('app.enc',enc.length);
