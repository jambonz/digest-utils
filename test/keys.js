const test = require('tape');
const crypto = require('crypto');

/* The same vectors are in api-server, feature-server and upload-recordings:
   all four must agree on the key id and on how a stored value is read. */
const OLD = 'old-secret-for-tests';
const NEW = 'new-secret-for-tests';
const KID_OLD = '4deb4b15';
const KID_NEW = 'e04c69db';
const IV = '000102030405060708090a0b0c0d0e0f';
const PLAIN = '{"api_key":"k-123"}';
const CONTENT_OLD = '3fab030f8869f24cdafaa54013fc089e5e91bce1b3021bbe701618b4c3193742';
const CONTENT_NEW = '167019292b6f997e0f2098de270c9e4e09d91d16fc3cc5c1667a03b535c56eb2';

const NAMES = ['ENCRYPTION_SECRET', 'ENCRYPTION_SECRET_READ_ONLY', 'JWT_SECRET', 'LEGACY_CRYPTO'];
const MODULE = require.resolve('../utils');
/* the module reads its secrets once, when loaded, as a running server does */
const load = (env) => {
  for (const name of NAMES) delete process.env[name];
  Object.assign(process.env, env);
  delete require.cache[MODULE];
  return require(MODULE);
};
const stored = (content, kid) => JSON.stringify({iv: IV, content, ...(kid && {kid})});

test('encryption keys', (t) => {
  const savedEnv = NAMES.map((name) => [name, process.env[name]]);
  const savedModule = require.cache[MODULE];
  t.teardown(() => {
    for (const [name, value] of savedEnv) {
      if (value === undefined) delete process.env[name]; else process.env[name] = value;
    }
    if (savedModule) require.cache[MODULE] = savedModule; else delete require.cache[MODULE];
  });

  let u = load({ENCRYPTION_SECRET: OLD});
  t.deepEqual(u.keyIds(), {primary: KID_OLD, readOnly: null}, 'one key, with the agreed id');
  t.equal(u.decrypt(stored(CONTENT_OLD)), PLAIN, 'a value with no key id is read with ENCRYPTION_SECRET');
  t.equal(u.decrypt(stored(CONTENT_OLD, KID_OLD)), PLAIN, 'a value naming that key is read');
  t.throws(() => u.decrypt(stored(CONTENT_NEW, KID_NEW)),
    new RegExp(`encrypted with key ${KID_NEW}, which this process does not hold`),
    'a value of a key this process does not hold fails, naming the key');
  t.throws(() => u.decrypt(stored(CONTENT_NEW, 'x'.repeat(500))), /key \(malformed\)/,
    'a kid that does not look like one is not echoed');

  u = load({JWT_SECRET: OLD});
  t.equal(u.decrypt(stored(CONTENT_OLD)), PLAIN, 'falls back to JWT_SECRET when ENCRYPTION_SECRET is not set, as before');

  u = load({ENCRYPTION_SECRET: OLD, ENCRYPTION_SECRET_READ_ONLY: NEW});
  t.deepEqual(u.keyIds(), {primary: KID_OLD, readOnly: KID_NEW}, 'before the swap: holds both keys');
  t.equal(u.decrypt(stored(CONTENT_NEW, KID_NEW)), PLAIN, 'before the swap: reads a value of the new key');
  t.equal(u.decrypt(stored(CONTENT_OLD)), PLAIN, 'before the swap: still reads a value with no key id');

  u = load({ENCRYPTION_SECRET: NEW, ENCRYPTION_SECRET_READ_ONLY: OLD});
  t.deepEqual(u.keyIds(), {primary: KID_NEW, readOnly: KID_OLD}, 'after the swap: holds both keys');
  t.equal(u.decrypt(stored(CONTENT_OLD, KID_OLD)), PLAIN, 'after the swap: reads a value of the old key');
  t.equal(u.decrypt(stored(CONTENT_NEW, KID_NEW)), PLAIN, 'after the swap: reads a value of the new key');
  /* guessing keys is unsafe: this cipher has no integrity check, and a wrong key passes
     the padding check about once in 250 and yields noise */
  t.throws(() => u.decrypt(stored(CONTENT_OLD)), /bad decrypt/i,
    'after the swap: a value with no key id is not tried with the read-only key');

  u = load({ENCRYPTION_SECRET: OLD, ENCRYPTION_SECRET_READ_ONLY: OLD});
  t.deepEqual(u.keyIds(), {primary: KID_OLD, readOnly: null}, 'one key when both variables carry the same secret');
  t.end();
});
