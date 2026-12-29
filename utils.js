const crypto = require('crypto');
const algorithm = process.env.LEGACY_CRYPTO ? 'aes-256-ctr' : 'aes-256-cbc';

/* A stored value is {"iv","content","kid"}. kid names the key that encrypted it, so that
   ENCRYPTION_SECRET can be replaced while the system runs: every process is first given the
   new secret as ENCRYPTION_SECRET_READ_ONLY, which it can read with but never writes with,
   and only then do the two secrets change places.
   A value with no kid was written before key ids existed and is read with ENCRYPTION_SECRET.
   The same scheme is in api-server, feature-server and upload-recordings: a change here has
   to be made in all four. */
const deriveKey = (secret) => crypto.createHash('sha256').update(secret).digest('base64').substring(0, 32);
/* not secret: says which secret a value was encrypted with, without revealing it */
const deriveKid = (secret) => crypto.createHash('sha256').update(`jambonz-kid:${secret}`).digest('hex').substring(0, 8);

const primarySecret = process.env.ENCRYPTION_SECRET || process.env.JWT_SECRET;
const readOnlySecret = process.env.ENCRYPTION_SECRET_READ_ONLY;
const primary = {kid: deriveKid(primarySecret), key: deriveKey(primarySecret)};
const keys = new Map([[primary.kid, primary.key]]);
let readOnlyKid = null;
if (readOnlySecret && readOnlySecret !== primarySecret) {
  readOnlyKid = deriveKid(readOnlySecret);
  if (keys.has(readOnlyKid)) {
    throw new Error(`ENCRYPTION_SECRET and ENCRYPTION_SECRET_READ_ONLY have the same key id ${readOnlyKid}`);
  }
  keys.set(readOnlyKid, deriveKey(readOnlySecret));
}

/* for the application's startup log: which keys this process can read with */
const keyIds = () => ({primary: primary.kid, readOnly: readOnlyKid});

const decrypt = (data) => {
  const hash = JSON.parse(data);
  const key = hash.kid === undefined ? primary.key : keys.get(hash.kid);
  if (!key) {
    /* the kid is stored data: say which key is missing, but only if it looks like a kid */
    const named = /^[0-9a-f]{8}$/.test(hash.kid) ? hash.kid : '(malformed)';
    throw new Error(`value was encrypted with key ${named}, which this process does not hold`);
  }
  const decipher = crypto.createDecipheriv(algorithm, key, Buffer.from(hash.iv, 'hex'));
  const decrpyted = Buffer.concat([decipher.update(Buffer.from(hash.content, 'hex')), decipher.final()]);
  return decrpyted.toString();
};

module.exports = {
  decrypt,
  keyIds
};
