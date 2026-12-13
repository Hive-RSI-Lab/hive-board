const nacl = require(process.env.TWEETNACL || "tweetnacl");
const crypto = require("crypto");
const hex = b => Buffer.from(b).toString("hex");
const seed = n => Uint8Array.from({ length: n }, (_, i) => (i * 37 + 11) & 255);
// box: the app's key pair (fixed secret) and a sender's
const app = nacl.box.keyPair.fromSecretKey(seed(32));
const snd = nacl.box.keyPair.fromSecretKey(Uint8Array.from({ length: 32 }, (_, i) => (i * 91 + 3) & 255));
const nonce = Uint8Array.from({ length: 24 }, (_, i) => i * 7 & 255);
const msg = Buffer.from(JSON.stringify({ app_token: "aaa.bbb.ccc", org_token: "x" }));
const sealed = nacl.box(msg, nonce, app.publicKey, snd.secretKey);
const before = nacl.box.before(snd.publicKey, app.secretKey);
// long message: several poly1305 blocks and a partial one
const long = Buffer.from("The quick brown fox jumps over the lazy dog. ".repeat(7) + "end");
const sb = nacl.secretbox(long, nonce, before);
// RS256 JWT
const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
const jwk = publicKey.export({ format: "jwk" });
const b64u = b => Buffer.from(b).toString("base64url");
const jwt = (claims, kid = "k1") => {
  const h = b64u(JSON.stringify({ alg: "RS256", kid, typ: "JWT" })), c = b64u(JSON.stringify(claims));
  return h + "." + c + "." + b64u(crypto.sign("sha256", Buffer.from(h + "." + c), privateKey));
};
const aud = "0123abcd" + "0".repeat(56);
const out = {
  appSecret: hex(app.secretKey), appPublic: hex(app.publicKey), senderPublic: hex(snd.publicKey), nonce: hex(nonce),
  boxSealed: hex(sealed), boxMsg: hex(msg), before: hex(before), secretboxSealed: hex(sb), secretboxMsg: hex(long),
  jwk: { ...jwk, kid: "k1", alg: "RS256", use: "sig" }, aud,
  jwtGood: jwt({ aud: [aud], exp: 4102444800, iss: "https://myteam.cloudflareaccess.com", email: "t@example.com" }),
  jwtOtherAud: jwt({ aud: ["ffff" + "0".repeat(60)], exp: 4102444800, iss: "https://myteam.cloudflareaccess.com" }),
  jwtExpired: jwt({ aud: [aud], exp: 1000, iss: "https://myteam.cloudflareaccess.com" }),
  jwtOtherKid: jwt({ aud: [aud], exp: 4102444800 }, "k2"),
  meta: jwt({ aud, hostname: "dash.example.com", type: "match", auth_domain: "myteam.cloudflareaccess.com" }),
};
process.stdout.write(JSON.stringify(out, null, 1));
