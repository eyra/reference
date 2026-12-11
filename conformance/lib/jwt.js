// JWTs for the tests, with node:crypto only.
import { createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, sign, verify } from "node:crypto";

export const b64 = (data) => Buffer.from(data).toString("base64url");
export const randomId = () => randomBytes(16).toString("base64url");

/** A new key pair for `alg`: { alg, kid, privateJwk, publicJwk }. */
export function generateKey(alg) {
  const { privateKey } =
    alg === "ES256"
      ? generateKeyPairSync("ec", { namedCurve: "P-256" })
      : generateKeyPairSync("rsa", { modulusLength: 2048 });
  return keyFromPrivateJwk(alg, privateKey.export({ format: "jwk" }));
}

export function keyFromPrivateJwk(alg, privateJwk) {
  const { d, p, q, dp, dq, qi, ...publicJwk } = privateJwk;
  const kid = publicJwk.kid ?? randomId();
  return {
    alg,
    kid,
    privateJwk: { ...privateJwk, kid },
    publicJwk: { ...publicJwk, kid, use: "sig", alg },
  };
}

/** Signs `claims` with `key`; `header` overrides or adds header fields. */
export function signJwt(key, claims, header = {}) {
  const input = `${b64(JSON.stringify({ alg: key.alg, kid: key.kid, ...header }))}.${b64(JSON.stringify(claims))}`;
  const privateKey = createPrivateKey({ key: key.privateJwk, format: "jwk" });
  const signature =
    key.alg === "ES256"
      ? sign("sha256", Buffer.from(input), { key: privateKey, dsaEncoding: "ieee-p1363" })
      : sign("sha256", Buffer.from(input), privateKey);
  return `${input}.${b64(signature)}`;
}

/** The header and claims of a token, unverified. */
export function decodeJwt(token) {
  const [header, claims] = token.split(".");
  return {
    header: JSON.parse(Buffer.from(header, "base64url")),
    claims: JSON.parse(Buffer.from(claims, "base64url")),
  };
}

/** True when `token`'s signature verifies with the key in `keySet` named by its kid. */
export function verifyJwt(token, keySet) {
  const [header, claims, signature] = token.split(".");
  const { alg, kid } = JSON.parse(Buffer.from(header, "base64url"));
  const jwk = keySet.keys.find((key) => key.kid === kid);
  if (!jwk || !["ES256", "RS256"].includes(alg)) return false;
  const publicKey = createPublicKey({ key: jwk, format: "jwk" });
  const options = alg === "ES256" ? { key: publicKey, dsaEncoding: "ieee-p1363" } : publicKey;
  return verify("sha256", Buffer.from(`${header}.${claims}`), options, Buffer.from(signature, "base64url"));
}
