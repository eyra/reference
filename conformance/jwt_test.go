package conformance

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"maps"
	"math/big"
	"strings"
	"time"
)

// JWTs for the tests, with Go's standard library only.

var b64 = base64.RawURLEncoding

func randomID() string {
	bytes := make([]byte, 16)
	_, _ = rand.Read(bytes)
	return b64.EncodeToString(bytes)
}

// A signing key: ES256 (P-256) or RS256 (RSA 2048).
type Key struct {
	Alg     string
	Kid     string
	private crypto.Signer
}

func generateKey(alg string) *Key {
	var signer crypto.Signer
	var err error
	switch alg {
	case "ES256":
		signer, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "RS256":
		signer, err = rsa.GenerateKey(rand.Reader, 2048)
	default:
		panic("no key for " + alg)
	}
	if err != nil {
		panic(err)
	}
	return &Key{Alg: alg, Kid: randomID(), private: signer}
}

// The key as PKCS #8, to keep it between runs.
func (key *Key) marshal() []byte {
	der, err := x509.MarshalPKCS8PrivateKey(key.private)
	if err != nil {
		panic(err)
	}
	return der
}

func parseKey(alg, kid string, pkcs8 []byte) (*Key, error) {
	private, err := x509.ParsePKCS8PrivateKey(pkcs8)
	if err != nil {
		return nil, err
	}
	return &Key{Alg: alg, Kid: kid, private: private.(crypto.Signer)}, nil
}

// The public JWK, as Next publishes it.
func (key *Key) PublicJWK() map[string]any {
	jwk := map[string]any{"kid": key.Kid, "use": "sig", "alg": key.Alg}
	switch public := key.private.Public().(type) {
	case *ecdsa.PublicKey:
		point, _ := public.Bytes() // 0x04 || x || y
		jwk["kty"], jwk["crv"] = "EC", "P-256"
		jwk["x"], jwk["y"] = b64.EncodeToString(point[1:33]), b64.EncodeToString(point[33:])
	case *rsa.PublicKey:
		jwk["kty"] = "RSA"
		jwk["n"] = b64.EncodeToString(public.N.Bytes())
		jwk["e"] = b64.EncodeToString(big.NewInt(int64(public.E)).Bytes())
	}
	return jwk
}

// The public key as PEM: what a host confused about algorithms might use as an HMAC secret.
func (key *Key) PublicPEM() []byte {
	der, err := x509.MarshalPKIXPublicKey(key.private.Public())
	if err != nil {
		panic(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

// A self-signed certificate for key, as DER: what x5c carries and x5u points at.
func (key *Key) certificate() []byte {
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.private.Public(), key.private)
	if err != nil {
		panic(err)
	}
	return der
}

// An HS256 token with secret: the forgery spec §1.4 rules out.
func signHS256(secret []byte, header, claims map[string]any) string {
	header["alg"] = "HS256"
	input := encodePart(header) + "." + encodePart(claims)
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(input))
	return input + "." + b64.EncodeToString(mac.Sum(nil))
}

// Signs claims with key; header adds to or overrides the header's alg and kid.
func signJWT(key *Key, claims map[string]any, header map[string]any) string {
	fullHeader := map[string]any{"alg": key.Alg, "kid": key.Kid}
	maps.Copy(fullHeader, header)
	return signWithHeader(key, fullHeader, claims)
}

// Signs claims with key under exactly this header.
func signWithHeader(key *Key, header, claims map[string]any) string {
	input := encodePart(header) + "." + encodePart(claims)
	digest := sha256.Sum256([]byte(input))

	var signature []byte
	switch private := key.private.(type) {
	case *ecdsa.PrivateKey:
		r, s, err := ecdsa.Sign(rand.Reader, private, digest[:])
		if err != nil {
			panic(err)
		}
		// A JWS carries r and s as 32 bytes each (RFC 7518 §3.4)
		signature = append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	case *rsa.PrivateKey:
		var err error
		if signature, err = rsa.SignPKCS1v15(rand.Reader, private, crypto.SHA256, digest[:]); err != nil {
			panic(err)
		}
	}
	return input + "." + b64.EncodeToString(signature)
}

func encodePart(value map[string]any) string {
	data, err := json.Marshal(value)
	if err != nil {
		panic(err)
	}
	return b64.EncodeToString(data)
}

// The header and claims of a token, unverified.
func decodeJWT(token string) (header, claims map[string]any, err error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, nil, fmt.Errorf("not a JWS in compact serialisation: %q", token)
	}
	if err = decodePart(parts[0], &header); err == nil {
		err = decodePart(parts[1], &claims)
	}
	return header, claims, err
}

func decodePart(part string, into *map[string]any) error {
	data, err := b64.DecodeString(part)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, into)
}

// Whether token's signature verifies with the key in keySet that its kid names.
func verifyJWT(token string, keySet KeySet) bool {
	parts := strings.Split(token, ".")
	header, _, err := decodeJWT(token)
	if err != nil {
		return false
	}
	signature, err := b64.DecodeString(parts[2])
	if err != nil {
		return false
	}
	jwk, found := keySet.find(header["kid"])
	if !found {
		return false
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))

	switch header["alg"] {
	case "RS256":
		nText, _ := jwk["n"].(string)
		eText, _ := jwk["e"].(string)
		n, errN := b64.DecodeString(nText)
		e, errE := b64.DecodeString(eText)
		if errN != nil || errE != nil || jwk["kty"] != "RSA" {
			return false
		}
		public := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
		return rsa.VerifyPKCS1v15(public, crypto.SHA256, digest[:], signature) == nil
	case "ES256":
		xText, _ := jwk["x"].(string)
		yText, _ := jwk["y"].(string)
		x, errX := b64.DecodeString(xText)
		y, errY := b64.DecodeString(yText)
		if errX != nil || errY != nil || jwk["kty"] != "EC" || len(signature) != 64 {
			return false
		}
		public, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
		if err != nil {
			return false
		}
		r, s := new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:])
		return ecdsa.Verify(public, digest[:], r, s)
	}
	return false
}

// A published key set (spec §1.5).
type KeySet struct {
	Keys []map[string]any `json:"keys"`
}

func (set KeySet) find(kid any) (map[string]any, bool) {
	for _, key := range set.Keys {
		if key["kid"] == kid {
			return key, true
		}
	}
	return nil, false
}
