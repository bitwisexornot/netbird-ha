// proof.go|management/server/workload/proof.go|rev 2.0.0
package workload

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"

	"github.com/bitwisexornot/netbranch/management/server/issuerstate/transport"
)

// Operation binds every challenge to a fresh caller-chosen operation and one
// specific grant. No credential or long-term secret is present in this value.
type Operation struct {
	ID          string `json:"operation"`
	Credential  string `json:"credential"`
	Revision    int64  `json:"revision"`
	Action      string `json:"action"`
	Nonce       string `json:"nonce"`
	Expires     int64  `json:"expiresMS"`
	GatewayPeer string `json:"gatewayPeer"`
}
type Proof struct {
	Operation Operation `json:"operation"`
	Device    string    `json:"device"`
	Peer      string    `json:"peer"`
}

func (op Operation) valid(g Grant, now int64) bool {
	return id(op.ID) && unique(op.ID, g.ID, g.Target, g.Subject) && op.Credential == g.ID && op.Revision == g.Revision &&
		slices.Contains(families[g.Family].Actions, op.Action) && pin(op.Nonce) && op.Expires > now && op.Expires <= now+30000 &&
		op.Expires <= g.Expires && ((g.Family == "pat" && op.GatewayPeer == "") || (g.Family != "pat" && len(bytes64(op.GatewayPeer, 32)) == 32))
}
func (op Operation) hash() string { b, _ := json.Marshal(op); return digest(b) }
func authTag(key []byte, label string, fields ...string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(transport.Hash(append([]string{domain, label}, fields...)...)))
	return h.Sum(nil)
}
func (op Operation) transcript(b Binding, g Grant) string {
	return transport.Hash(domain, "device", op.hash(), g.intent(b, op), g.DeviceLeaf)
}
func (op Operation) ephemeral(k []byte) (*ecdh.PrivateKey, error) {
	return ecdh.X25519().NewPrivateKey(authTag(k, "challenge", op.ID, op.Nonce, op.Credential, op.Action))
}
func (op Operation) sign(b Binding, g Grant, key ed25519.PrivateKey, peer *ecdh.PrivateKey) (Proof, error) {
	msg := op.transcript(b, g)
	p := Proof{Operation: op, Device: raw.EncodeToString(ed25519.Sign(key, []byte(msg)))}
	if g.Family != "pat" {
		pub, e := ecdh.X25519().NewPublicKey(bytes64(op.GatewayPeer, 32))
		if e != nil || peer == nil || raw.EncodeToString(peer.PublicKey().Bytes()) != g.PeerKey {
			return Proof{}, errDenied
		}
		shared, e := peer.ECDH(pub)
		if e != nil {
			return Proof{}, errDenied
		}
		defer clear(shared)
		p.Peer = raw.EncodeToString(authTag(shared, "peer", msg))
	}
	return p, nil
}
func (p Proof) verify(b Binding, g Grant, key []byte, now int64) bool {
	op := p.Operation
	msg := op.transcript(b, g)
	if !op.valid(g, now) || !ed25519.Verify(g.device(), []byte(msg), bytes64(p.Device, 64)) {
		return false
	}
	if g.Family == "pat" {
		return p.Peer == ""
	}
	k, e := op.ephemeral(key)
	if e != nil || raw.EncodeToString(k.PublicKey().Bytes()) != op.GatewayPeer {
		return false
	}
	pub, e := g.peerPublic()
	if e != nil {
		return false
	}
	shared, e := k.ECDH(pub)
	if e != nil {
		return false
	}
	defer clear(shared)
	return hmac.Equal(authTag(shared, "peer", msg), bytes64(p.Peer, 32))
}
func verifyTag(pepper []byte, g Grant, secret []byte) []byte {
	h := hmac.New(sha256.New, pepper)
	h.Write([]byte(transport.Hash(domain, "verifier", g.Family, g.ID, dec(g.Revision))))
	h.Write(secret)
	return h.Sum(nil)
}

// Envelope is provisioned through separate custody. Both the fresh ephemeral
// key and the encrypted secret are pinned in the reviewed duty file. Plaintext
// is never accepted in a profile. No caller-specified secret is generated twice.
type Envelope struct {
	Ephemeral  string `json:"ephemeral"`
	Recipient  string `json:"recipient"`
	Ciphertext string `json:"ciphertext"`
}

func aead(own *ecdh.PrivateKey, other []byte, b Binding, g Grant) (cipher.AEAD, []byte, error) {
	pub, e := ecdh.X25519().NewPublicKey(other)
	if e != nil {
		return nil, nil, errDenied
	}
	key, e := own.ECDH(pub)
	if e != nil {
		return nil, nil, errDenied
	}
	defer clear(key)
	proof, scope := g.commitments(b)
	enc := authTag(key, "envelope", proof, scope)
	defer clear(enc)
	block, e := aes.NewCipher(enc)
	if e != nil {
		return nil, nil, errDenied
	}
	a, e := cipher.NewGCMWithRandomNonce(block)
	return a, []byte(transport.Hash(domain, "delivery", scope, proof, g.DeviceLeaf)), e
}
func seal(b Binding, g Grant, recipient, pepper []byte) (Envelope, string, error) {
	if len(pepper) != 32 || allZero(pepper) || g.Family == "machine" || len(recipient) != 32 ||
		raw.EncodeToString(recipient) == g.PeerKey || raw.EncodeToString(recipient) == g.DeviceKey {
		return Envelope{}, "", errDenied
	}
	ephemeral, e := ecdh.X25519().NewPrivateKey(random())
	if e != nil {
		return Envelope{}, "", errDenied
	}
	a, ad, e := aead(ephemeral, recipient, b, g)
	if e != nil {
		return Envelope{}, "", errDenied
	}
	secret := random()
	defer clear(secret)
	box := Envelope{raw.EncodeToString(ephemeral.PublicKey().Bytes()), raw.EncodeToString(recipient), raw.EncodeToString(a.Seal(nil, nil, secret, ad))}
	return box, hex.EncodeToString(verifyTag(pepper, g, secret)), nil
}
func (box Envelope) open(b Binding, g Grant, recipient []byte) ([]byte, error) {
	k, e := ecdh.X25519().NewPrivateKey(recipient)
	if e != nil || raw.EncodeToString(k.PublicKey().Bytes()) != box.Recipient {
		return nil, errDenied
	}
	a, ad, e := aead(k, bytes64(box.Ephemeral, 32), b, g)
	if e != nil {
		return nil, errDenied
	}
	secret, e := a.Open(nil, nil, bytes64(box.Ciphertext, 32+a.Overhead()), ad)
	if e != nil || len(secret) != 32 {
		return nil, errDenied
	}
	return secret, nil
}
