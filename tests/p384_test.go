package tests

import (
	"bytes"
	"crypto/sha512"
	"math/big"
	"strings"
	"testing"

	"github.com/starkbank/ecdsa-go/v3/ellipticcurve/curve"
	"github.com/starkbank/ecdsa-go/v3/ellipticcurve/ecdsa"
	ecmath "github.com/starkbank/ecdsa-go/v3/ellipticcurve/math"
	"github.com/starkbank/ecdsa-go/v3/ellipticcurve/privatekey"
	"github.com/starkbank/ecdsa-go/v3/ellipticcurve/publickey"
	"github.com/starkbank/ecdsa-go/v3/ellipticcurve/signature"
	"github.com/starkbank/ecdsa-go/v3/ellipticcurve/utils"
)

const (
	p384RfcX  = "6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D896D5724E4C70A825F872C9EA60D2EDF5"
	p384RfcUX = "EC3A4E415B4E19A4568618029F427FA5DA9A8BC4AE92E02E06AAE5286B300C64DEF8F0EA9055866064A254515480BC13"
	p384RfcUY = "8015D9B72D7D57244EA8EF9AC0C621896708A59367F9DFB9F54CA84B3F1C9DB1288B231C3AE0D4FE7344FD2533264720"

	p384SampleR = "94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C81A648152E44ACF96E36DD1E80FABE46"
	p384SampleS = "99EF4AEB15F178CEA1FE40DB2603138F130E740A19624526203B6351D0A3A94FA329C145786E679E7B82C71A38628AC8"
	p384TestR   = "8203B63D3C853E8D77227FB377BCF7B7B772E97892A80F36AB775D509D7A5FEB0542A7F0812998DA8F1DD3CA3CF023DB"
	p384TestS   = "DDD0760448D42D8A43AF45AF836FCE4DE8BE06B485E9B61B827C2F13173923E06A739F040649A667BF3B828246BAA5A5"
)

func p384Hex(s string) *big.Int {
	return utils.IntFromHex(s)
}

func p384Message() string {
	return string(utils.File{}.Read("message.txt"))
}

func p384Key() privatekey.PrivateKey {
	return privatekey.FromPem(string(utils.File{}.Read("p384PrivateKey.pem")))
}

func p384Pub() publickey.PublicKey {
	return publickey.FromPem(string(utils.File{}.Read("p384PublicKey.pem")))
}

func p384Sig(t *testing.T, r *big.Int, s *big.Int) signature.Signature {
	t.Helper()
	return signature.New(*r, *s)
}

// S1
func TestP384OpensslSignatureDefaultHash(t *testing.T) {
	pub := p384Pub()
	sig := signature.FromDer(utils.File{}.Read("p384SignatureDer.txt"))
	if !ecdsa.Verify(p384Message(), sig, &pub) {
		t.Fatal("OpenSSL P-384 signature did not verify with the default hash")
	}
}

// S2
func TestP384OpensslSha512Signature(t *testing.T) {
	pub := p384Pub()
	sig := signature.FromDer(utils.File{}.Read("p384Sha512SignatureDer.txt"))
	if !ecdsa.Verify(p384Message(), sig, &pub, utils.Sha512) {
		t.Fatal("OpenSSL P-384 SHA-512 signature did not verify")
	}
}

// S3
func TestP384PrivateKeyPem(t *testing.T) {
	key := p384Key()
	if key.Curve.Name != "secp384r1" {
		t.Fatalf("curve is %s", key.Curve.Name)
	}
	der := key.ToDer()
	if len(der) != 167 || der[0] != 0x30 || der[1] != 0x81 {
		t.Fatalf("unexpected DER header or length %d", len(der))
	}
	again := privatekey.FromPem(key.ToPem())
	if again.Secret.Cmp(key.Secret) != 0 {
		t.Fatal("secret changed in the PEM round trip")
	}
}

// S4
func TestP384DerivedPublicKey(t *testing.T) {
	key := p384Key()
	derived := key.PublicKey()
	pub := p384Pub()
	if derived.Point.X.Cmp(pub.Point.X) != 0 || derived.Point.Y.Cmp(pub.Point.Y) != 0 {
		t.Fatal("derived public key differs from the fixture")
	}
}

// S5 (Sign normalizes to low-s, so it is asserted)
func TestP384RoundTrip(t *testing.T) {
	key := p384Key()
	pub := key.PublicKey()
	message := p384Message()
	sig := ecdsa.Sign(message, &key)
	if !ecdsa.Verify(message, sig, &pub) {
		t.Fatal("signature did not verify")
	}
	if ecdsa.Verify(message+"x", sig, &pub) {
		t.Fatal("altered message verified")
	}
	if sig.S.Cmp(new(big.Int).Div(key.Curve.N, big.NewInt(2))) > 0 {
		t.Fatal("s is not low")
	}
}

// S6
func TestP384DefaultHashIsSha384(t *testing.T) {
	key := p384Key()
	pub := key.PublicKey()
	message := p384Message()
	sig := ecdsa.Sign(message, &key)
	if !ecdsa.Verify(message, sig, &pub, sha512.New384) {
		t.Fatal("default signature does not verify with explicit SHA-384")
	}
	if ecdsa.Verify(message, sig, &pub, utils.Sha256) {
		t.Fatal("default signature verifies with SHA-256")
	}
}

// S7
func TestP384ExplicitSha256(t *testing.T) {
	key := p384Key()
	pub := key.PublicKey()
	message := p384Message()
	sig := ecdsa.Sign(message, &key, utils.Sha256)
	if !ecdsa.Verify(message, sig, &pub, utils.Sha256) {
		t.Fatal("explicit SHA-256 round trip failed")
	}
}

// S8: verifies the RFC 6979 A.2.6 signatures; the deterministic nonce is not
// reproduced because Sign draws its nonce from crypto/rand.
func TestP384Rfc6979Vectors(t *testing.T) {
	key := privatekey.New(curve.Secp384r1, p384Hex(p384RfcX))
	pub := key.PublicKey()
	if pub.Point.X.Cmp(p384Hex(p384RfcUX)) != 0 || pub.Point.Y.Cmp(p384Hex(p384RfcUY)) != 0 {
		t.Fatal("RFC 6979 A.2.6 public key mismatch")
	}
	vectors := []struct {
		message string
		r       string
		s       string
	}{
		{"sample", p384SampleR, p384SampleS},
		{"test", p384TestR, p384TestS},
	}
	for _, v := range vectors {
		r := p384Hex(v.r)
		s := p384Hex(v.s)
		if !ecdsa.Verify(v.message, p384Sig(t, r, s), &pub, sha512.New384) {
			t.Fatalf("%s vector did not verify", v.message)
		}
		if ecdsa.Verify(v.message, p384Sig(t, r, new(big.Int).Add(s, big.NewInt(1))), &pub, sha512.New384) {
			t.Fatalf("%s vector with s+1 verified", v.message)
		}
	}
}

// S9
func TestP384Compressed(t *testing.T) {
	pub := p384Pub()
	again := publickey.FromCompressed(pub.ToCompressed(), curve.Secp384r1)
	if again.Point.X.Cmp(pub.Point.X) != 0 || again.Point.Y.Cmp(pub.Point.Y) != 0 {
		t.Fatal("compressed round trip changed the point")
	}
}

// S10
func TestP384CrossCurveVerifyReturnsFalse(t *testing.T) {
	message := p384Message()
	p384PrivateKey := p384Key()
	p384Signature := ecdsa.Sign(message, &p384PrivateKey)
	k1 := privatekey.New(curve.Secp256k1)
	k1Pub := k1.PublicKey()
	if ecdsa.Verify(message, p384Signature, &k1Pub) {
		t.Fatal("(a) P-384 signature verified with a secp256k1 key")
	}
	pub := p384Pub()
	k1Sig := signature.FromDer(utils.File{}.Read("signatureDer.txt"))
	if ecdsa.Verify(message, k1Sig, &pub) {
		t.Fatal("(b) secp256k1 signature verified with the P-384 key")
	}
	p256Sig := signature.FromDer(utils.File{}.Read("p256SignatureDer.txt"))
	if ecdsa.Verify(message, p256Sig, &pub) {
		t.Fatal("(c) prime256v1 signature verified with the P-384 key")
	}
}

// S11
func TestP384OutOfRangeScalars(t *testing.T) {
	pub := p384Pub()
	n := curve.Secp384r1.N
	zero := big.NewInt(0)
	one := big.NewInt(1)
	cases := map[string][2]*big.Int{
		"r=0": {zero, one},
		"s=0": {one, zero},
		"r=N": {n, one},
		"s=N": {one, n},
	}
	for name, c := range cases {
		if ecdsa.Verify(p384Message(), p384Sig(t, c[0], c[1]), &pub) {
			t.Fatalf("%s verified", name)
		}
	}
}

// S12
func TestP384InvalidPoints(t *testing.T) {
	g := curve.Secp384r1.G
	bad := utils.HexFromInt(g.X) + utils.HexFromInt(new(big.Int).Add(g.Y, big.NewInt(1)))
	assertPanicsWith(t, "(a)", "is not valid for curve", func() {
		publickey.FromString(bad, curve.Secp384r1, true)
	})
	pub := p384Pub()
	foreign := publickey.PublicKey{Point: pub.Point, Curve: curve.Secp256k1}
	assertPanicsWith(t, "(b)", "is not valid for curve", func() {
		publickey.FromPem(foreign.ToPem())
	})
}

func assertPanicsWith(t *testing.T, name string, fragment string, f func()) {
	t.Helper()
	defer func() {
		r := recover()
		if r == nil {
			t.Fatalf("%s: expected panic", name)
		}
		message, _ := r.(string)
		if !strings.Contains(message, fragment) {
			t.Fatalf("%s: unexpected panic %v", name, r)
		}
	}()
	f()
}

// S13
func TestP384DerLengthClasses(t *testing.T) {
	pub := p384Pub()
	for _, name := range []string{
		"p384SignatureDer.txt", "p384SignatureDer101.txt", "p384SignatureDer102.txt", "p384SignatureDer103.txt",
	} {
		der := utils.File{}.Read(name)
		sig := signature.FromDer(der)
		if !ecdsa.Verify(p384Message(), sig, &pub) {
			t.Fatalf("%s did not verify", name)
		}
		if !bytes.Equal(sig.ToDer(), der) {
			t.Fatalf("%s did not round trip", name)
		}
	}
}

// S15
func TestExistingCurvesKeepSha256Default(t *testing.T) {
	message := p384Message()
	for _, c := range []curve.CurveFp{curve.Secp256k1, curve.Prime256v1} {
		key := privatekey.New(c)
		pub := key.PublicKey()
		sig := ecdsa.Sign(message, &key)
		if !ecdsa.Verify(message, sig, &pub, utils.Sha256) {
			t.Fatalf("%s default signature does not verify with SHA-256", c.Name)
		}
	}
}

// S16
func TestP384NonceAndKeyWidth(t *testing.T) {
	key := p384Key()
	n := key.Curve.N
	message := p384Message()
	z := utils.NumberFromByteString(sha384Sum(message), key.Curve.NBitLength)
	for i := 0; i < 16; i++ {
		sig := ecdsa.Sign(message, &key)
		// k = s^-1 (z + r d) mod N, or N - k where s was normalized
		k := new(big.Int).Mul(&sig.R, key.Secret)
		k.Add(k, z)
		k.Mul(k, ecmath.Inv(&sig.S, n))
		k.Mod(k, n)
		bits := k.BitLen()
		if other := new(big.Int).Sub(n, k).BitLen(); other < bits {
			bits = other
		}
		if bits < 320 {
			t.Fatalf("nonce is only %d bits wide", bits)
		}
	}
	wide := false
	for i := 0; i < 16; i++ {
		if privatekey.New(curve.Secp384r1).Secret.BitLen() > 256 {
			wide = true
		}
	}
	if !wide {
		t.Fatal("no generated P-384 secret is wider than 256 bits")
	}
}

func sha384Sum(message string) []byte {
	sum := sha512.Sum384([]byte(message))
	return sum[:]
}

// S17
func TestP384Hedged(t *testing.T) {
	key := p384Key()
	a := ecdsa.Sign(p384Message(), &key)
	b := ecdsa.Sign(p384Message(), &key)
	if a.R.Cmp(&b.R) == 0 && a.S.Cmp(&b.S) == 0 {
		t.Fatal("two signatures are identical")
	}
}

// S18 (this library has OID lookup only, no name or alias lookup)
func TestP384Lookup(t *testing.T) {
	c := curve.GetByOid([]int64{1, 3, 132, 0, 34})
	if c.Name != "secp384r1" || c.NistName != "P-384" {
		t.Fatalf("lookup returned %s", c.Name)
	}
	if curve.P384.Name != "secp384r1" {
		t.Fatal("P384 alias is not secp384r1")
	}
}

// S19
func TestPrime256v1Fixtures(t *testing.T) {
	key := privatekey.FromPem(string(utils.File{}.Read("p256PrivateKey.pem")))
	if key.Curve.Name != "prime256v1" {
		t.Fatalf("curve is %s", key.Curve.Name)
	}
	pub := publickey.FromPem(string(utils.File{}.Read("p256PublicKey.pem")))
	derived := key.PublicKey()
	if derived.Point.X.Cmp(pub.Point.X) != 0 || derived.Point.Y.Cmp(pub.Point.Y) != 0 {
		t.Fatal("derived P-256 point differs from the fixture")
	}
	message := p384Message()
	sig := signature.FromDer(utils.File{}.Read("p256SignatureDer.txt"))
	if !ecdsa.Verify(message, sig, &pub) {
		t.Fatal("OpenSSL P-256 signature did not verify with the default hash")
	}
	if privatekey.FromPem(key.ToPem()).Secret.Cmp(key.Secret) != 0 {
		t.Fatal("P-256 secret changed in the PEM round trip")
	}
	fresh := privatekey.New(curve.Prime256v1)
	freshPub := fresh.PublicKey()
	if !ecdsa.Verify(message, ecdsa.Sign(message, &fresh), &freshPub) {
		t.Fatal("new P-256 key round trip failed")
	}
}

// S20a: the default hash follows the OID by value, not the library's curve object or name.
func TestP384DefaultHashKeyedOnOidValue(t *testing.T) {
	c := curve.New(
		"unregisteredP384",
		"0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000fffffffc",
		"0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef",
		"0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff",
		"0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",
		"0xaa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7",
		"0x3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f",
		[]int64{1, 3, 132, 0, 34},
		"P-384",
	)
	key := privatekey.New(c)
	pub := key.PublicKey()
	message := p384Message()
	sig := ecdsa.Sign(message, &key)
	if !ecdsa.Verify(message, sig, &pub, sha512.New384) {
		t.Fatal("does not verify with explicit SHA-384")
	}
	if ecdsa.Verify(message, sig, &pub, utils.Sha256) {
		t.Fatal("verifies with explicit SHA-256")
	}
	if !ecdsa.Verify(message, sig, &pub) {
		t.Fatal("no-hash verify rejected it")
	}
}

// S20b: a curve with no OID must still sign and verify, with SHA-256 by default.
func TestDefaultHashWithNilOid(t *testing.T) {
	k1 := curve.Secp256k1
	c := curve.New(
		"noOidK1",
		"0x0000000000000000000000000000000000000000000000000000000000000000",
		"0x0000000000000000000000000000000000000000000000000000000000000007",
		"0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f",
		"0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",
		"0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
		"0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8",
		nil,
		"",
	)
	if c.N.Cmp(k1.N) != 0 {
		t.Fatal("test curve is not secp256k1")
	}
	key := privatekey.New(c)
	pub := key.PublicKey()
	message := p384Message()
	sig := ecdsa.Sign(message, &key)
	if !ecdsa.Verify(message, sig, &pub) {
		t.Fatal("no-hash verify failed")
	}
	if !ecdsa.Verify(message, sig, &pub, utils.Sha256) {
		t.Fatal("explicit SHA-256 verify failed")
	}
}
