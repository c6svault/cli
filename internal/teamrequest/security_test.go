package teamrequest

import (
	"bytes"
	"crypto/ecdh"
	"errors"
	"reflect"
	"testing"
)

func reviewLeaves(v reflect.Value, p []int, out *[][]int) {
	switch v.Kind() {
	case reflect.Struct:
		for n := 0; n < v.NumField(); n++ {
			reviewLeaves(v.Field(n), append(append([]int(nil), p...), n), out)
		}
	case reflect.Slice:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			if v.Len() > 0 {
				*out = append(*out, p)
			}
			return
		}
		for n := 0; n < v.Len(); n++ {
			reviewLeaves(v.Index(n), append(append([]int(nil), p...), n), out)
		}
	default:
		*out = append(*out, p)
	}
}
func reviewMutate(v reflect.Value, p []int) {
	for _, n := range p {
		if v.Kind() == reflect.Struct {
			v = v.Field(n)
		} else {
			v = v.Index(n)
		}
	}
	switch v.Kind() {
	case reflect.String:
		v.SetString(v.String() + "x")
	case reflect.Uint64, reflect.Uint8:
		v.SetUint(v.Uint() + 1)
	case reflect.Slice:
		v.Index(0).SetUint(v.Index(0).Uint() ^ 1)
	default:
		panic(v.Kind().String())
	}
}
func TestReviewAllIndependentBindingLeaves(t *testing.T) {
	f := fixture(t)
	src := source(f, t)
	dist := distribution(f, t)
	var leaves [][]int
	reviewLeaves(reflect.ValueOf(f.Projection), nil, &leaves)
	for _, p := range leaves {
		x := clone(t, f.Projection)
		reviewMutate(reflect.ValueOf(&x).Elem(), p)
		if VerifyRequest(src, x) == nil {
			t.Errorf("accepted changed Projection leaf %v", p)
		}
	}
	t.Logf("checked %d independent P leaves", len(leaves))
	leaves = nil
	reviewLeaves(reflect.ValueOf(f.Audience), nil, &leaves)
	for _, p := range leaves {
		x := clone(t, f.Audience)
		reviewMutate(reflect.ValueOf(&x).Elem(), p)
		if VerifyDistribution(dist, src.Envelope, x) == nil {
			t.Errorf("accepted changed Audience leaf %v", p)
		}
	}
	t.Logf("checked %d independent A leaves", len(leaves))
	leaves = nil
	reviewLeaves(reflect.ValueOf(f.Audience.Recipients[0].Account), nil, &leaves)
	for _, p := range leaves {
		x := clone(t, f.Audience.Recipients[0].Account)
		reviewMutate(reflect.ValueOf(&x).Elem(), p)
		k, e := UnwrapContentKey(dist, src.Envelope, f.Audience, x, scalar(1))
		if e == nil || k != nil {
			t.Errorf("accepted changed recipient Account leaf %v", p)
		}
	}
	t.Logf("checked %d independent recipient leaves", len(leaves))
}

func reviewSignDistribution(t *testing.T, w Distribution, key int64) SignedDistribution {
	t.Helper()
	b, e := EncodeDistribution(w)
	if e != nil {
		t.Fatal(e)
	}
	tr, e := DistributionTranscript(b)
	if e != nil {
		t.Fatal(e)
	}
	return SignedDistribution{b, syntheticSign(digest(tr), key, 600)}
}
func TestReviewResignedUnchangedWrapsCannotChangeAudience(t *testing.T) {
	f := fixture(t)
	src := source(f, t)
	original, _ := ParseDistribution(distribution(f, t).Distribution)
	for _, change := range []func(*Audience){
		func(a *Audience) { a.AudienceGeneration++ },
		func(a *Audience) { a.Recipients[1].Access.AccessGeneration++ },
		func(a *Audience) { a.Recipients[1].Account.SecurityGeneration++ },
		func(a *Audience) { a.Recipients[1].Account.Q1Digest[0] ^= 1 },
		func(a *Audience) { a.Recipients[1].Account.Identity.RecipientKeyGeneration++ },
	} {
		w := clone(t, original)
		change(&w.Audience)
		s := reviewSignDistribution(t, w, 11)
		if VerifyDistribution(s, src.Envelope, w.Audience) != nil {
			t.Fatal("test setup must retain valid signature and relationships")
		}
		for index := range w.Audience.Recipients {
			k, e := UnwrapContentKey(s, src.Envelope, w.Audience, w.Audience.Recipients[index].Account, scalar(int64(index+1)))
			if e == nil || k != nil {
				t.Fatal("old wrap delivered CEK under changed complete A")
			}
		}
	}
}
func TestReviewResignedWrapTamperingReturnsNoKey(t *testing.T) {
	f := fixture(t)
	src := source(f, t)
	original, _ := ParseDistribution(distribution(f, t).Distribution)
	for _, change := range []func(*Distribution){
		func(w *Distribution) { w.Wraps[0].Nonce[0] ^= 1 },
		func(w *Distribution) { w.Wraps[0].Ciphertext[0] ^= 1 },
		func(w *Distribution) { w.Wraps[0].Ciphertext[47] ^= 1 },
		func(w *Distribution) { w.Wraps[0], w.Wraps[1] = w.Wraps[1], w.Wraps[0] },
		func(w *Distribution) {
			p, _ := ecdh.P256().NewPrivateKey(scalar(100))
			w.Wraps[0].EphemeralPublicKey = p.PublicKey().Bytes()
		},
	} {
		w := clone(t, original)
		change(&w)
		s := reviewSignDistribution(t, w, 11)
		if VerifyDistribution(s, src.Envelope, w.Audience) != nil {
			t.Fatal("test signature setup")
		}
		k, e := UnwrapContentKey(s, src.Envelope, w.Audience, w.Audience.Recipients[0].Account, scalar(1))
		if e == nil || k != nil {
			t.Fatal("resigned wrap mutation released CEK")
		}
	}
}
func TestReviewCreateFailureReturnsNoPartialPublication(t *testing.T) {
	f := fixture(t)
	for failCall := 1; failCall <= 2; failCall++ {
		calls := 0
		got, e := Create(f.Intent, f.Intent.Binding, InitialAudience{f.Audience.AudienceGeneration, f.Audience.Recipients}, randomFixture(t), func(h []byte) ([]byte, error) {
			calls++
			if calls == failCall {
				return nil, errors.New("private signer error must not escape")
			}
			return syntheticSign(h, 11, int64(400+calls)), nil
		})
		if e != ErrInvalid || !reflect.DeepEqual(got, SignedCreation{}) {
			t.Fatal("failed creation leaked output or details")
		}
	}
	for _, badSign := range []SignDigest{
		nil,
		func(h []byte) ([]byte, error) { return syntheticSign(h, 12, 410), nil },
		func(h []byte) ([]byte, error) { return bytes.Repeat([]byte{1}, 72), nil },
	} {
		got, e := Create(f.Intent, f.Intent.Binding, InitialAudience{f.Audience.AudienceGeneration, f.Audience.Recipients}, randomFixture(t), badSign)
		if e != ErrInvalid || !reflect.DeepEqual(got, SignedCreation{}) {
			t.Fatal("invalid signer released partial creation")
		}
	}
}
func TestReviewUnwrapZeroContentKey(t *testing.T) {
	f := fixture(t)
	src := source(f, t)
	w, _ := ParseDistribution(distribution(f, t).Distribution)
	context, e := wrapContext(w.Audience, 0)
	if e != nil {
		t.Fatal(e)
	}
	private, _ := ecdh.P256().NewPrivateKey(scalar(21))
	pub, _ := ecdh.P256().NewPublicKey(w.Audience.Recipients[0].Account.Identity.RecipientEncryptionPublicKey)
	shared, _ := private.ECDH(pub)
	k, _ := wrapKey(shared, context)
	a, _ := aeadFor(k)
	w.Wraps[0].Ciphertext = a.Seal(nil, w.Wraps[0].Nonce, make([]byte, 32), wrapAAD(context, w.Wraps[0].EphemeralPublicKey))
	s := reviewSignDistribution(t, w, 11)
	cek, err := UnwrapContentKey(s, src.Envelope, w.Audience, w.Audience.Recipients[0].Account, scalar(1))
	if err != ErrInvalid || cek != nil {
		t.Fatal("all-zero CEK returned")
	}
}
