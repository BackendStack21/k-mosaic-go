package combiner

import (
	"testing"

	kmosaic "github.com/BackendStack21/k-mosaic-go/v3"
	"github.com/BackendStack21/k-mosaic-go/v3/suite"
)

func FuzzDSKEMDecapsAndEnvelopeOpen(f *testing.F) {
	pair := testKEMPair(suite.KEM_L3_FAST, false, false)
	dk, err := DSKEMGenerateKey(pair)
	if err != nil {
		f.Fatal(err)
	}
	defer dk.Close()

	ctWire, _, _ := DSKEMEncaps(dk.EncapsKey())
	envWire, _ := EnvelopeSeal(dk.EncapsKey(), []byte("seed-pt"), []byte("aad"))
	f.Add(ctWire)
	f.Add(envWire)
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = DSKEMDecaps(dk, data)
		_, _ = EnvelopeOpen(dk, data, []byte("aad"))
	})
}

func FuzzTESIGVerify(f *testing.F) {
	pair := testSIGPair(suite.SIG_L3_SMALL, false, false)
	sk, err := TESIGGenerateKey(pair)
	if err != nil {
		f.Fatal(err)
	}
	defer sk.Close()
	vk := sk.VerifyKey()

	sig, _ := TESIGSign(sk, []byte("msg"), []byte("ctx"))
	f.Add([]byte("msg"), []byte("ctx"), sig)
	f.Add([]byte{}, []byte{}, []byte{})

	resolve := func(id suite.SuiteID) (SigPair, error) {
		if id == pair.Info.ID {
			return pair, nil
		}
		return SigPair{}, kmosaic.ErrInvalidSuite
	}

	f.Fuzz(func(t *testing.T, msg, ctx, data []byte) {
		_ = TESIGVerify(vk, msg, ctx, data)
		_, _ = TESIGParseVerifyKey(data, resolve)
	})
}
