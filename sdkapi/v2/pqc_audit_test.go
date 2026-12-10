package v2

import (
	"crypto/rand"
	"testing"

	"github.com/pqabelian/abec/abecryptox"
	"github.com/pqabelian/abec/abecryptox/abecryptoutils"
	"github.com/pqabelian/abec/abecryptox/abecryptoxkey"
	"github.com/pqabelian/abec/abecryptox/abecryptoxparam"
	"github.com/pqabelian/abec/chainhash"
	autwire "github.com/pqabelian/abec/ctaut/wire"
	"github.com/pqabelian/abec/wire"
)

func TestAbecryptoxNilInputsNoPanic(t *testing.T) {
	if _, err := abecryptox.CoinbaseTxGen(nil, nil); err == nil {
		t.Fatal("expected error for nil coinbaseTxMsgTemplate")
	}
	if err := abecryptox.CoinbaseTxVerify(nil); err == nil {
		t.Fatal("expected error for nil coinbaseTx")
	}
	if _, err := abecryptox.TransferTxGenByRootSeeds(nil, nil, nil); err == nil {
		t.Fatal("expected error for nil transferTxMsgTemplate")
	}
	if _, err := abecryptox.TransferTxGenByRandSeeds(nil, nil, nil); err == nil {
		t.Fatal("expected error for nil transferTxMsgTemplate")
	}
	if _, err := abecryptox.TransferTxGenByKeys(nil, nil, nil); err == nil {
		t.Fatal("expected error for nil transferTxMsgTemplate")
	}
	if err := abecryptox.TransferTxVerify(nil, nil); err == nil {
		t.Fatal("expected error for nil transferTx")
	}
	if _, err := abecryptox.GetTxoPrivacyLevel(nil); err == nil {
		t.Fatal("expected error for nil abeTxo in GetTxoPrivacyLevel")
	}
	if _, err := abecryptox.TxoCoinDetectByCoinDetectorRootKey(nil, nil); err == nil {
		t.Fatal("expected error for nil abeTxo in TxoCoinDetectByCoinDetectorRootKey")
	}
	if _, err := abecryptox.TxoCoinDetectByCryptoDetectorKey(nil, nil); err == nil {
		t.Fatal("expected error for nil abeTxo in TxoCoinDetectByCryptoDetectorKey")
	}
	if _, _, err := abecryptox.TxoCoinReceiveByRootSeeds(nil, nil, nil); err == nil {
		t.Fatal("expected error for nil abeTxo in TxoCoinReceiveByRootSeeds")
	}
	if _, _, err := abecryptox.TxoCoinReceiveByRandSeeds(nil, nil, nil); err == nil {
		t.Fatal("expected error for nil abeTxo in TxoCoinReceiveByRandSeeds")
	}
	if _, _, err := abecryptox.TxoCoinReceiveByKeys(nil, nil, nil); err == nil {
		t.Fatal("expected error for nil abeTxo in TxoCoinReceiveByKeys")
	}
	if _, err := abecryptox.TxoCoinSerialNumberGenByRootSeed(nil, wire.RingId{}, 0, nil); err == nil {
		t.Fatal("expected error for nil abeTxo in TxoCoinSerialNumberGenByRootSeed")
	}
	if _, err := abecryptox.TxoCoinSerialNumberGenByRandSeed(nil, wire.RingId{}, 0, nil); err == nil {
		t.Fatal("expected error for nil abeTxo in TxoCoinSerialNumberGenByRandSeed")
	}
	if _, err := abecryptox.TxoCoinSerialNumberGenByKey(nil, wire.RingId{}, 0, nil); err == nil {
		t.Fatal("expected error for nil abeTxo in TxoCoinSerialNumberGenByKey")
	}
	if err := abecryptox.AutCoinbaseTxVerify(nil); err == nil {
		t.Fatal("expected error for nil autCoinbaseTx")
	}
	if err := abecryptox.AutTransferTxVerify(nil); err == nil {
		t.Fatal("expected error for nil autTransferTx")
	}

	// Nil elements inside transaction slices must return errors, not panic.
	cbTx := wire.NewMsgTxAbe(wire.TxVersion_Height_464000_Aconcagua)
	cbTx.TxOuts = []*wire.TxOutAbe{nil}
	if err := abecryptox.CoinbaseTxVerify(cbTx); err == nil {
		t.Fatal("expected error for nil TxOuts[0] in CoinbaseTxVerify")
	}

	trTx := wire.NewMsgTxAbe(wire.TxVersion_Height_464000_Aconcagua)
	trTx.TxIns = []*wire.TxInAbe{nil}
	trTx.TxOuts = []*wire.TxOutAbe{nil}
	if err := abecryptox.TransferTxVerify(trTx, []*abecryptox.AbeTxInDetail{nil}); err == nil {
		t.Fatal("expected error for nil TxIns[0] in TransferTxVerify")
	}

	trTx.TxIns = []*wire.TxInAbe{{
		SerialNumber: []byte{1},
		PreviousOutPointRing: wire.OutPointRing{
			Version: wire.TxVersion_Height_464000_Aconcagua,
		},
	}}
	if err := abecryptox.TransferTxVerify(trTx, []*abecryptox.AbeTxInDetail{nil}); err == nil {
		t.Fatal("expected error for nil abeTxInDetails[0]")
	}

	ringId := trTx.TxIns[0].PreviousOutPointRing.RingId()
	detail := abecryptox.NewAbeTxInDetail(ringId, []*wire.TxOutAbe{nil}, []byte{1})
	if err := abecryptox.TransferTxVerify(trTx, []*abecryptox.AbeTxInDetail{detail}); err == nil {
		t.Fatal("expected error for nil txoList[0]")
	}

	autCb := &autwire.AutCoinbaseTx{
		Version: autwire.AutScriptVersion_1,
		TxOuts:  []*autwire.AutTxo{nil},
	}
	if err := abecryptox.AutCoinbaseTxVerify(autCb); err == nil {
		t.Fatal("expected error for nil AutCoinbaseTx.TxOuts[0]")
	}

	autTr := &autwire.AutTransferTx{
		Version: autwire.AutScriptVersion_1,
		TxIns:   []*autwire.AutTxo{nil},
		TxOuts:  []*autwire.AutTxo{nil},
	}
	if err := abecryptox.AutTransferTxVerify(autTr); err == nil {
		t.Fatal("expected error for nil AutTransferTx.TxIns[0]")
	}
}

func randomSeed(t testing.TB) []byte {
	t.Helper()
	b := make([]byte, abecryptoutils.PRFKeyBytesLen)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("rand.Read failed: %v", err)
	}
	return b
}

func setupCoinbaseAndTransferTx(t testing.TB) (*wire.MsgTxAbe, *wire.MsgTxAbe, []*abecryptox.AbeTxInDetail) {
	t.Helper()

	spendSeed := randomSeed(t)
	snSeed := randomSeed(t)
	valSeed := randomSeed(t)
	detKey := randomSeed(t)

	addr, _, _, _, _, err := abecryptoxkey.CryptoAddressKeyGenByRootSeeds(
		abecryptoxparam.CryptoSchemePQRingCTX,
		abecryptoxkey.PrivacyLevelRINGCT,
		spendSeed, snSeed, valSeed, detKey,
	)
	if err != nil {
		t.Fatalf("CryptoAddressKeyGenByRootSeeds failed: %v", err)
	}

	const vin = uint64(1000)
	cbTemplate := wire.NewMsgTxAbe(wire.TxVersion_Height_464000_Aconcagua)
	cbTemplate.TxFee = vin
	cbOutDescs := []*abecryptox.AbeTxOutputDesc{
		abecryptox.NewAbeTxOutDesc(addr, 600),
		abecryptox.NewAbeTxOutDesc(addr, 400),
	}
	cbTx, err := abecryptox.CoinbaseTxGen(cbOutDescs, cbTemplate)
	if err != nil {
		t.Fatalf("CoinbaseTxGen failed: %v", err)
	}
	if err := abecryptox.CoinbaseTxVerify(cbTx); err != nil {
		t.Fatalf("CoinbaseTxVerify failed: %v", err)
	}

	valid, val, err := abecryptox.TxoCoinReceiveByRootSeeds(cbTx.TxOuts[0], valSeed, detKey)
	if err != nil || !valid || val != 600 {
		t.Fatalf("TxoCoinReceiveByRootSeeds got (valid=%v, val=%d, err=%v), want (true, 600, nil)", valid, val, err)
	}

	cbHash := cbTx.TxHash()
	outPointRing := &wire.OutPointRing{
		Version:    cbTx.Version,
		BlockHashs: []*chainhash.Hash{&cbHash},
		OutPoints: []*wire.OutPointAbe{
			wire.NewOutPointAbe(&cbHash, 0),
			wire.NewOutPointAbe(&cbHash, 1),
		},
	}
	txoRing := &wire.TxoRing{
		Version:      cbTx.Version,
		OutPointRing: outPointRing,
		TxOuts:       cbTx.TxOuts,
	}

	inDescs := []*abecryptox.AbeTxInputDescByRootSeeds{
		abecryptox.NewAbeTxInputDescByRootSeeds(
			txoRing, 0,
			abecryptoxparam.CryptoSchemePQRingCTX,
			abecryptoxkey.PrivacyLevelRINGCT,
			spendSeed, snSeed, valSeed, detKey, 600,
		),
	}
	outDescs := []*abecryptox.AbeTxOutputDesc{
		abecryptox.NewAbeTxOutDesc(addr, 500),
		abecryptox.NewAbeTxOutDesc(addr, 90),
	}
	trTemplate, err := abecryptox.CreateTransferTxMsgTemplateByRootSeeds(
		wire.TxVersion_Height_464000_Aconcagua, inDescs, outDescs, 10, []byte("audit"),
	)
	if err != nil {
		t.Fatalf("CreateTransferTxMsgTemplateByRootSeeds failed: %v", err)
	}
	trTx, err := abecryptox.TransferTxGenByRootSeeds(inDescs, outDescs, trTemplate)
	if err != nil {
		t.Fatalf("TransferTxGenByRootSeeds failed: %v", err)
	}

	ringId := txoRing.RingId()
	inDetails := []*abecryptox.AbeTxInDetail{
		abecryptox.NewAbeTxInDetail(ringId, txoRing.TxOuts, trTx.TxIns[0].SerialNumber),
	}
	if err := abecryptox.TransferTxVerify(trTx, inDetails); err != nil {
		t.Fatalf("TransferTxVerify failed: %v", err)
	}

	return cbTx, trTx, inDetails
}

func TestAbecryptoxCoinbaseAndTransferRoundTrip(t *testing.T) {
	setupCoinbaseAndTransferTx(t)
}

func BenchmarkAbecryptoxCoinbaseTxVerify(b *testing.B) {
	cbTx, _, _ := setupCoinbaseAndTransferTx(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := abecryptox.CoinbaseTxVerify(cbTx); err != nil {
			b.Fatalf("CoinbaseTxVerify failed: %v", err)
		}
	}
}

func BenchmarkAbecryptoxTransferTxVerify(b *testing.B) {
	_, trTx, inDetails := setupCoinbaseAndTransferTx(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := abecryptox.TransferTxVerify(trTx, inDetails); err != nil {
			b.Fatalf("TransferTxVerify failed: %v", err)
		}
	}
}
