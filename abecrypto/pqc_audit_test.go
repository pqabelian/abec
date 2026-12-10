package abecrypto

import (
	"bytes"
	"testing"

	"github.com/pqabelian/abec/abecrypto/abecryptoparam"
	"github.com/pqabelian/abec/chainhash"
	"github.com/pqabelian/abec/wire"
)

func TestNilAndMalformedInputsNoPanic(t *testing.T) {
	if err := CoinbaseTxVerify(nil); err == nil {
		t.Fatal("expected error for nil coinbaseTx")
	}
	if err := TransferTxVerify(nil, nil); err == nil {
		t.Fatal("expected error for nil transferTx")
	}
	if _, err := TransferTxGen(nil, nil, nil); err == nil {
		t.Fatal("expected error for nil transferTxMsgTemplate")
	}
	if _, _, err := TxoCoinReceive(nil, nil, nil); err == nil {
		t.Fatal("expected error for nil abeTxo")
	}
	if _, err := TxoCoinSerialNumberGen(nil, chainhash.Hash{}, 0, nil); err == nil {
		t.Fatal("expected error for nil txo")
	}

	// Nil elements inside slices must return errors instead of panicking.
	cbTx := wire.NewMsgTxAbe(wire.TxVersion_Height_0)
	cbTx.TxOuts = []*wire.TxOutAbe{nil}
	if err := CoinbaseTxVerify(cbTx); err == nil {
		t.Fatal("expected error for nil TxOuts[0] in CoinbaseTxVerify")
	}

	trTx := wire.NewMsgTxAbe(wire.TxVersion_Height_0)
	trTx.TxIns = []*wire.TxInAbe{nil}
	trTx.TxOuts = []*wire.TxOutAbe{nil}
	if err := TransferTxVerify(trTx, []*AbeTxInDetail{nil}); err == nil {
		t.Fatal("expected error for nil TxIns[0] in TransferTxVerify")
	}

	trTx.TxIns = []*wire.TxInAbe{{
		SerialNumber: []byte{1},
		PreviousOutPointRing: wire.OutPointRing{
			Version: wire.TxVersion_Height_0,
		},
	}}
	if err := TransferTxVerify(trTx, []*AbeTxInDetail{nil}); err == nil {
		t.Fatal("expected error for nil abeTxInDetails[0] in TransferTxVerify")
	}

	detail := NewAbeTxInDetail(chainhash.Hash{}, []*wire.TxOutAbe{nil}, []byte{1})
	if err := TransferTxVerify(trTx, []*AbeTxInDetail{detail}); err == nil {
		t.Fatal("expected error for nil txoList[0] in TransferTxVerify")
	}

	// Short cryptoAddress (4 bytes with valid scheme header, < 4+apkLen) must not slice OOB.
	shortAddr := abecryptoparam.CryptoSchemePQRingCT.Serialize()
	txo := &wire.TxOutAbe{Version: wire.TxVersion_Height_0, TxoScript: []byte{1, 2, 3}}
	if _, _, err := pqringctTxoCoinReceive(abecryptoparam.PQRingCTPP, abecryptoparam.CryptoSchemePQRingCT, txo, shortAddr, nil); err == nil {
		t.Fatal("expected error for short cryptoAddress in pqringctTxoCoinReceive")
	}

	trTemplate := wire.NewMsgTxAbe(wire.TxVersion_Height_0)
	trTemplate.TxIns = []*wire.TxInAbe{{
		PreviousOutPointRing: wire.OutPointRing{Version: wire.TxVersion_Height_0},
	}}
	inDesc := &AbeTxInputDesc{
		cryptoAddress: shortAddr,
		cryptoSpsk:    shortAddr,
		cryptoSnsk:    shortAddr,
		cryptoVsk:     shortAddr,
	}
	outDesc := NewAbeTxOutDesc(shortAddr, 10)
	if _, err := pqringctTransferTxGen(abecryptoparam.PQRingCTPP, abecryptoparam.CryptoSchemePQRingCT, []*AbeTxInputDesc{inDesc}, []*AbeTxOutputDesc{outDesc}, trTemplate); err == nil {
		t.Fatal("expected error for short cryptoAddress in pqringctTransferTxGen")
	}
}

func TestLedgerTxoIdGen(t *testing.T) {
	var ringHash chainhash.Hash
	for i := range ringHash {
		ringHash[i] = byte(i + 1)
	}
	idx := uint8(3)

	raw := make([]byte, chainhash.HashSize+1)
	copy(raw[:chainhash.HashSize], ringHash[:])
	raw[chainhash.HashSize] = idx

	wantPre := chainhash.DoubleHashB(raw)
	gotPre := ledgerTxoIdGen(ringHash, idx, wire.TxVersion_Height_0)
	if !bytes.Equal(gotPre, wantPre) {
		t.Fatalf("pre-Aconcagua ledgerTxoIdGen mismatch: got %x, want %x", gotPre, wantPre)
	}

	wantAcon := chainhash.ChainHash(raw)
	gotAcon := ledgerTxoIdGen(ringHash, idx, wire.TxVersion_Height_464000_Aconcagua)
	if !bytes.Equal(gotAcon, wantAcon[:]) {
		t.Fatalf("Aconcagua ledgerTxoIdGen mismatch: got %x, want %x", gotAcon, wantAcon[:])
	}
}

func BenchmarkLedgerTxoIdGen(b *testing.B) {
	var ringHash chainhash.Hash
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = ledgerTxoIdGen(ringHash, uint8(i), wire.TxVersion_Height_464000_Aconcagua)
	}
}
