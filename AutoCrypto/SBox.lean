import AutoCrypto.GF256

/-!
  # AES S-Box

  This module computes the AES S-Box using GF(2^8) operations.
-/

namespace SBox

/-- Affine transformation in GF(2^8) -/
def affine (x : GF28.GF) : GF28.GF :=
  let y := x.val.toNat
  let o := 0x63
  let r0 := ((y >>> 0) ^^^ (y >>> 4) ^^^ (y >>> 5) ^^^ (y >>> 6) ^^^ (y >>> 7) ^^^ o) % 2
  let r1 := ((y >>> 0) ^^^ (y >>> 1) ^^^ (y >>> 4) ^^^ (y >>> 5) ^^^ (y >>> 6) ^^^ (y >>> 7) ^^^ o) % 2
  let r2 := ((y >>> 0) ^^^ (y >>> 1) ^^^ (y >>> 2) ^^^ (y >>> 5) ^^^ (y >>> 6) ^^^ (y >>> 7) ^^^ o) % 2
  let r3 := ((y >>> 0) ^^^ (y >>> 1) ^^^ (y >>> 2) ^^^ (y >>> 3) ^^^ (y >>> 6) ^^^ (y >>> 7) ^^^ o) % 2
  let r4 := ((y >>> 0) ^^^ (y >>> 1) ^^^ (y >>> 2) ^^^ (y >>> 3) ^^^ (y >>> 4) ^^^ (y >>> 7) ^^^ o) % 2
  let r5 := ((y >>> 1) ^^^ (y >>> 2) ^^^ (y >>> 3) ^^^ (y >>> 4) ^^^ (y >>> 5) ^^^ o) % 2
  let r6 := ((y >>> 2) ^^^ (y >>> 3) ^^^ (y >>> 4) ^^^ (y >>> 5) ^^^ (y >>> 6) ^^^ o) % 2
  let r7 := ((y >>> 3) ^^^ (y >>> 4) ^^^ (y >>> 5) ^^^ (y >>> 6) ^^^ (y >>> 7) ^^^ o) % 2
  GF28.GF.mk (UInt8.ofNat (r0 + r1*2 + r2*4 + r3*8 + r4*16 + r5*32 + r6*64 + r7*128))

/-- AES S-Box -/
def subBytes (x : GF28.GF) : GF28.GF :=
  if x.val.toNat = 0 then GF28.GF.mk 0x63
  else affine (GF28.inverse x)

/-- Inverse S-Box -/
def invSubBytes (x : GF28.GF) : GF28.GF :=
  if x.val.toNat = 0 then GF28.GF.mk 0
  else
    let y := x.val.toNat ^^^ 0x63
    let r0 := ((y >>> 0) ^^^ (y >>> 2) ^^^ (y >>> 3) ^^^ (y >>> 5) ^^^ (y >>> 6) ^^^ (y >>> 7)) % 2
    let r1 := ((y >>> 0) ^^^ (y >>> 1) ^^^ (y >>> 3) ^^^ (y >>> 4) ^^^ (y >>> 6) ^^^ (y >>> 7)) % 2
    let r2 := ((y >>> 0) ^^^ (y >>> 1) ^^^ (y >>> 2) ^^^ (y >>> 4) ^^^ (y >>> 5) ^^^ (y >>> 7)) % 2
    let r3 := ((y >>> 1) ^^^ (y >>> 2) ^^^ (y >>> 3) ^^^ (y >>> 4) ^^^ (y >>> 5) ^^^ (y >>> 6)) % 2
    let r4 := ((y >>> 2) ^^^ (y >>> 3) ^^^ (y >>> 4) ^^^ (y >>> 5) ^^^ (y >>> 6) ^^^ (y >>> 7)) % 2
    let r5 := ((y >>> 0) ^^^ (y >>> 1) ^^^ (y >>> 2) ^^^ (y >>> 5) ^^^ (y >>> 6) ^^^ (y >>> 7)) % 2
    let r6 := ((y >>> 0) ^^^ (y >>> 1) ^^^ (y >>> 2) ^^^ (y >>> 3) ^^^ (y >>> 6) ^^^ (y >>> 7)) % 2
    let r7 := ((y >>> 0) ^^^ (y >>> 1) ^^^ (y >>> 2) ^^^ (y >>> 3) ^^^ (y >>> 4) ^^^ (y >>> 7)) % 2
    GF28.GF.mk (UInt8.ofNat (r0 + r1*2 + r2*4 + r3*8 + r4*16 + r5*32 + r6*64 + r7*128))

end SBox

#check SBox.subBytes
