import AutoCrypto.GF256

/-!
  # AES S-Box
-/

namespace SBox

/-- Compute SBox: affine(inverse(x)) -/
def subBytes (x : UInt8) : UInt8 :=
  let y := x.toNat
  if y = 0 then 0x63
  else
    -- Compute inverse first
    let inv := GF256.inverse x
    let iy := inv.toNat
    -- Then affine transform
    let o := 0x63
    let r0 := ((iy >>> 0) ^^^ (iy >>> 4) ^^^ (iy >>> 5) ^^^ (iy >>> 6) ^^^ (iy >>> 7) ^^^ o) % 2
    let r1 := ((iy >>> 0) ^^^ (iy >>> 1) ^^^ (iy >>> 4) ^^^ (iy >>> 5) ^^^ (iy >>> 6) ^^^ (iy >>> 7) ^^^ o) % 2
    let r2 := ((iy >>> 0) ^^^ (iy >>> 1) ^^^ (iy >>> 2) ^^^ (iy >>> 5) ^^^ (iy >>> 6) ^^^ (iy >>> 7) ^^^ o) % 2
    let r3 := ((iy >>> 0) ^^^ (iy >>> 1) ^^^ (iy >>> 2) ^^^ (iy >>> 3) ^^^ (iy >>> 6) ^^^ (iy >>> 7) ^^^ o) % 2
    let r4 := ((iy >>> 0) ^^^ (iy >>> 1) ^^^ (iy >>> 2) ^^^ (iy >>> 3) ^^^ (iy >>> 4) ^^^ (iy >>> 7) ^^^ o) % 2
    let r5 := ((iy >>> 1) ^^^ (iy >>> 2) ^^^ (iy >>> 3) ^^^ (iy >>> 4) ^^^ (iy >>> 5) ^^^ o) % 2
    let r6 := ((iy >>> 2) ^^^ (iy >>> 3) ^^^ (iy >>> 4) ^^^ (iy >>> 5) ^^^ (iy >>> 6) ^^^ o) % 2
    let r7 := ((iy >>> 3) ^^^ (iy >>> 4) ^^^ (iy >>> 5) ^^^ (iy >>> 6) ^^^ (iy >>> 7) ^^^ o) % 2
    UInt8.ofNat (r0 + r1*2 + r2*4 + r3*8 + r4*16 + r5*32 + r6*64 + r7*128)

/-- Inverse SBox: inverse(invAffine(x)) -/
def invSubBytes (x : UInt8) : UInt8 :=
  let y := x.toNat
  if y = 0 then 0
  else
    let iy := y ^^^ 0x63
    let r0 := ((iy >>> 0) ^^^ (iy >>> 2) ^^^ (iy >>> 3) ^^^ (iy >>> 5) ^^^ (iy >>> 6) ^^^ (iy >>> 7)) % 2
    let r1 := ((iy >>> 0) ^^^ (iy >>> 1) ^^^ (iy >>> 3) ^^^ (iy >>> 4) ^^^ (iy >>> 6) ^^^ (iy >>> 7)) % 2
    let r2 := ((iy >>> 0) ^^^ (iy >>> 1) ^^^ (iy >>> 2) ^^^ (iy >>> 4) ^^^ (iy >>> 5) ^^^ (iy >>> 7)) % 2
    let r3 := ((iy >>> 1) ^^^ (iy >>> 2) ^^^ (iy >>> 3) ^^^ (iy >>> 4) ^^^ (iy >>> 5) ^^^ (iy >>> 6)) % 2
    let r4 := ((iy >>> 2) ^^^ (iy >>> 3) ^^^ (iy >>> 4) ^^^ (iy >>> 5) ^^^ (iy >>> 6) ^^^ (iy >>> 7)) % 2
    let r5 := ((iy >>> 0) ^^^ (iy >>> 1) ^^^ (iy >>> 2) ^^^ (iy >>> 5) ^^^ (iy >>> 6) ^^^ (iy >>> 7)) % 2
    let r6 := ((iy >>> 0) ^^^ (iy >>> 1) ^^^ (iy >>> 2) ^^^ (iy >>> 3) ^^^ (iy >>> 6) ^^^ (iy >>> 7)) % 2
    let r7 := ((iy >>> 0) ^^^ (iy >>> 1) ^^^ (iy >>> 2) ^^^ (iy >>> 3) ^^^ (iy >>> 4) ^^^ (iy >>> 7)) % 2
    UInt8.ofNat (r0 + r1*2 + r2*4 + r3*8 + r4*16 + r5*32 + r6*64 + r7*128)

#check SBox.subBytes