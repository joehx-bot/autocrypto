/-!
  # Galois Field GF(2^8) for AES
-/

namespace GF256

/-- Multiplication by x in GF(2^8), used for xtime operation -/
def xtime (a : UInt8) : UInt8 :=
  let a_shift := a.toNat * 2
  if a_shift >= 256 then
    UInt8.ofNat (a_shift - 256)
  else
    UInt8.ofNat a_shift

/-- Multiply two bytes in GF(2^8) -/
def mul (a b : UInt8) : UInt8 := Id.run do
  let mut acc := 0
  let mut x := a
  let mut y := b
  while y.toNat > 0 do
    if (y.toNat % 2) = 1 then
      acc := acc ^^^ x.toNat
    x := xtime x
    y := UInt8.ofNat (y.toNat / 2)
  UInt8.ofNat acc

/-- Compute a^{-1} in GF(2^8) -/
def inverse (a : UInt8) : UInt8 :=
  if a.toNat = 0 then 0
  else
    let a2 := mul a a
    let a4 := mul a2 a2
    let a8 := mul a4 a4
    let a16 := mul a8 a8
    let a32 := mul a16 a16
    let a64 := mul a32 a32
    let a128 := mul a64 a64
    mul a128 (mul a64 (mul a32 (mul a8 (mul a2 a))))

/-- Polynomial addition in GF(2^8) -/
def add (a b : UInt8) : UInt8 :=
  UInt8.ofNat (a.toNat ^^^ b.toNat)

end GF256

#check GF256.mul
#check GF256.xtime
#check GF256.inverse