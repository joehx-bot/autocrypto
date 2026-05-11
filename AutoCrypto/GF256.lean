/-!
  # Galois Field GF(2^8) for AES

  This module defines the finite field GF(2^8) used in AES.
  Elements are polynomials over GF(2) modulo x^8 + x^4 + x^3 + x + 1.
-/

namespace GF28

/-- GF(2^8) element represented as a UInt8 -/
inductive GF where
  | mk : UInt8 → GF

/-- Get the underlying UInt8 -/
def GF.val : GF → UInt8
  | GF.mk v => v

-- Addition in GF(2^8) is XOR
instance : Add GF where
  add a b := GF.mk (a.val ^^^ b.val)

/-- Multiplication by x in GF(2^8) -/
def xtime (a : GF) : GF :=
  let v := a.val.toNat * 2
  if v >= 256 then
    GF.mk (UInt8.ofNat (v - 256 ^^^ 0x1B))
  else
    GF.mk (UInt8.ofNat v)

/-- GF(2^8) multiplication -/
def gfMul (a b : GF) : GF := Id.run do
  let mut acc := 0
  let mut x := a.val
  let mut y := b.val
  while y.toNat > 0 do
    if (y.toNat % 2) = 1 then
      acc := acc ^^^ x.toNat
    x := xtime (GF.mk x) |>.val
    y := UInt8.ofNat (y.toNat / 2)
  GF.mk (UInt8.ofNat acc)

instance : Mul GF where
  mul a b := gfMul a b

/-- Compute multiplicative inverse in GF(2^8) -/
def inverse (a : GF) : GF :=
  if a.val.toNat = 0 then GF.mk 0
  else
    let a2 := a * a
    let a4 := a2 * a2
    let a8 := a4 * a4
    let a16 := a8 * a8
    let a32 := a16 * a16
    let a64 := a32 * a32
    let a128 := a64 * a64
    a128 * (a64 * (a32 * (a8 * (a2 * a))))

/-- Convert from Nat -/
def ofNat (n : Nat) : GF := GF.mk (UInt8.ofNat n)

/-- Convert to Nat -/
def toNat (a : GF) : Nat := a.val.toNat

end GF28

#check GF28.GF
#check GF28.gfMul
#check GF28.inverse
