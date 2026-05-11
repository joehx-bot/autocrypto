/-!
  # Galois Field GF(2^8) for AES

  This module defines operations in GF(2^8), the finite field used in AES.
  Elements are represented as bytes with polynomial arithmetic modulo x^8 + x^4 + x^3 + x + 1 (0x11B).
-/
import Mathlib.Data.UInt
import Mathlib.Algebra.Field.Defs
import Mathlib.Algebra.Polynomial.AlgebraMap

-- Byte representation as unsigned 8-bit integers
abbrev Byte := UInt8

namespace GF256

/-- Multiplication by x in GF(2^8), used for xtime operation -/
def xtime (a : Byte) : Byte :=
  let a_shift := (a.toNat << 1)
  if a_shift >= 256 then
    UInt8.ofNat (a_shift - 256 ⊻ 0x1B)
  else
    UInt8.ofNat a_shift

/-- Multiply two bytes in GF(2^8) using the "peasant's algorithm" -/
def mul (a b : Byte) : Byte :=
  let rec go (acc : Byte) (a b : Byte) : Byte :=
    match b.toNat with
    | 0 => acc
    | n + 1 =>
      let acc := if (b.toNat % 2) = 1 then acc.toNat ⊻ a.toNat else acc
      let a := xtime a
      go (UInt8.ofNat acc) a (UInt8.ofNat (b.toNat / 2))
  go (0 : Byte) a b

/-- Compute a^{-1} in GF(2^8) using extended Euclidean algorithm -/
def inverse (a : Byte) : Byte :=
  if a = 0 then 0
  else
    -- Using the fact that a^(255) = 1 for a ≠ 0
    let rec pow (a : Byte) (n : Nat) : Byte :=
      if n = 0 then 1
      else mul (pow a (n - 1)) a
    let rec exp255 (a : Byte) : Byte :=
      let a2 := mul a a
      let a4 := mul a2 a2
      let a8 := mul a4 a4
      let a16 := mul a8 a8
      let a32 := mul a16 a16
      let a64 := mul a32 a32
      let a128 := mul a64 a64
      let a255 := mul a128 (mul a64 (mul a32 (mul a8 (mul a2 a))))
      a255
    exp255 a

/-- Polynomial addition in GF(2^8) -/
def add (a b : Byte) : Byte :=
  UInt8.ofNat (a.toNat ⊻ b.toNat)

end GF256

#check GF256.mul
#check GF256.xtime
#check GF256.inverse