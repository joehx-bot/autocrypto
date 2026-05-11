import AutoCrypto

def main : IO Unit := do
  IO.println "AutoCrypto: Formal Cryptography in Lean 4"
  let b := GF28.GF.mk (UInt8.ofNat 0x42)
  let b_xtime := GF28.xtime b
  IO.println s!"xtime(0x{b.val.toHexString}) = 0x{b_xtime.val.toHexString}"
  let b_sbox := SBox.subBytes b
  IO.println s!"SBox(0x{b.val.toHexString}) = 0x{b_sbox.val.toHexString}"
  pure ()
