import AutoCrypto

def main : IO Unit := do
  IO.println "AutoCrypto: Formal Cryptography in Lean 4"
  let b : UInt8 := 0x42
  let b_xtime := GF256.xtime b
  IO.println s!"xtime(0x{b.toHexString}) = 0x{b_xtime.toHexString}"
  let b_sbox := SBox.subBytes b
  IO.println s!"SBox(0x{b.toHexString}) = 0x{b_sbox.toHexString}"
  pure ()
