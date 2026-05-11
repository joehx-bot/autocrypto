import AutoCrypto

def main : IO Unit := do
  IO.println "AutoCrypto: Formal Cryptography in Lean 4"
  let b : Byte := 0x42
  let b' := GF256.xtime b
  IO.println s!"xtime(0x{b.toHexString}) = 0x{b'.toHexString}"
  IO.println s!"SBox(0x{b.toHexString}) = 0x{SBox.subBytes b |>.toHexString}"
  pure ()