/-!
  # AES Key Expansion

  This module implements the AES key schedule algorithm that derives
  round keys from the cipher key.
-/
import AutoCrypto.GF256
import AutoCrypto.SBox

namespace KeyExpansion

/-- Rcon constants for key expansion -/
def rcon : Byte → Byte
  | 0x01 => 0x01
  | 0x02 => 0x02
  | 0x03 => 0x04
  | 0x04 => 0x08
  | 0x05 => 0x10
  | 0x06 => 0x20
  | 0x07 => 0x40
  | 0x08 => 0x80
  | 0x09 => 0x1B
  | 0x0A => 0x36
  | 0x0B => 0x6C
  | 0x0C => 0xD8
  | 0x0D => 0xAB
  | 0x0E => 0x4D
  | 0x0F => 0x9A
  | 0x10 => 0x2F
  | n => Byte.zero

/-- RotWord: rotate word left by one byte -/
def rotWord (w : Byte × Byte × Byte × Byte) : Byte × Byte × Byte × Byte :=
  let (w0, w1, w2, w3) := w
  (w1, w2, w3, w0)

/-- SubWord: apply S-Box to each byte of word -/
def subWord (w : Byte × Byte × Byte × Byte) : Byte × Byte × Byte × Byte :=
  let (w0, w1, w2, w3) := w
  (SBox.subBytes w0, SBox.subBytes w1, SBox.subBytes w2, SBox.subBytes w3)

/-- KeyExpansion: expand cipher key into round keys
-- Returns an array of round keys (for 10, 12, or 14 rounds)
def expandKey (key : AES.State) (Nr : Nat) : Array AES.State :=
  let Nk := 4  -- Key length in words (128-bit = 4)
  let Nb := 4  -- Block size in words
  let Nr := match Nk with
    | 4 => 10
    | 6 => 12
    | _ => 14
  let w := key  -- Array of 4 words
  let rec loop (i : Nat) (w : Array AES.State) : Array AES.State :=
    if i >= Nb * (Nr + 1) then w
    else
      let prev := w.get (i - 1)
      let mut temp := prev
      if i % Nk = 0 then
        -- RotWord + SubWord + Rcon
        let tw := rotWord (prev.get 0, prev.get 1, prev.get 2, prev.get 3)
        let sw := subWord tw
        let rc := rcon (UInt8.ofNat (i / Nk))
        temp := ⟨[
          GF256.add (sw.fst. fst. fst) rc,
          sw.fst. fst. snd,
          sw.fst. snd,
          sw.snd⟩
        else if Nk > 6 && i % Nk = 4 then
        -- Extra SubWord for 256-bit keys
        temp := subWord (prev.get 0, prev.get 1, prev.get 2, prev.get 3)
      let curr := AES.State.mk (Array.toList <| (List.range 4).funmap fun j ->
        GF256.add (w.get (i - Nk) |>.get j) (temp.get j))
      loop (i + 1) (w.push curr)
  loop Nk (Array.push key)

end KeyExpansion

#check KeyExpansion.expandKey