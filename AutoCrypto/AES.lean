/-!
  # Core AES Transformations

  This module implements the main AES transformations:
  - ShiftRows: row shift operation
  - MixColumns: column mixing operation  
  - AddRoundKey: XOR with round key
-/
import AutoCrypto.GF256
import AutoCrypto.SBox

namespace AES

/-- AES state is a 4x4 matrix of bytes
abbrev State := Array (Array Byte)

/-- Create empty AES state -/
def emptyState : State :=
  ⟨[
    ⟨[0, 0, 0, 0]⟩,
    ⟨[0, 0, 0, 0]⟩,
    ⟨[0, 0, 0, 0]⟩,
    ⟨[0, 0, 0, 0]⟩
  ]⟩

/-- Get a byte from state at (row, col) -/
def getByte (s : State) (row col : Nat) : Byte :=
  (s.get row |>.get col)

/-- Set a byte in state at (row, col) -/
def setByte (s : State) (row col : Nat) (b : Byte) : State :=
  let newRow := (s.get row).set col b
  s.set row newRow

/-- SubBytes: apply S-Box to each byte -/
def subBytes (s : State) : State :=
  ⟨List.toArray <| (List.range 4).funmap fun r =>
    ⟨(List.range 4).funmap fun c =>
      SBox.subBytes (s.get r |>.get c)⟩
  ⟩⟩

/-- InvSubBytes: apply inverse S-Box -/
def invSubBytes (s : State) : State :=
  ⟨List.toArray <| (List.range 4).funmap fun r =>
    ⟨(List.range 4).funmap fun c =>
      SBox.invSubBytes (s.get r |>.get c)⟩
  ⟩⟩

/-- ShiftRows: cyclically shift rows by 0, 1, 2, 3 bytes
def shiftRows (s : State) : State :=
  let row0 := s.get 0
  let row1 := s.get 1
  let row2 := s.get 2
  let row3 := s.get 3
  -- Row 0: no shift
  -- Row 1: shift left by 1
  let row1' := ⟨[row1.get 1, row1.get 2, row1.get 3, row1.get 0]⟩
  -- Row 2: shift left by 2
  let row2' := ⟨[row2.get 2, row2.get 3, row2.get 0, row2.get 1]⟩
  -- Row 3: shift left by 3
  let row3' := ⟨[row3.get 3, row3.get 0, row3.get 1, row3.get 2]⟩
  ⟨[row0, row1', row2', row3']⟩

/-- InvShiftRows: inverse of ShiftRows -/
def invShiftRows (s : State) : State :=
  let row0 := s.get 0
  let row1 := s.get 1
  let row2 := s.get 2
  let row3 := s.get 3
  -- Row 0: no shift
  -- Row 1: shift right by 1
  let row1' := ⟨[row1.get 3, row1.get 0, row1.get 1, row1.get 2]⟩
  -- Row 2: shift right by 2
  let row2' := ⟨[row2.get 2, row2.get 3, row2.get 0, row2.get 1]⟩
  -- Row 3: shift right by 3
  let row3' := ⟨[row3.get 1, row3.get 2, row3.get 3, row3.get 0]⟩
  ⟨[row0, row1', row2', row3']⟩

/-- MixColumns: mix each column using matrix multiplication in GF(2^8)
def mixColumns (s : State) : State :=
  ⟨List.toArray <| (List.range 4).funmap fun c ->
    let col0 := s.get 0 |>.get c
    let col1 := s.get 1 |>.get c
    let col2 := s.get 2 |>.get c
    let col3 := s.get 3 |>.get c
    -- Apply MixColumns transformation:
    -- col0' = 2*col0 + 3*col1 + col2 + col3
    -- col1' = col0 + 2*col1 + 3*col2 + col3
    -- col2' = col0 + col1 + 2*col2 + 3*col3
    -- col3' = 3*col0 + col1 + col2 + 2*col3
    let newCol0 := GF256.add (GF256.add (GF256.xtime col0) (GF256.add (GF256.mul (UInt8.ofNat 3) col1) (GF256.add col2 col3)))
    let newCol1 := GF256.add (GF256.add col0 (GF256.add (GF256.xtime col1) (GF256.add (GF256.mul (UInt8.ofNat 3) col2) col3)))
    let newCol2 := GF256.add (GF256.add col0 (GF256.add col1 (GF256.add (GF256.xtime col2) (GF256.mul (UInt8.ofNat 3) col3))))
    let newCol3 := GF256.add (GF256.add (GF256.mul (UInt8.ofNat 3) col0) (GF256.add col1 (GF256.add col2 (GF256.xtime col3))))
    ⟨[newCol0, newCol1, newCol2, newCol3]⟩
  ⟩⟩

/-- InvMixColumns: inverse of MixColumns
def invMixColumns (s : State) : State :=
  ⟨List.toArray <| (List.range 4).funmap fun c ->
    let col0 := s.get 0 |>.get c
    let col1 := s.get 1 |>.get c
    let col2 := s.get 2 |>.get c
    let col3 := s.get 3 |>.get c
    -- Inverse MixColumns uses 9, 11, 13, 14 as coefficients
    let newCol0 := GF256.add (GF256.add (GF256.mul (UInt8.ofNat 0x0E) col0) (GF256.add (GF256.mul (UInt8.ofNat 0x0B) col1) (GF256.add (GF256.mul (UInt8.ofNat 0x0D) col2) (GF256.mul (UInt8.ofNat 0x09) col3))))
    let newCol1 := GF256.add (GF256.add (GF256.mul (UInt8.ofNat 0x09) col0) (GF256.add (GF256.mul (UInt8.ofNat 0x0E) col1) (GF256.add (GF256.mul (UInt8.ofNat 0x0B) col2) (GF256.mul (UInt8.ofNat 0x0D) col3))))
    let newCol2 := GF256.add (GF256.add (GF256.mul (UInt8.ofNat 0x0D) col0) (GF256.add (GF256.mul (UInt8.ofNat 0x09) col1) (GF256.add (GF256.mul (UInt8.ofNat 0x0E) col2) (GF256.mul (UInt8.ofNat 0x0B) col3))))
    let newCol3 := GF256.add (GF256.add (GF256.mul (UInt8.ofNat 0x0B) col0) (GF256.add (GF256.mul (UInt8.ofNat 0x0D) col1) (GF256.add (GF256.mul (UInt8.ofNat 0x09) col2) (GF256.mul (UInt8.ofNat 0x0E) col3))))
    ⟨[newCol0, newCol1, newCol2, newCol3]⟩
  ⟩⟩

/-- AddRoundKey: XOR state with round key -/
def addRoundKey (s key : State) : State :=
  ⟨List.toArray <| (List.range 4).funmap fun r =>
    ⟨(List.range 4).funmap fun c =>
      GF256.add (s.get r |>.get c) (key.get r |>.get c)⟩
  ⟩⟩

end AES

#check AES.State
#check AES.subBytes
#check AES.shiftRows
#check AES.mixColumns
#check AES.addRoundKey