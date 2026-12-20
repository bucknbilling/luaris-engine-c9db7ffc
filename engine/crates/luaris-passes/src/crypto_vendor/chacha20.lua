local function ProcessBlock(InitialState, Rounds)
	local S0, S1, S2, S3, S4, S5, S6, S7, S8, S9, S10, S11, S12, S13, S14, S15 =
		buffer.readu32(InitialState, 0), buffer.readu32(InitialState, 4),
		buffer.readu32(InitialState, 8), buffer.readu32(InitialState, 12),
		buffer.readu32(InitialState, 16), buffer.readu32(InitialState, 20),
		buffer.readu32(InitialState, 24), buffer.readu32(InitialState, 28),
		buffer.readu32(InitialState, 32), buffer.readu32(InitialState, 36),
		buffer.readu32(InitialState, 40), buffer.readu32(InitialState, 44),
		buffer.readu32(InitialState, 48), buffer.readu32(InitialState, 52),
		buffer.readu32(InitialState, 56), buffer.readu32(InitialState, 60)

	for Round = 1, Rounds, 2 do
		S0 = bit32.bor(S0 + S4, 0); S12 = bit32.lrotate(bit32.bxor(S12, S0), 16)
		S8 = bit32.bor(S8 + S12, 0); S4 = bit32.lrotate(bit32.bxor(S4, S8), 12)
		S0 = bit32.bor(S0 + S4, 0); S12 = bit32.lrotate(bit32.bxor(S12, S0), 8)
		S8 = bit32.bor(S8 + S12, 0); S4 = bit32.lrotate(bit32.bxor(S4, S8), 7)

		S1 = bit32.bor(S1 + S5, 0); S13 = bit32.lrotate(bit32.bxor(S13, S1), 16)
		S9 = bit32.bor(S9 + S13, 0); S5 = bit32.lrotate(bit32.bxor(S5, S9), 12)
		S1 = bit32.bor(S1 + S5, 0); S13 = bit32.lrotate(bit32.bxor(S13, S1), 8)
		S9 = bit32.bor(S9 + S13, 0); S5 = bit32.lrotate(bit32.bxor(S5, S9), 7)

		S2 = bit32.bor(S2 + S6, 0); S14 = bit32.lrotate(bit32.bxor(S14, S2), 16)
		S10 = bit32.bor(S10 + S14, 0); S6 = bit32.lrotate(bit32.bxor(S6, S10), 12)
		S2 = bit32.bor(S2 + S6, 0); S14 = bit32.lrotate(bit32.bxor(S14, S2), 8)
		S10 = bit32.bor(S10 + S14, 0); S6 = bit32.lrotate(bit32.bxor(S6, S10), 7)

		S3 = bit32.bor(S3 + S7, 0); S15 = bit32.lrotate(bit32.bxor(S15, S3), 16)
		S11 = bit32.bor(S11 + S15, 0); S7 = bit32.lrotate(bit32.bxor(S7, S11), 12)
		S3 = bit32.bor(S3 + S7, 0); S15 = bit32.lrotate(bit32.bxor(S15, S3), 8)
		S11 = bit32.bor(S11 + S15, 0); S7 = bit32.lrotate(bit32.bxor(S7, S11), 7)

		S0 = bit32.bor(S0 + S5, 0); S15 = bit32.lrotate(bit32.bxor(S15, S0), 16)
		S10 = bit32.bor(S10 + S15, 0); S5 = bit32.lrotate(bit32.bxor(S5, S10), 12)
		S0 = bit32.bor(S0 + S5, 0); S15 = bit32.lrotate(bit32.bxor(S15, S0), 8)
		S10 = bit32.bor(S10 + S15, 0); S5 = bit32.lrotate(bit32.bxor(S5, S10), 7)

		S1 = bit32.bor(S1 + S6, 0); S12 = bit32.lrotate(bit32.bxor(S12, S1), 16)
		S11 = bit32.bor(S11 + S12, 0); S6 = bit32.lrotate(bit32.bxor(S6, S11), 12)
		S1 = bit32.bor(S1 + S6, 0); S12 = bit32.lrotate(bit32.bxor(S12, S1), 8)
		S11 = bit32.bor(S11 + S12, 0); S6 = bit32.lrotate(bit32.bxor(S6, S11), 7)

		S2 = bit32.bor(S2 + S7, 0); S13 = bit32.lrotate(bit32.bxor(S13, S2), 16)
		S8 = bit32.bor(S8 + S13, 0); S7 = bit32.lrotate(bit32.bxor(S7, S8), 12)
		S2 = bit32.bor(S2 + S7, 0); S13 = bit32.lrotate(bit32.bxor(S13, S2), 8)
		S8 = bit32.bor(S8 + S13, 0); S7 = bit32.lrotate(bit32.bxor(S7, S8), 7)

		S3 = bit32.bor(S3 + S4, 0); S14 = bit32.lrotate(bit32.bxor(S14, S3), 16)
		S9 = bit32.bor(S9 + S14, 0); S4 = bit32.lrotate(bit32.bxor(S4, S9), 12)
		S3 = bit32.bor(S3 + S4, 0); S14 = bit32.lrotate(bit32.bxor(S14, S3), 8)
		S9 = bit32.bor(S9 + S14, 0); S4 = bit32.lrotate(bit32.bxor(S4, S9), 7)
	end

	buffer.writeu32(InitialState, 0, buffer.readu32(InitialState, 0) + S0)
	buffer.writeu32(InitialState, 4, buffer.readu32(InitialState, 4) + S1)
	buffer.writeu32(InitialState, 8, buffer.readu32(InitialState, 8) + S2)
	buffer.writeu32(InitialState, 12, buffer.readu32(InitialState, 12) + S3)
	buffer.writeu32(InitialState, 16, buffer.readu32(InitialState, 16) + S4)
	buffer.writeu32(InitialState, 20, buffer.readu32(InitialState, 20) + S5)
	buffer.writeu32(InitialState, 24, buffer.readu32(InitialState, 24) + S6)
	buffer.writeu32(InitialState, 28, buffer.readu32(InitialState, 28) + S7)
	buffer.writeu32(InitialState, 32, buffer.readu32(InitialState, 32) + S8)
	buffer.writeu32(InitialState, 36, buffer.readu32(InitialState, 36) + S9)
	buffer.writeu32(InitialState, 40, buffer.readu32(InitialState, 40) + S10)
	buffer.writeu32(InitialState, 44, buffer.readu32(InitialState, 44) + S11)
	buffer.writeu32(InitialState, 48, buffer.readu32(InitialState, 48) + S12)
	buffer.writeu32(InitialState, 52, buffer.readu32(InitialState, 52) + S13)
	buffer.writeu32(InitialState, 56, buffer.readu32(InitialState, 56) + S14)
	buffer.writeu32(InitialState, 60, buffer.readu32(InitialState, 60) + S15)
end

return function(key,nonce,counter)
    local state=buffer.create(64)
    buffer.writeu32(state,0,1634760805)
    buffer.writeu32(state,4,857760878)
    buffer.writeu32(state,8,2036477234)
    buffer.writeu32(state,12,1797285236)
    buffer.copy(state,16,buffer.fromstring(key))
    buffer.writeu32(state,48,counter)
    buffer.copy(state,52,buffer.fromstring(nonce))
    ProcessBlock(state,20)
    return buffer.tostring(state)
end
