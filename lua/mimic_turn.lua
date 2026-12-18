-- =============================================================================
-- mimic_turn.lua - Authentic TURN Sequence (RFC 5766 / pion/turn)
-- =============================================================================
-- Full stateful TURN client lifecycle:
--   seq 1: Unauthenticated Allocate Request (0x0003) -> triggers 401 challenge
--   seq 2: Authenticated Allocate Request (0x0003) w/ USERNAME+REALM+NONCE+HMAC-SHA1
--   seq 3: CreatePermission Request (0x0008) w/ XOR-PEER-ADDRESS + HMAC-SHA1
--   seq 4: ChannelBind Request (0x0009) w/ CHANNEL-NUMBER (0x4000..0x7FFF) + HMAC-SHA1
--   seq 5+: TURN ChannelData (0x4000..0x7FFF) w/ jittered Opus/VP8 RTP frames
-- =============================================================================

local C = MIMIC_CRYPTO

return {
	name = "TURN Auth Allocate / Bind / ChannelData (RFC 5766)",
	fixed_handshake_jc = 4,
	data_jc_min = 1, data_jc_max = 5,
	c_min = 5, c_max = 9,
	s_min = 36, s_max = 240,
	new_session = function(dis)
		return {
			tx_id     = brandom(12),
			channel   = math.random(0x4000, 0x7FFF),
			peer_port = math.random(10000, 60000),
			peer_ip   = brandom(4),
			username  = string.format("u%08x", math.random(0x10000000, 0x7FFFFFFF)),
			realm     = "pion.ly",
			nonce     = string.format("%08x%08x", math.random(0x10000000, 0x7FFFFFFF), os.time()),
			auth_key  = brandom(16), -- MD5(username:realm:password)
			ssrc      = C.u32be(math.random(0x10000000, 0x7FFFFFFF)),
			rtp_seq   = math.random(1000, 30000),
			rtp_ts    = math.random(100000, 9000000),
		}
	end,
	get_size = function(seq, jmin, jmax, sess)
		if seq == 1 then return 36 end
		if seq == 2 then return 108 end
		if seq == 3 then return 112 end
		if seq == 4 then return 120 end
		-- Variable Opus/VP8 media frames inside ChannelData
		local r = math.random(1, 10)
		if r <= 2 then return math.random(48, 68) end    -- DTX / comfort noise
		if r <= 7 then return math.random(84, 152) end   -- Opus voice
		return math.random(164, 240)                     -- Video / keyframe slice
	end,
	build = function(size, seq, sess)
		local s = sess or {
			tx_id = brandom(12), channel = 0x4001, peer_port = 34780, peer_ip = "\xC0\x00\x02\x01",
			username = "u12345678", realm = "pion.ly", nonce = "1234567890abcdef",
			auth_key = brandom(16), ssrc = "\x22\x33\x44\x55", rtp_seq = 1, rtp_ts = 960
		}
		local function xor_peer_addr()
			local xp = C.bxor32(s.peer_port, 0x2112)
			local b1, b2, b3, b4 = string.byte(s.peer_ip, 1, 4)
			local xip = string.char(C.bxor32(b1, 0x21), C.bxor32(b2, 0x12), C.bxor32(b3, 0xA4), C.bxor32(b4, 0x42))
			return "\x00\x01" .. C.u16be(xp) .. xip
		end
		local function auth_attrs()
			return C.stun_attr(0x0006, s.username)
				.. C.stun_attr(0x0014, s.realm)
				.. C.stun_attr(0x0015, s.nonce)
		end

		-- Step 1: Unauthenticated Allocate Request (0x0003) per turn-main/client.go:370-385
		if seq == 1 then
			local attrs = C.stun_attr(0x0019, "\x11\x00\x00\x00")
			return C.build_stun_message(0x0003, s.tx_id, attrs, nil)
		end

		-- Step 2: Authenticated Allocate Request (0x0003) per turn-main/client.go:410-430
		if seq == 2 then
			local attrs = C.stun_attr(0x0019, "\x11\x00\x00\x00")
				.. auth_attrs()
			return C.build_stun_message(0x0003, brandom(12), attrs, s.auth_key)
		end

		-- Step 3: CreatePermission Request (0x0008) per turn-main/internal/client/udp_conn.go:365-380
		if seq == 3 then
			local attrs = C.stun_attr(0x0012, xor_peer_addr()) .. auth_attrs()
			return C.build_stun_message(0x0008, brandom(12), attrs, s.auth_key)
		end

		-- Step 4: ChannelBind Request (0x0009) per turn-main/internal/client/udp_conn.go:579-590
		if seq == 4 then
			local attrs = C.stun_attr(0x0012, xor_peer_addr())
				.. C.stun_attr(0x000C, C.u16be(s.channel) .. "\x00\x00")
				.. auth_attrs()
			return C.build_stun_message(0x0009, brandom(12), attrs, s.auth_key)
		end

		-- Step 5+: TURN ChannelData (RFC 5766 §11.4: 4B header + RTP media + 4B pad)
		local data_len = math.max(24, size - 4)
		local rseq = (s.rtp_seq + (seq - 5)) % 65536
		local rts  = (s.rtp_ts + (seq - 5) * 960) % 4294967296
		local media = "\x80\x6F" .. C.u16be(rseq) .. C.u32be(rts) .. s.ssrc .. brandom(data_len - 12)
		local pad = (4 - (#media % 4)) % 4
		return C.u16be(s.channel) .. C.u16be(#media) .. media .. string.rep("\x00", pad)
	end
}
