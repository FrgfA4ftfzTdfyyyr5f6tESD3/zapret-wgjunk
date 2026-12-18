-- =============================================================================
-- mimic_webrtc.lua - Authentic WebRTC Sequence (pion/webrtc)
-- =============================================================================
-- Full stateful WebRTC media setup:
--   seq 1: ICE STUN Binding Request w/ PRIORITY + ICE-CONTROLLING + USE-CANDIDATE + HMAC-SHA1
--   seq 2: Full Browser-sized DTLS 1.2 ClientHello (240..300 B) w/ 12 ECDHE suites & use_srtp
--   seq 3+: Variable-size SRTP Opus/VP8 packets (RFC 3711) w/ constant SSRC & monotonic Seq/TS
-- =============================================================================

local C = MIMIC_CRYPTO

return {
	name = "WebRTC (ICE + Full DTLS 1.2 ClientHello + SRTP)",
	fixed_handshake_jc = 2,
	data_jc_min = 1, data_jc_max = 5,
	c_min = 3, c_max = 7,
	s_min = 64, s_max = 300,
	new_session = function(dis)
		local ufrag_r = string.format("%04x:%04x", math.random(0, 0xFFFF), math.random(0, 0xFFFF))
		return {
			tx_id       = brandom(12),
			username    = ufrag_r,
			tie_breaker = brandom(8),
			ice_key     = brandom(16),
			dtls_rand   = brandom(32),
			dtls_cookie = (math.random(0, 1) == 1) and brandom(math.random(16, 32)) or "",
			ssrc        = C.u32be(math.random(0x10000000, 0x7FFFFFFF)),
			rtp_seq     = math.random(1000, 30000),
			rtp_ts      = math.random(100000, 9000000),
		}
	end,
	get_size = function(seq, jmin, jmax, sess)
		if seq == 1 then return 100 end
		if seq == 2 then return 256 end -- Full browser DTLS 1.2 ClientHello (240..300B)
		-- Realistic variable Opus voice / VP8 video SRTP frame sizes
		local r = math.random(1, 10)
		if r <= 2 then return math.random(48, 72) end
		if r <= 7 then return math.random(88, 168) end
		return math.random(176, 288)
	end,
	build = function(size, seq, sess)
		local s = sess or {
			tx_id = brandom(12), username = "a1b2:c3d4", tie_breaker = brandom(8),
			ice_key = brandom(16), dtls_rand = brandom(32), dtls_cookie = "",
			ssrc = "\x11\x22\x33\x44", rtp_seq = 1, rtp_ts = 160
		}

		-- Step 1: ICE STUN Binding Request w/ PRIORITY + ICE-CONTROLLING + USE-CANDIDATE + HMAC-SHA1
		if seq == 1 then
			local attrs = C.stun_attr(0x0006, s.username)
				.. C.stun_attr(0x0024, C.u32be(0x6E7F1EFF))
				.. C.stun_attr(0x802A, s.tie_breaker)
				.. C.stun_attr(0x0025, "")
			return C.build_stun_message(0x0001, s.tx_id, attrs, s.ice_key)
		end

		-- Step 2: Full Browser-sized DTLS 1.2 ClientHello (RFC 6347 + RFC 5764 use_srtp)
		if seq == 2 then
			-- 12 standard WebRTC/Chrome/Pion cipher suites (24 bytes)
			local suites = "\x00\x18"
				.. "\xC0\x2B\xC0\x2F\xC0\x2C\xC0\x30\xCC\xA9\xCC\xA8"
				.. "\xC0\x09\xC0\x13\xC0\x0A\xC0\x14\x00\x9C\x00\x9D"
			-- Extensions: renegotiation_info, supported_groups, ec_point_formats,
			-- signature_algorithms, use_srtp, extended_master_secret, session_ticket, padding
			local exts = ""
				.. "\xFF\x01\x00\x01\x00"                                             -- renegotiation_info
				.. "\x00\x0A\x00\x08\x00\x06\x00\x1D\x00\x17\x00\x18"                 -- supported_groups (x25519, P-256, P-384)
				.. "\x00\x0B\x00\x02\x01\x00"                                         -- ec_point_formats
				.. "\x00\x0D\x00\x14\x00\x12\x04\x03\x08\x04\x04\x01\x05\x03\x08\x05"
				.. "\x05\x01\x08\x06\x06\x01\x02\x01"                                 -- signature_algorithms (9 algs)
				.. "\x00\x0E\x00\x07\x00\x04\x00\x01\x00\x07\x00"                     -- use_srtp (AES128_CM_HMAC_SHA1_80, AEAD_AES_128_GCM)
				.. "\x00\x17\x00\x00"                                                 -- extended_master_secret
				.. "\x00\x23\x00\x00"                                                 -- session_ticket
			local cookie_fld = string.char(#s.dtls_cookie) .. s.dtls_cookie
			local ch_no_pad = "\xFE\xFD" .. s.dtls_rand .. "\x00" .. cookie_fld .. suites .. "\x01\x00"
			local cur_total = 13 + 12 + #ch_no_pad + 2 + #exts
			-- Add RFC 7685 TLS padding extension (0x0015) so ClientHello lands cleanly in 240..290B
			if cur_total < 244 then
				local pad_val_len = 244 - cur_total - 4
				if pad_val_len > 0 then
					exts = exts .. "\x00\x15" .. C.u16be(pad_val_len) .. string.rep("\x00", pad_val_len)
				end
			end
			local ch_body = ch_no_pad .. C.u16be(#exts) .. exts
			local b3 = C.u24be(#ch_body)
			local hs_msg = "\x01" .. b3 .. "\x00\x00\x00\x00\x00" .. b3 .. ch_body
			return "\x16\xFE\xFD\x00\x00\x00\x00\x00\x00\x00\x00" .. C.u16be(#hs_msg) .. hs_msg
		end

		-- Step 3+: Variable-size SRTP (RFC 3711: RTP v2 PT=96, monotonic seq & timestamp, constant SSRC)
		local rseq = (s.rtp_seq + (seq - 3)) % 65536
		local rts  = (s.rtp_ts + (seq - 3) * 960) % 4294967296
		local rtp_hdr = "\x80\x60" .. C.u16be(rseq) .. C.u32be(rts) .. s.ssrc
		local body_len = math.max(16, size - #rtp_hdr)
		return rtp_hdr .. brandom(body_len)
	end
}
