-- =============================================================================
-- mimic_vowifi.lua - Authentic 3GPP SWu / VoWiFi Sequence (vowifi-ims/core/ike)
-- =============================================================================
-- Extracted directly from vowifi-ims/core/ike/{wire.go, session.go, esp.go}:
--   seq 1: IKE_SA_INIT (0x22, MsgID=0) w/ valid DH14 KE (< p), Nonce, and real
--          SHA-1 NAT_DETECTION_{SOURCE,DESTINATION}_IP + FRAG + SIG_HASH_ALGS
--   seq 2: IKE_AUTH SKF Fragment 1/2 (0x23, MsgID=1, Next=0x35 SKF, RFC 7383)
--   seq 3: IKE_AUTH SKF Fragment 2/2 (0x23, MsgID=1, Next=0x35 SKF, RFC 7383)
--   seq 4+: UDP-Encapsulated ESP (RFC 3948 / 4303) w/ constant SPI, monotonic Seq,
--           and AES-128 block-aligned variable payloads (NO Non-ESP Marker!)
-- =============================================================================

local C = MIMIC_CRYPTO

return {
	name = "VoWiFi / 3GPP SWu (IKEv2 SA_INIT + SKF AUTH + ESP)",
	fixed_handshake_jc = 3,
	data_jc_min = 1, data_jc_max = 5,
	c_min = 4, c_max = 8,
	s_min = 100, s_max = 460,
	new_session = function(dis)
		local dport = (dis and dis.udp and dis.udp.uh_dport) or 4500
		local sport = (dis and dis.udp and dis.udp.uh_sport) or 0
		local is_500 = (dport == 500 or sport == 500)
		local spii = brandom(7) .. string.char(math.random(0, 127) * 2 + 1)
		local spir = brandom(7) .. string.char(math.random(0, 127) * 2 + 1)
		local esp_spi = string.char(math.random(1, 255)) .. brandom(3)
		return {
			is_500  = is_500,
			spii    = spii,
			spir    = spir,
			esp_spi = esp_spi,
			src_ip  = brandom(4),
			dst_ip  = brandom(4),
		}
	end,
	get_size = function(seq, jmin, jmax, sess)
		local off = (sess and not sess.is_500) and 4 or 0
		if seq == 1 then return 454 + off end
		if seq == 2 then return 336 + off end -- SKF Fragment 1/2
		if seq == 3 then return 224 + off end -- SKF Fragment 2/2
		-- ESP: 8B (SPI+Seq) + 16B IV + 16*k ciphertext + 12B ICV -> variable SIP/IMS sizes
		local blocks = math.random(4, 12)
		return 8 + 16 + (blocks * 16) + 12
	end,
	build = function(size, seq, sess)
		local s = sess or {
			is_500  = false,
			spii    = "\x11\x22\x33\x44\x55\x66\x77\x89",
			spir    = "\x99\x88\x77\x66\x55\x44\x33\x21",
			esp_spi = "\x01\xA2\xB3\xC4",
			src_ip  = "\xC0\xA8\x01\x64",
			dst_ip  = "\xC0\x00\x02\x01",
		}
		local prefix = s.is_500 and "" or "\x00\x00\x00\x00"

		-- Step 1: IKE_SA_INIT (MsgID=0, Exchange=0x22)
		if seq == 1 then
			local sa_body = "\x00\x00\x00\x2C\x01\x01\x00\x04"
				.. "\x03\x00\x00\x0C\x01\x00\x00\x0C\x80\x0E\x00\x80"
				.. "\x03\x00\x00\x08\x02\x00\x00\x05"
				.. "\x03\x00\x00\x08\x03\x00\x00\x0C"
				.. "\x00\x00\x00\x08\x04\x00\x00\x0E"
			-- Valid DH Group 14 public key: 2 <= KE < p (top byte 0x01..0xFE guarantees < 2^2048 - 2^1984)
			local ke_pub = string.char(math.random(1, 254)) .. brandom(255)
			local ke_body = "\x00\x0E\x00\x00" .. ke_pub
			local ni_body = brandom(32)
			-- Real SHA-1 NAT-D hashes: SHA1(SPIi | SPIr(0) | IP | Port)
			local rspi_z = "\x00\x00\x00\x00\x00\x00\x00\x00"
			local nat_src_hash = C.sha1_raw(s.spii .. rspi_z .. s.src_ip .. C.u16be(500))
			local nat_dst_hash = C.sha1_raw(s.spii .. rspi_z .. s.dst_ip .. C.u16be(500))
			local nat_src = "\x00\x00\x40\x04" .. nat_src_hash
			local nat_dst = "\x00\x00\x40\x05" .. nat_dst_hash
			local frag_sup = "\x00\x00\x40\x2E"
			local sig_hash = "\x00\x00\x40\x2F\x00\x02\x00\x03\x00\x04"

			local first_p, chain = C.ike_encode_payloads({
				{ ptype = 33, body = sa_body },
				{ ptype = 34, body = ke_body },
				{ ptype = 40, body = ni_body },
				{ ptype = 41, body = nat_src },
				{ ptype = 41, body = nat_dst },
				{ ptype = 41, body = frag_sup },
				{ ptype = 41, body = sig_hash },
			})
			local ike_len = 28 + #chain
			local hdr = s.spii .. rspi_z
				.. string.char(first_p) .. "\x20\x22\x08\x00\x00\x00\x00"
				.. C.u32be(ike_len)
			return prefix .. hdr .. chain
		end

		-- Step 2 & 3: IKE_AUTH SKF Fragments 1/2 and 2/2 (RFC 7383, NextPayload=0x35)
		if seq == 2 or seq == 3 then
			local frag_num = (seq == 2) and 1 or 2
			local next_inner = (seq == 2) and "\x23" or "\x00" -- 35 (IDi) on frag 1, 0 on frag 2
			local skf_body_len = math.max(64, size - #prefix - 28 - 8)
			-- SKF generic header (4B) + FragNum (2B) + TotalFrags (2B) + IV/CT/ICV
			local skf_hdr = next_inner .. "\x00" .. C.u16be(8 + skf_body_len)
				.. C.u16be(frag_num) .. C.u16be(2)
			local ike_len = 28 + 8 + skf_body_len
			local hdr = s.spii .. s.spir .. "\x35\x20\x23\x08\x00\x00\x00\x01" .. C.u32be(ike_len)
			return prefix .. hdr .. skf_hdr .. brandom(skf_body_len)
		end

		-- Step 4+: UDP-Encapsulated ESP (RFC 3948 / 4303: NO Non-ESP Marker)
		local esp_seq = seq - 3
		local body_len = math.max(32, size - 8)
		return s.esp_spi .. C.u32be(esp_seq) .. brandom(body_len)
	end
}
