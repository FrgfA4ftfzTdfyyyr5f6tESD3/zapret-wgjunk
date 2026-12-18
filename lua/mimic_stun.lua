-- =============================================================================
-- mimic_stun.lua - Authentic STUN Sequence (RFC 5389 / pion/stun)
-- =============================================================================
-- Generates realistic STUN Binding Requests with valid Transaction IDs,
-- SOFTWARE, USERNAME, PRIORITY, optional MESSAGE-INTEGRITY (HMAC-SHA1),
-- and mathematically valid FINGERPRINT (CRC-32 XOR 0x5354554E).
-- =============================================================================

local C = MIMIC_CRYPTO

local SOFTWARE_POOL = {
	"pion/stun",
	"WebRTC-1.0",
	"libnice/0.1.21",
	"coturn-4.6.2"
}

return {
	name = "STUN Discovery + Binding Indication Keepalive (RFC 5389)",
	fixed_handshake_jc = 2,
	data_jc_min = 1, data_jc_max = 5,
	c_min = 3, c_max = 7,
	s_min = 44, s_max = 104,
	new_session = function(dis)
		local sw = SOFTWARE_POOL[math.random(1, #SOFTWARE_POOL)]
		return {
			tx_id    = brandom(12),
			software = sw,
			ufrag    = string.format("%04x:%04x", math.random(0, 0xFFFF), math.random(0, 0xFFFF)),
			prio     = math.random(0x6E000000, 0x6FFFFFFF),
			key      = brandom(16),
		}
	end,
	get_size = function(seq, jmin, jmax, sess)
		if seq == 1 then return 44 end
		if seq == 2 then return 92 end
		-- seq >= 3: Binding Indication (0x0011) keepalive in data-plane + TRAIL
		return 60
	end,
	build = function(size, seq, sess)
		local s = sess or {
			tx_id = brandom(12), software = "pion/stun",
			ufrag = "a1b2:c3d4", prio = 0x6E7F1EFF, key = brandom(16)
		}
		-- Handshake 1/2: Initial Binding Request (0x0001) + SOFTWARE + FINGERPRINT
		if seq == 1 then
			local attrs = C.stun_attr(0x8022, s.software)
			return C.build_stun_message(0x0001, s.tx_id, attrs, nil)
		end
		-- Handshake 2/2: Authenticated Binding Request (0x0001) + USERNAME + PRIORITY + SOFTWARE + HMAC + FINGERPRINT
		if seq == 2 then
			local attrs = C.stun_attr(0x0006, s.ufrag)
				.. C.stun_attr(0x0024, C.u32be(s.prio))
				.. C.stun_attr(0x8022, s.software)
			return C.build_stun_message(0x0001, brandom(12), attrs, s.key)
		end
		-- Data-Plane (LEAD-IN data_jc & TRAIL 1/2, 2/2): Binding Indication (0x0011, stun-main/message.go:541,576)
		local attrs = C.stun_attr(0x0006, s.ufrag) .. C.stun_attr(0x8022, s.software)
		return C.build_stun_message(0x0011, brandom(12), attrs, nil)
	end
}
