-- =============================================================================
-- mimic_crypto.lua - Pure-Lua RFC Wire & Crypto Primitives
-- =============================================================================
-- Provides 32-bit bitwise ops, CRC-32 IEEE (RFC 5389 FINGERPRINT),
-- SHA-1 (RFC 3174), HMAC-SHA1 (RFC 2104, RFC 5389 MESSAGE-INTEGRITY),
-- STUN/TURN/ICE attribute & message builders, and IKEv2 payload encoders.
-- =============================================================================

MIMIC_CRYPTO = MIMIC_CRYPTO or {}

local function u16be(n)
	n = math.floor(n or 0) % 65536
	return string.char(math.floor(n / 256), n % 256)
end

local function u32be(n)
	n = math.floor(n or 0) % 4294967296
	local b0 = math.floor(n / 16777216) % 256
	local b1 = math.floor(n / 65536) % 256
	local b2 = math.floor(n / 256) % 256
	local b3 = n % 256
	return string.char(b0, b1, b2, b3)
end

local function u24be(n)
	n = math.floor(n or 0) % 16777216
	return string.char(math.floor(n / 65536) % 256, math.floor(n / 256) % 256, n % 256)
end

MIMIC_CRYPTO.u16be = u16be
MIMIC_CRYPTO.u32be = u32be
MIMIC_CRYPTO.u24be = u24be

-- 32-bit bitwise ops (LuaJIT `bit` if available, pure-Lua arithmetic fallback)
local bxor32, band32, bor32, bnot32, rshift32, lshift32, rotl32
if bit and bit.bxor then
	local function norm(v)
		if v < 0 then return v + 4294967296 end
		return v
	end
	bxor32   = function(a, b) return norm(bit.bxor(a, b)) end
	band32   = function(a, b) return norm(bit.band(a, b)) end
	bor32    = function(a, b) return norm(bit.bor(a, b)) end
	bnot32   = function(a)    return norm(bit.bnot(a)) end
	rshift32 = function(a, n) return norm(bit.rshift(a, n)) end
	lshift32 = function(a, n) return norm(bit.lshift(a, n)) end
	rotl32   = function(a, n) return norm(bit.rol(a, n)) end
else
	bxor32 = function(a, b)
		local res, p = 0, 1
		a, b = a % 4294967296, b % 4294967296
		for _ = 1, 32 do
			local ra, rb = a % 2, b % 2
			if ra ~= rb then res = res + p end
			a = (a - ra) / 2
			b = (b - rb) / 2
			p = p * 2
		end
		return res
	end
	band32 = function(a, b)
		local res, p = 0, 1
		a, b = a % 4294967296, b % 4294967296
		for _ = 1, 32 do
			local ra, rb = a % 2, b % 2
			if ra == 1 and rb == 1 then res = res + p end
			a = (a - ra) / 2
			b = (b - rb) / 2
			p = p * 2
		end
		return res
	end
	bor32 = function(a, b)
		local res, p = 0, 1
		a, b = a % 4294967296, b % 4294967296
		for _ = 1, 32 do
			local ra, rb = a % 2, b % 2
			if ra == 1 or rb == 1 then res = res + p end
			a = (a - ra) / 2
			b = (b - rb) / 2
			p = p * 2
		end
		return res
	end
	bnot32 = function(a)
		return 4294967295 - (a % 4294967296)
	end
	rshift32 = function(a, n)
		return math.floor((a % 4294967296) / (2 ^ n))
	end
	lshift32 = function(a, n)
		return ((a % 4294967296) * (2 ^ n)) % 4294967296
	end
	rotl32 = function(a, n)
		a = a % 4294967296
		return ((a * (2 ^ n)) + math.floor(a / (2 ^ (32 - n)))) % 4294967296
	end
end

MIMIC_CRYPTO.bxor32 = bxor32
MIMIC_CRYPTO.band32 = band32

-- IEEE 802.3 CRC-32
local CRC32_TABLE = {}
for i = 0, 255 do
	local c = i
	for _ = 1, 8 do
		if (c % 2) == 1 then
			c = bxor32(rshift32(c, 1), 0xEDB88320)
		else
			c = rshift32(c, 1)
		end
	end
	CRC32_TABLE[i] = c
end

local function crc32_ieee(data)
	local c = 0xFFFFFFFF
	for i = 1, #data do
		local b = string.byte(data, i)
		local idx = band32(bxor32(c, b), 0xFF)
		c = bxor32(rshift32(c, 8), CRC32_TABLE[idx])
	end
	return bxor32(c, 0xFFFFFFFF)
end
MIMIC_CRYPTO.crc32_ieee = crc32_ieee

-- RFC 3174 SHA-1 (returns 20-byte raw binary digest)
local function sha1_raw(msg)
	local len_bits = #msg * 8
	msg = msg .. "\x80"
	local pad_len = (56 - (#msg % 64)) % 64
	msg = msg .. string.rep("\x00", pad_len) .. u32be(math.floor(len_bits / 4294967296)) .. u32be(len_bits % 4294967296)

	local h0, h1, h2, h3, h4 = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0
	local w = {}

	for off = 1, #msg, 64 do
		for i = 0, 15 do
			local p = off + i * 4
			local b0, b1, b2, b3 = string.byte(msg, p, p + 3)
			w[i] = ((b0 * 256 + b1) * 256 + b2) * 256 + b3
		end
		for i = 16, 79 do
			w[i] = rotl32(bxor32(bxor32(w[i - 3], w[i - 8]), bxor32(w[i - 14], w[i - 16])), 1)
		end

		local a, b, c, d, e = h0, h1, h2, h3, h4
		for i = 0, 79 do
			local f, k
			if i <= 19 then
				f = bor32(band32(b, c), band32(bnot32(b), d))
				k = 0x5A827999
			elseif i <= 39 then
				f = bxor32(bxor32(b, c), d)
				k = 0x6ED9EBA1
			elseif i <= 59 then
				f = bor32(bor32(band32(b, c), band32(b, d)), band32(c, d))
				k = 0x8F1BBCDC
			else
				f = bxor32(bxor32(b, c), d)
				k = 0xCA62C1D6
			end
			local temp = (rotl32(a, 5) + f + e + k + w[i]) % 4294967296
			e = d
			d = c
			c = rotl32(b, 30)
			b = a
			a = temp
		end

		h0 = (h0 + a) % 4294967296
		h1 = (h1 + b) % 4294967296
		h2 = (h2 + c) % 4294967296
		h3 = (h3 + d) % 4294967296
		h4 = (h4 + e) % 4294967296
	end

	return u32be(h0) .. u32be(h1) .. u32be(h2) .. u32be(h3) .. u32be(h4)
end
MIMIC_CRYPTO.sha1_raw = sha1_raw

-- RFC 2104 HMAC-SHA1 (returns 20-byte raw binary tag)
local function hmac_sha1_raw(key, data)
	if #key > 64 then key = sha1_raw(key) end
	if #key < 64 then key = key .. string.rep("\x00", 64 - #key) end
	local o_pad, i_pad = {}, {}
	for i = 1, 64 do
		local kb = string.byte(key, i)
		o_pad[i] = string.char(bxor32(kb, 0x5C))
		i_pad[i] = string.char(bxor32(kb, 0x36))
	end
	return sha1_raw(table.concat(o_pad) .. sha1_raw(table.concat(i_pad) .. data))
end
MIMIC_CRYPTO.hmac_sha1_raw = hmac_sha1_raw

-- STUN attribute & message builders (RFC 5389 §15.4 MESSAGE-INTEGRITY + §15.5 FINGERPRINT)
function MIMIC_CRYPTO.stun_attr(atype, val)
	local pad = (4 - (#val % 4)) % 4
	return u16be(atype) .. u16be(#val) .. val .. string.rep("\x00", pad)
end

function MIMIC_CRYPTO.build_stun_message(msg_type, tx_id, attrs_raw, integrity_key)
	local body = attrs_raw
	if integrity_key then
		-- RFC 5389 §15.4: Length in header includes MESSAGE-INTEGRITY (24B) before HMAC-SHA1
		local mi_hdr_len = #body + 24
		local msg_for_mi = u16be(msg_type) .. u16be(mi_hdr_len) .. "\x21\x12\xA4\x42" .. tx_id .. body
		local hmac_val = hmac_sha1_raw(integrity_key, msg_for_mi)
		body = body .. "\x00\x08\x00\x14" .. hmac_val
	end
	-- RFC 5389 §15.5: Length in header includes FINGERPRINT (8B) before CRC-32 XOR 0x5354554E
	local full_attr_len = #body + 8
	local msg_no_fp = u16be(msg_type) .. u16be(full_attr_len) .. "\x21\x12\xA4\x42" .. tx_id .. body
	local fp = bxor32(crc32_ieee(msg_no_fp), 0x5354554E)
	return msg_no_fp .. "\x80\x28\x00\x04" .. u32be(fp)
end

-- IKEv2 generic payload encoder (RFC 7296 / vowifi-ims core/ike/wire.go)
function MIMIC_CRYPTO.ike_encode_payloads(payloads)
	if #payloads == 0 then return 0, "" end
	local out = {}
	for i, p in ipairs(payloads) do
		local next_p = (i < #payloads) and payloads[i + 1].ptype or 0
		local crit = p.critical and "\x80" or "\x00"
		table.insert(out, string.char(next_p) .. crit .. u16be(4 + #p.body) .. p.body)
	end
	return payloads[1].ptype, table.concat(out)
end
